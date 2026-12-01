"""DUDA 验收测试：四类必测场景 + 双引擎对照 + 负例 + CLI + 大规模测量。

运行（仓库根目录）::

    python -m unittest discover -s tests -v

测试只使用合成字节流与合成清单；大镜像场景在独立子进程中跑流式基准，
断言受控内存上限与读取量计数。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from delta_audit import bench  # noqa: E402
from delta_audit.auth import Manifest  # noqa: E402
from delta_audit.fixtures import build_cases, materialize  # noqa: E402
from delta_audit.format import AuditError  # noqa: E402
from delta_audit.interpreter import interpret  # noqa: E402
from delta_audit.streaming import audit_files  # noqa: E402


# ---------------------------------------------------------------------------
# 对照工具
# ---------------------------------------------------------------------------

def _project_report(report: dict[str, Any]) -> dict[str, Any]:
    """抽掉引擎特定字段，保留所有审计结论用于双引擎等价比较。"""
    segs = []
    for s in report["segment_evidence"]:
        segs.append({
            "index": s["index"],
            "block_index": s["block_index"],
            "instruction_offset": s["instruction_offset"],
            "opcode": s["opcode"],
            "out_start": s["out_start"],
            "out_end": s["out_end"],
            "length": s["length"],
            "source": s["source"],
            "auth_evidence": s["auth_evidence"],
            "comparison": s["comparison"],
        })
    return {
        "status": report["status"],
        "summary": report["summary"],
        "changed_ranges": report["changed_ranges"],
        "inserted_ranges": report["inserted_ranges"],
        "unchanged_covered_ranges": report["unchanged_covered_ranges"],
        "deleted_ranges": report["deleted_ranges"],
        "provenance_gaps": report["provenance_gaps"],
        "segment_evidence": segs,
        "findings": [
            {"code": f["code"], "severity": f["severity"],
             "segment_index": f.get("segment_index"),
             "range": f.get("range")}
            for f in report["findings"]
        ],
    }


def _run_streaming(case, tmp: Path, chunk: int = 64 * 1024,
                   seed_cache: int = 256 * 1024) -> tuple[dict, bytes]:
    """把夹具字节落到临时文件，跑流式审计，返回 (报告, 重建新镜像字节)。"""
    case_dir = tmp / f"case-{case.name}-{chunk}-{seed_cache}"
    case_dir.mkdir(parents=True, exist_ok=True)
    old_p = case_dir / "old.bin"
    patch_p = case_dir / "patch.dua"
    out_p = case_dir / "new.bin"
    old_p.write_bytes(case.old)
    patch_p.write_bytes(case.patch)
    manifest = Manifest.from_dict(case.auth, source=f"<fixture:{case.name}>")
    report = audit_files(old_p, patch_p, manifest, out_p,
                         chunk_size=chunk, ref_seed_cache_max=seed_cache)
    return report, out_p.read_bytes()


def _auth_map(report: dict) -> dict[int, str | None]:
    out: dict[int, str | None] = {}
    for s in report["segment_evidence"]:
        ev = s["auth_evidence"]
        out[s["index"]] = ev.get("item_id") if ev["verdict"] == "matched" else None
    return out


def _assert_expectations(test: unittest.TestCase, case, report: dict) -> None:
    exp = case.expects
    if "status" in exp:
        test.assertEqual(report["status"], exp["status"],
                         msg=f"{case.name}: status mismatch; "
                             f"findings={json.dumps(report['findings'], ensure_ascii=False)}")
    if "old_size" in exp:
        test.assertEqual(report["summary"]["old_size"], exp["old_size"])
    if "new_size" in exp:
        test.assertEqual(report["summary"]["new_size"], exp["new_size"])
    if "block_count" in exp:
        test.assertEqual(report["summary"]["block_count"], exp["block_count"])
    if "changed" in exp:
        got = [[r["start"], r["end"]] for r in report["changed_ranges"]]
        test.assertEqual(got, exp["changed"], msg=f"{case.name} changed ranges")
    if "inserted" in exp:
        got = [[r["start"], r["end"]] for r in report["inserted_ranges"]]
        test.assertEqual(got, exp["inserted"], msg=f"{case.name} inserted ranges")
    if "deleted" in exp:
        got = [{"start": r["start"], "end": r["end"], "auth_ids": r["auth_ids"]}
               for r in report["deleted_ranges"]]
        test.assertEqual(got, exp["deleted"], msg=f"{case.name} deleted ranges")
    if "unchanged_covered" in exp:
        got = [
            {"start": r["start"], "end": r["end"], "auth_id": r["auth_id"],
             "segment_indices": r["segment_indices"]}
            for r in report["unchanged_covered_ranges"]
        ]
        test.assertEqual(got, exp["unchanged_covered"],
                         msg=f"{case.name} unchanged-covered")
    if "auth_matches" in exp:
        test.assertEqual(_auth_map(report),
                         {int(k): v for k, v in exp["auth_matches"].items()},
                         msg=f"{case.name} auth matches")
    if "gap_segments" in exp:
        test.assertEqual([g["segment_index"] for g in report["provenance_gaps"]],
                         exp["gap_segments"], msg=f"{case.name} gaps")
    if "gap_block_indices" in exp:
        test.assertEqual([g["block_index"] for g in report["provenance_gaps"]],
                         exp["gap_block_indices"])
    if "gap_ranges" in exp:
        test.assertEqual([g["output_range"] for g in report["provenance_gaps"]],
                         exp["gap_ranges"])
    if "gap_verdict" in exp:
        test.assertTrue(all(g["verdict"] == exp["gap_verdict"]
                            for g in report["provenance_gaps"]))
    if "gap_overlap_auth_ids" in exp:
        gaps = report["provenance_gaps"]
        test.assertEqual(len(gaps), 1)
        ids = [o["id"] for o in gaps[0]["overlapping_items"]]
        test.assertEqual(ids, exp["gap_overlap_auth_ids"])
        test.assertTrue(
            "Adjacent items must not be merged" in gaps[0]["reason"]
            or "不得合并" in json.dumps(gaps[0], ensure_ascii=False)
        )
    if "segment_comparison" in exp:
        for idx_s, want in exp["segment_comparison"].items():
            seg = report["segment_evidence"][int(idx_s)]
            for key, val in want.items():
                test.assertEqual(seg["comparison"][key], val,
                                msg=f"{case.name} seg{idx_s}.{key}")
    if "ref_source" in exp:
        want = exp["ref_source"]
        seg = report["segment_evidence"][want["segment_index"]]
        src = seg["source"]
        for key in ("ref_offset", "length", "distance", "self_extending"):
            test.assertEqual(src[key], want[key], msg=f"{case.name} ref.{key}")
    if "distinct_auth_evidence_ids" in exp:
        ids = sorted({s["auth_evidence"].get("item_id")
                      for s in report["segment_evidence"]
                      if s["auth_evidence"]["verdict"] == "matched"})
        test.assertEqual(ids, sorted(exp["distinct_auth_evidence_ids"]))
    if exp.get("patch_fully_consumed"):
        # 读取量计数只在流式报告中；解释器以“恰好解析到 EOF”保证全量消费。
        if "measurements" in report:
            m = report["measurements"]
            patch_size = report["inputs"]["patch_size"]
            test.assertEqual(m["patch_bytes_read"], patch_size)


# ---------------------------------------------------------------------------
# 双引擎对照：全部小夹具
# ---------------------------------------------------------------------------

class IndependentInterpreterVsStreaming(unittest.TestCase):
    def test_all_positive_fixtures_agree(self):
        cases = [c for c in build_cases() if c.expect_error is None]
        self.assertGreaterEqual(len(cases), 7)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for case in cases:
                with self.subTest(case=case.name):
                    manifest = Manifest.from_dict(case.auth,
                                                  source=f"<fixture:{case.name}>")
                    interp = interpret(case.old, case.patch, manifest)
                    _assert_expectations(self, case, interp.report)

                    # 默认分块流式对照
                    report, out_bytes = _run_streaming(case, tmp / case.name)
                    _assert_expectations(self, case, report)
                    self.assertEqual(out_bytes, interp.output,
                                     msg=f"{case.name} output bytes differ")
                    self.assertEqual(
                        _project_report(report), _project_report(interp.report),
                        msg=f"{case.name} report divergence",
                    )
                    self.assertEqual(report["output_sha256"],
                                      interp.report["output_sha256"])

                    # 极端分块 + 极小 REF 缓存：压测跨块/跨 chunk 自扩展
                    for chunk, cache in ((3, 1), (2, 100), (1, 64 * 1024)):
                        r2, out2 = _run_streaming(
                            case, tmp / f"{case.name}-stress-{chunk}-{cache}",
                            chunk=chunk, seed_cache=cache,
                        )
                        self.assertEqual(out2, interp.output,
                                         msg=f"{case.name} chunk={chunk} cache={cache}")
                        self.assertEqual(
                            _project_report(r2), _project_report(interp.report),
                            msg=f"{case.name} stress report chunk={chunk} cache={cache}",
                        )

    def test_error_cases_both_engines_reject_same_code(self):
        for case in [c for c in build_cases() if c.expect_error]:
            with self.subTest(case=case.name):
                manifest = Manifest.from_dict(case.auth)
                with self.assertRaises(AuditError) as cm:
                    interpret(case.old, case.patch, manifest)
                self.assertEqual(cm.exception.code, case.expect_error)

                with tempfile.TemporaryDirectory() as td:
                    tmp = Path(td)
                    old_p = tmp / "old.bin"
                    patch_p = tmp / "patch.dua"
                    old_p.write_bytes(case.old)
                    patch_p.write_bytes(case.patch)
                    with self.assertRaises(AuditError) as cm2:
                        audit_files(old_p, patch_p, manifest, tmp / "new.bin")
                    self.assertEqual(cm2.exception.code, case.expect_error)


# ---------------------------------------------------------------------------
# 验收要求的四个指定场景（显式命名，便于验收映射）
# ---------------------------------------------------------------------------

class RequiredAcceptanceScenarios(unittest.TestCase):
    def _case(self, name: str):
        return next(c for c in build_cases() if c.name == name)

    def test_01_old_size_shrink_reports_deletion(self):
        case = self._case("shrink_old")
        manifest = Manifest.from_dict(case.auth)
        result = interpret(case.old, case.patch, manifest)
        r = result.report
        # 实际变化只有 [20,28)
        self.assertEqual([g["start"] for g in r["changed_ranges"]], [20])
        self.assertEqual([g["end"] for g in r["changed_ranges"]], [28])
        # 删除类别独立报告，且定位到被删授权尾部
        self.assertEqual(r["deleted_ranges"], [
            {"start": 40, "end": 64, "bytes": 24, "auth_ids": ["AUTH-TAIL"]}
        ])
        # 活动保护区内两段相同覆盖仍被单独报告
        covered = {(x["start"], x["end"]): x["auth_id"]
                   for x in r["unchanged_covered_ranges"]}
        self.assertEqual(covered[(0, 20)], "AUTH-ACTIVE")
        self.assertEqual(covered[(28, 40)], "AUTH-ACTIVE")
        # 每段都有唯一授权证据
        self.assertTrue(all(s["auth_evidence"]["unique"]
                            for s in r["segment_evidence"]))

    def test_02_same_bytes_at_junction_are_covered_unchanged(self):
        case = self._case("junction_same_bytes")
        r = interpret(case.old, case.patch,
                      Manifest.from_dict(case.auth)).report
        # 变化区间不包含交界处相同字节
        self.assertEqual([[x["start"], x["end"]] for x in r["changed_ranges"]],
                         [[20, 28]])
        # 交界两侧的相同字节可逐段举证归属于那条 16B LITERAL 段（segment 1）
        junction_parts = sorted(
            (p["start"], p["end"])
            for x in r["unchanged_covered_ranges"]
            for p in x["segment_parts"]
            if p["segment_index"] == 1
        )
        self.assertEqual(junction_parts, [(16, 20), (28, 32)])
        seg1 = r["segment_evidence"][1]
        self.assertEqual(seg1["comparison"]["changed_bytes"], 8)
        self.assertEqual(seg1["comparison"]["equal_bytes"], 8)

    def test_03_two_authorizations_touch_only_at_endpoint(self):
        case = self._case("adjacent_auth_endpoint")
        r = interpret(case.old, case.patch,
                      Manifest.from_dict(case.auth)).report
        evidence = [(s["index"], s["auth_evidence"].get("item_id"))
                    for s in r["segment_evidence"]]
        self.assertEqual(evidence, [(0, "AUTH-LEFT"), (1, "AUTH-RIGHT")])
        # 匹配器层面：端点相接的两项不得合并
        manifest = Manifest.from_dict(case.auth)
        self.assertEqual(manifest.match(0, 16).item.id, "AUTH-LEFT")
        self.assertEqual(manifest.match(16, 32).item.id, "AUTH-RIGHT")
        cross = manifest.match(0, 32)
        self.assertEqual(cross.verdict, "unauthorized")
        self.assertIsNone(cross.item)
        self.assertEqual(sorted(it.id for it in cross.overlapping),
                         ["AUTH-LEFT", "AUTH-RIGHT"])

        # 跨接缝单段的夹具必须被判违规，且报告两类结论并存
        cross_case = self._case("adjacent_cross_boundary")
        cr = interpret(cross_case.old, cross_case.patch,
                        Manifest.from_dict(cross_case.auth)).report
        self.assertEqual(cr["status"], "violations")
        self.assertEqual(len(cr["provenance_gaps"]), 1)
        gap = cr["provenance_gaps"][0]
        self.assertEqual(gap["output_range"], [0, 32])
        self.assertEqual(sorted(o["id"] for o in gap["overlapping_items"]),
                         ["AUTH-LEFT", "AUTH-RIGHT"])
        # 全段碰巧未变 -> 两个授权项各自的 covered-unchanged 证据仍在
        self.assertEqual(sorted((x["auth_id"], x["start"], x["end"])
                                for x in cr["unchanged_covered_ranges"]),
                         [("AUTH-LEFT", 0, 16), ("AUTH-RIGHT", 16, 32)])

    def test_04_unauthorized_write_found_in_last_block(self):
        case = self._case("last_block_unauthorized")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report, _ = _run_streaming(case, tmp / "case")
        self.assertEqual(report["summary"]["block_count"], 3)
        self.assertEqual(report["status"], "violations")
        self.assertEqual(len(report["provenance_gaps"]), 1)
        gap = report["provenance_gaps"][0]
        self.assertEqual(gap["block_index"], 2)  # 最后一个块
        self.assertEqual(gap["output_range"], [32, 48])
        self.assertEqual(gap["verdict"], "unauthorized")
        # 流式审计读完全部补丁字节（没有在前面块提前停止）
        self.assertEqual(report["measurements"]["patch_bytes_read"],
                         report["inputs"]["patch_size"])
        # 前两块的授权证据仍然各自唯一
        self.assertEqual(_auth_map(report),
                         {0: "AUTH-B0", 1: "AUTH-B1", 2: None})

    def test_05_ref_self_extend_canonical_bytes(self):
        case = self._case("ref_self_extend")
        result = interpret(case.old, case.patch,
                           Manifest.from_dict(case.auth))
        self.assertEqual(result.output, b"ABCD" * 4)
        seg = result.report["segment_evidence"][1]["source"]
        self.assertTrue(seg["self_extending"])
        self.assertEqual(seg["distance"], 4)
        # 手工逐字节语义：L=4, d=4, n=12 => W=ABCD 循环 3 次
        self.assertEqual(result.output[4:], b"ABCD" * 3)


# ---------------------------------------------------------------------------
# 清单匹配的额外边界
# ---------------------------------------------------------------------------

class AuthMatcherEdgeCases(unittest.TestCase):
    def test_overlapping_items_are_ambiguous(self):
        m = Manifest.from_dict({"items": [
            {"id": "A", "start": 0, "end": 16},
            {"id": "B", "start": 8, "end": 24},
        ]})
        self.assertEqual(m.match(0, 8).verdict, "matched")
        self.assertEqual(m.match(0, 8).item.id, "A")
        mid = m.match(8, 16)
        self.assertEqual(mid.verdict, "ambiguous")
        self.assertEqual(sorted(it.id for it in mid.containing), ["A", "B"])

    def test_duplicate_ids_rejected(self):
        with self.assertRaises(Exception):
            Manifest.from_dict({"items": [
                {"id": "X", "start": 0, "end": 1},
                {"id": "X", "start": 1, "end": 2},
            ]})

    def test_endpoint_touch_is_not_overlap(self):
        m = Manifest.from_dict({"items": [
            {"id": "A", "start": 0, "end": 10},
            {"id": "B", "start": 10, "end": 20},
        ]})
        # 与授权项自身等长且对齐的段：各自唯一命中
        self.assertEqual(m.match(0, 10).item.id, "A")
        self.assertEqual(m.match(10, 20).item.id, "B")
        # 接缝处的零长度相交不计 overlap_bytes；跨两项的段与两项都实质相交，
        # 且不存在唯一包含项（相邻项不得合并）。
        self.assertEqual(m.items[0].overlap(10, 10), 0)
        self.assertEqual(m.items[1].overlap(10, 10), 0)
        cross = m.match(0, 20)
        self.assertEqual(cross.verdict, "unauthorized")
        self.assertEqual(sorted(it.id for it in cross.overlapping), ["A", "B"])


# ---------------------------------------------------------------------------
# 磁盘小夹具往返 + CLI 冒烟
# ---------------------------------------------------------------------------

class MaterializedFixturesAndCli(unittest.TestCase):
    def test_materialize_and_stream_from_disk(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "fixtures"
            dirs = materialize(root)
            self.assertEqual(len(dirs), len(build_cases()))
            for case in build_cases():
                d = root / case.name
                self.assertTrue((d / "old.bin").exists())
                self.assertTrue((d / "patch.dua").exists())
                self.assertTrue((d / "auth.json").exists())
                if case.expect_error:
                    continue
                manifest = Manifest.load(d / "auth.json")
                report = audit_files(d / "old.bin", d / "patch.dua", manifest,
                                     d / "new.bin")
                interp = interpret(case.old, case.patch, manifest)
                self.assertEqual(report["output_sha256"],
                                 interp.report["output_sha256"],
                                 msg=case.name)

    def test_cli_audit_exit_codes_and_report(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "fixtures"
            materialize(root)
            env = os.environ.copy()
            env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")

            ok_dir = root / "shrink_old"
            report_p = Path(td) / "ok-report.json"
            proc = subprocess.run(
                [sys.executable, "-m", "delta_audit.cli", "audit",
                 "--old", str(ok_dir / "old.bin"),
                 "--patch", str(ok_dir / "patch.dua"),
                 "--auth", str(ok_dir / "auth.json"),
                 "--report", str(report_p),
                 "--new-out", str(Path(td) / "shrink.new.bin")],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            report = json.loads(report_p.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "ok")
            self.assertTrue((Path(td) / "shrink.new.bin").exists())

            bad_dir = root / "last_block_unauthorized"
            bad_report = Path(td) / "bad-report.json"
            proc2 = subprocess.run(
                [sys.executable, "-m", "delta_audit.cli", "audit",
                 "--old", str(bad_dir / "old.bin"),
                 "--patch", str(bad_dir / "patch.dua"),
                 "--auth", str(bad_dir / "auth.json"),
                 "--report", str(bad_report)],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc2.returncode, 3,
                             msg=proc2.stderr + proc2.stdout)
            bad = json.loads(bad_report.read_text(encoding="utf-8"))
            self.assertEqual(bad["status"], "violations")
            self.assertEqual(bad["provenance_gaps"][0]["segment_index"], 2)


# ---------------------------------------------------------------------------
# 大规模受控内存 / 读取量测量（独立子进程）
# ---------------------------------------------------------------------------

class LargeImageMeasurement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workdir = Path(tempfile.mkdtemp(prefix="duda-large-"))

    def _run(self, scenario: str) -> dict:
        result = bench.run_scenario_subprocess(scenario, self.workdir, timeout=600)
        if not result["ok"]:
            self.fail(
                f"{scenario} benchmark checks failed:\n"
                + json.dumps(result, ensure_ascii=False, indent=2)[:6000]
            )
        return result

    def test_large_image_single_segment_change(self):
        r = self._run("large_change")
        m = r["measurements"]
        mem = m["memory"]
        # 读取量与构造精确吻合（见 bench 计数器断言），这里固化关键数字
        self.assertEqual(m["old_verify_bytes"], 16 * 1024 * 1024)
        self.assertEqual(m["old_source_bytes"], 16 * 1024 * 1024 - 64)
        self.assertEqual(m["output_written_bytes"], 16 * 1024 * 1024)
        # 受控内存：数据路径 Python 跟踪峰值远小于镜像尺寸
        self.assertLess(mem["python_traced_peak_bytes"], 16 * 1024 * 1024)
        self.assertLess(mem["peak_working_set_bytes"], 128 * 1024 * 1024)
        print(f"\n[bench] large_change: py_peak={mem['python_traced_peak_bytes']}B "
              f"ws_peak={mem['peak_working_set_bytes']}B "
              f"old_read_total={m['old_bytes_read_total']}B "
              f"elapsed={m['elapsed_seconds']:.2f}s")

    def test_long_output_back_reference(self):
        r = self._run("long_ref")
        m = r["measurements"]
        mem = m["memory"]
        self.assertEqual(m["output_ref_logical_bytes"], 5_000_000)
        self.assertEqual(m["output_ref_file_read_bytes"], 5_000_000)
        self.assertEqual(m["output_written_bytes"], 8_000_000)
        self.assertLess(mem["python_traced_peak_bytes"], 16 * 1024 * 1024)
        self.assertLess(mem["peak_working_set_bytes"], 128 * 1024 * 1024)
        print(f"\n[bench] long_ref: py_peak={mem['python_traced_peak_bytes']}B "
              f"ws_peak={mem['peak_working_set_bytes']}B "
              f"output_ref_read={m['output_ref_file_read_bytes']}B "
              f"elapsed={m['elapsed_seconds']:.2f}s")

    def test_long_self_extending_reference_amplifies_without_reading_image(self):
        r = self._run("long_self_extend")
        m = r["measurements"]
        mem = m["memory"]
        # 16MiB 逻辑扩展仅来自 64B 距离窗口的一次文件回读 + 循环复用
        self.assertEqual(m["output_ref_logical_bytes"], 16 * 1024 * 1024)
        self.assertEqual(m["output_ref_file_read_bytes"], 64)
        self.assertLess(mem["python_traced_peak_bytes"], 16 * 1024 * 1024)
        self.assertLess(mem["peak_working_set_bytes"], 128 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main(verbosity=2)

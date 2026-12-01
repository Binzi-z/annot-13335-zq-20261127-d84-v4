"""大镜像单段变更 / 长输出回引用的受控内存与读取量测量。

每个场景在**独立子进程**中运行（``python -m delta_audit.bench --scenario X``），
保证 PSAPI 工作集峰值与 tracemalloc 峰值只反映该场景的流式审计过程。
子进程打印一行 ``BENCH_RESULT <json>``；``run_scenario_subprocess`` 解析它。

场景：

* ``large_change``      16 MiB 旧镜像，补丁由两段 OLD 拷贝覆盖绝大部分，
                          仅 64B LITERAL 单段变更；
* ``long_ref``          8 MB 镜像：3 MB OLD 前缀 + 5 MB REF 回引
                          （距离窗口 3 MB，走大窗口跨度读取路径）；
* ``long_self_extend``  256 KiB 旧镜像 + 64B 种子 + 16 MiB 重叠 REF
                          （距离 64B，循环自扩展；文件回读仅 64B）。

全部输入由确定性公式生成，只使用标准库，不接触真实固件。
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .auth import Manifest
from .interpreter import interpret
from .streaming import audit_files

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ("large_change", "long_ref", "long_self_extend")

PY_PEAK_CAP = 32 * 1024 * 1024      # Python 跟踪峰值上限（数据路径应为 MB 级）
WS_PEAK_CAP = 160 * 1024 * 1024     # 进程工作集峰值上限（含解释器基线）


# ---------------------------------------------------------------------------
# 确定性旧镜像写入
# ---------------------------------------------------------------------------

def _write_periodic(path: Path, size: int, table: bytes) -> None:
    """按周期表写 size 字节（分块，不在内存构造整图）；表长须为 2 的幂。"""
    mask = len(table) - 1
    if len(table) & mask != 0:
        raise ValueError("period table length must be a power of two")
    path.parent.mkdir(parents=True, exist_ok=True)
    chunk = 1 << 20
    with open(path, "wb") as f:
        for off in range(0, size, chunk):
            n = min(chunk, size - off)
            f.write(bytes(table[(off + j) & mask] for j in range(n)))


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _prefix_equal(path_a: Path, path_b: Path, n: int) -> bool:
    """分块比较两个文件的前 n 字节（测量后的独立校验，不载入整图）。"""
    with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
        remaining = n
        while remaining > 0:
            c = min(1 << 20, remaining)
            if fa.read(c) != fb.read(c):
                return False
            remaining -= c
    return True


def _check_cyclic_tail(new_f: Any, window: bytes, tail_len: int,
                        window_len: int) -> dict[str, Any]:
    """独立按循环公式校验 REF 产出的尾部（不调用审计器 REF 代码）。"""
    chunk = 1 << 20
    checked = 0
    p = 0
    while checked < tail_len:
        c = min(chunk, tail_len - checked)
        got = new_f.read(c)
        if len(got) != c:
            return {"ok": False, "error": f"short read at tail {checked}"}
        phase = p % window_len
        repeats = (phase + c + window_len - 1) // window_len
        expected = (window * repeats)[phase:phase + c]
        if got != expected:
            for j in range(c):
                if got[j] != expected[j]:
                    return {
                        "ok": False,
                        "error": (
                            f"cyclic mismatch at tail offset {checked + j} "
                            f"(global {p + j})"
                        ),
                    }
        checked += c
        p += c
    return {"ok": True, "checked_bytes": checked}


# ---------------------------------------------------------------------------
# 场景构造
# ---------------------------------------------------------------------------

def build_scenario(name: str, workdir: str | Path) -> dict[str, Any]:
    d = Path(workdir) / name
    d.mkdir(parents=True, exist_ok=True)
    old_p = d / "old.bin"
    patch_p = d / "patch.dua"
    auth_p = d / "auth.json"

    if name == "large_change":
        old_size = 16 * 1024 * 1024
        table256 = bytes((i * 7 + 3) & 0xFF for i in range(256))
        with open(old_p, "wb") as f:
            block = table256 * 4096  # 1 MiB
            for _ in range(old_size // len(block)):
                f.write(block)
        change_off = 8 * 1024 * 1024
        change_len = 64
        change = b"\x00" * change_len  # 数学上与 old[change_off:+64] 全不同
        # 手工装配补丁，构造期也不把 16MiB 旧镜像读入内存。
        patch_bytes = _build_large_change_patch(
            old_p, old_size, change_off, change,
        )
        patch_p.write_bytes(patch_bytes)
        auth = {
            "manifest_format": "dupa-auth/1",
            "items": [{"id": "AUTH-BIG", "start": 0, "end": old_size,
                       "note": "16MiB 教学镜像单一授权项"}],
        }
        auth_p.write_text(json.dumps(auth, ensure_ascii=False), encoding="utf-8")
        return {
            "name": name, "dir": str(d), "old": str(old_p), "patch": str(patch_p),
            "auth": str(auth_p), "new": str(d / "new.bin"),
            "params": {"old_size": old_size, "change_off": change_off,
                       "change_len": change_len, "change": "zeros"},
        }

    if name == "long_ref":
        old_size = 8_000_000
        table = bytes((j * 37 + 11) & 0xFF for j in range(4096))
        _write_periodic(old_p, old_size, table)
        prefix = 3_000_000
        ref_len = old_size - prefix
        patch_bytes = _build_two_segment_patch(
            old_p, [("old", 0, prefix), ("ref", 0, ref_len)], old_size,
        )
        patch_p.write_bytes(patch_bytes)
        auth = {
            "manifest_format": "dupa-auth/1",
            "items": [{"id": "AUTH-REF8M", "start": 0, "end": old_size,
                       "note": "8MB 长回引用测量授权"}],
        }
        auth_p.write_text(json.dumps(auth, ensure_ascii=False), encoding="utf-8")
        return {
            "name": name, "dir": str(d), "old": str(old_p), "patch": str(patch_p),
            "auth": str(auth_p), "new": str(d / "new.bin"),
            "params": {"old_size": old_size, "prefix": prefix, "ref_off": 0,
                       "ref_len": ref_len, "distance": prefix},
        }

    if name == "long_self_extend":
        old_size = 256 * 1024
        seed = bytes(range(64))
        table = seed  # 旧镜像 = SEED 周期重复，使分类游程极少
        _write_periodic(old_p, old_size, table)
        ref_len = 16 * 1024 * 1024
        patch_bytes = _build_two_segment_patch(
            old_p, [("lit", seed), ("ref", 0, ref_len)], 64 + ref_len,
        )
        patch_p.write_bytes(patch_bytes)
        auth = {
            "manifest_format": "dupa-auth/1",
            "items": [{"id": "AUTH-SELF16M", "start": 0, "end": 64 + ref_len,
                       "note": "16MiB 自扩展回引用测量授权"}],
        }
        auth_p.write_text(json.dumps(auth, ensure_ascii=False), encoding="utf-8")
        return {
            "name": name, "dir": str(d), "old": str(old_p), "patch": str(patch_p),
            "auth": str(auth_p), "new": str(d / "new.bin"),
            "params": {"old_size": old_size, "seed_len": len(seed),
                       "ref_off": 0, "ref_len": ref_len, "distance": len(seed)},
        }

    raise ValueError(f"unknown scenario {name}")


# ---------------------------------------------------------------------------
# 不把整幅旧镜像读入内存的补丁装配（钉摘要流式计算）
# ---------------------------------------------------------------------------

def _pin_header(old_path: Path, new_size: int) -> bytes:
    h = hashlib.sha256()
    size = 0
    with open(old_path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
            size += len(b)
    from .format import pack_header
    return pack_header(size, h.digest(), new_size)


def _frame(instructions: bytes) -> bytes:
    from .format import BLOCK_LEN_STRUCT
    return BLOCK_LEN_STRUCT.pack(len(instructions)) + instructions


def _build_large_change_patch(old_path: Path, old_size: int,
                              change_off: int, change: bytes) -> bytes:
    from .format import OP_LITERAL, OP_OLD_COPY, U32, U64
    instr = b""
    instr += bytes([OP_OLD_COPY]) + U64.pack(0) + U32.pack(change_off)
    instr += bytes([OP_LITERAL]) + U32.pack(len(change)) + change
    tail_off = change_off + len(change)
    instr += bytes([OP_OLD_COPY]) + U64.pack(tail_off) + U32.pack(old_size - tail_off)
    return _pin_header(old_path, old_size) + _frame(instr)


def _build_two_segment_patch(old_path: Path, steps: list[tuple[Any, ...]],
                             new_size: int) -> bytes:
    from .format import OP_LITERAL, OP_OLD_COPY, OP_REF_COPY, U32, U64
    instr = b""
    for step in steps:
        kind = step[0]
        if kind == "old":
            _, off, n = step
            instr += bytes([OP_OLD_COPY]) + U64.pack(off) + U32.pack(n)
        elif kind == "ref":
            _, off, n = step
            instr += bytes([OP_REF_COPY]) + U64.pack(off) + U32.pack(n)
        elif kind == "lit":
            _, data = step
            instr += bytes([OP_LITERAL]) + U32.pack(len(data)) + data
        else:
            raise ValueError(step)
    return _pin_header(old_path, new_size) + _frame(instr)


# ---------------------------------------------------------------------------
# 场景执行 + 独立校验
# ---------------------------------------------------------------------------

def run_scenario(name: str, workdir: str | Path) -> dict[str, Any]:
    spec = build_scenario(name, workdir)
    manifest = Manifest.load(spec["auth"])
    report = audit_files(
        spec["old"], spec["patch"], manifest, spec["new"],
        chunk_size=64 * 1024, ref_seed_cache_max=256 * 1024,
    )
    m = report["measurements"]
    checks: dict[str, Any] = {}
    p = spec["params"]

    # 输出文件哈希应与审计器边写边算的摘要一致（独立哈希一遍）。
    checks["output_sha_matches_file"] = (
        _hash_file(Path(spec["new"])) == report["output_sha256"]
    )
    checks["output_size"] = Path(spec["new"]).stat().st_size

    if name == "large_change":
        checks["status_ok"] = report["status"] == "ok"
        checks["changed_ranges"] = [
            [r["start"], r["end"]] for r in report["changed_ranges"]
        ] == [[p["change_off"], p["change_off"] + p["change_len"]]]
        checks["changed_bytes"] = report["summary"]["changed_bytes"] == p["change_len"]
        checks["prefix_unchanged"] = _prefix_equal(
            Path(spec["new"]), Path(spec["old"]), p["change_off"]
        )
        with open(spec["new"], "rb") as f:
            f.seek(p["change_off"])
            checks["change_region_zeros"] = f.read(p["change_len"]) == b"\x00" * p["change_len"]
        checks["counters"] = {
            "old_verify": m["old_verify_bytes"] == p["old_size"],
            "old_source": m["old_source_bytes"] == p["old_size"] - p["change_len"],
            "old_compare": m["old_compare_bytes"] == p["old_size"],
            "output_written": m["output_written_bytes"] == p["old_size"],
            "patch_full_read": m["patch_bytes_read"] == Path(spec["patch"]).stat().st_size,
        }

    elif name == "long_ref":
        checks["status_ok"] = report["status"] == "ok"
        checks["counters"] = {
            "old_verify": m["old_verify_bytes"] == p["old_size"],
            "old_source": m["old_source_bytes"] == p["prefix"],
            "old_compare": m["old_compare_bytes"] == p["old_size"],
            "output_written": m["output_written_bytes"] == p["old_size"],
            "ref_logical": m["output_ref_logical_bytes"] == p["ref_len"],
            "ref_file_read": m["output_ref_file_read_bytes"] == p["ref_len"],
        }
        # 独立循环校验：前缀等于旧镜像前缀；尾部 = W=old[0:prefix] 的循环。
        window = Path(spec["old"]).read_bytes()[:p["prefix"]]
        with open(spec["new"], "rb") as f:
            prefix_got = f.read(p["prefix"])
            checks["prefix_matches_old"] = prefix_got == window
            tail_check = _check_cyclic_tail(f, window, p["ref_len"], p["prefix"])
        checks["tail_cyclic"] = tail_check

    elif name == "long_self_extend":
        checks["status_ok"] = report["status"] == "ok"
        checks["counters"] = {
            "output_written": m["output_written_bytes"] == p["seed_len"] + p["ref_len"],
            "ref_logical": m["output_ref_logical_bytes"] == p["ref_len"],
            "ref_file_read_only_seed": m["output_ref_file_read_bytes"] == p["seed_len"],
        }
        seed = bytes(range(64))
        with open(spec["new"], "rb") as f:
            checks["seed_prefix"] = f.read(64) == seed
            tail_check = _check_cyclic_tail(f, seed, p["ref_len"], len(seed))
        checks["tail_cyclic"] = tail_check

    # 独立字节解释器对同一场景做 oracle 对照（在计量采样之后运行，
    # 不影响已记录的流式内存峰值）。
    old_bytes = Path(spec["old"]).read_bytes()
    patch_bytes = Path(spec["patch"]).read_bytes()
    interp = interpret(old_bytes, patch_bytes, manifest,
                       old_path=spec["old"], patch_path=spec["patch"])
    checks["interpreter_sha_match"] = interp.report["output_sha256"] == report["output_sha256"]
    checks["interpreter_status_match"] = interp.report["status"] == report["status"]
    checks["interpreter_changed_match"] = (
        interp.report["changed_ranges"] == report["changed_ranges"]
    )

    mem = m["memory"]
    checks["memory_within_caps"] = (
        (mem.get("python_traced_peak_bytes") or 0) < PY_PEAK_CAP
        and (mem.get("peak_working_set_bytes") or 0) < WS_PEAK_CAP
    )

    def _check_passed(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, dict):
            return bool(value.get("ok", False))
        return bool(value)

    # counters 是 {名称: bool}；其余 dict 检查（tail_cyclic）自带 ok。
    counter_checks = checks.pop("counters")
    ok = all(_check_passed(v) for k, v in checks.items())
    ok = ok and all(bool(v) for v in counter_checks.values())
    checks["counters"] = counter_checks

    return {
        "scenario": name,
        "workdir": spec["dir"],
        "params": p,
        "ok": ok,
        "checks": checks,
        "measurements": m,
        "thresholds": {
            "python_traced_peak_bytes_max": PY_PEAK_CAP,
            "peak_working_set_bytes_max": WS_PEAK_CAP,
        },
        "summary": report["summary"],
        "report_path": None,
    }


def run_scenario_subprocess(name: str, workdir: str | Path,
                            timeout: int = 600) -> dict[str, Any]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-m", "delta_audit.bench",
         "--scenario", name, "--workdir", str(Path(workdir))],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=timeout,
    )
    if proc.returncode != 0:
        # 场景自检失败时子进程按约定退出 2，但仍会打印 BENCH_RESULT；
        # 先尝试解析结果交给调用方断言，只有崩溃/无结果行才抛异常。
        for line in reversed(proc.stdout.splitlines()):
            if line.startswith("BENCH_RESULT "):
                return json.loads(line[len("BENCH_RESULT "):])
        raise RuntimeError(
            f"bench scenario {name} subprocess failed ({proc.returncode})\n"
            f"STDOUT:\n{proc.stdout[-2000:]}\nSTDERR:\n{proc.stderr[-4000:]}"
        )
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("BENCH_RESULT "):
            return json.loads(line[len("BENCH_RESULT "):])
    raise RuntimeError(f"bench scenario {name} produced no BENCH_RESULT line:\n"
                       f"{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")


def run_all_via_subprocess(workdir: str | Path) -> list[dict[str, Any]]:
    return [run_scenario_subprocess(name, workdir) for name in SCENARIOS]


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="DUDA large-image measurement")
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument("--all", action="store_true", help="run all in subprocesses")
    parser.add_argument("--workdir", default=str(ROOT / "artifacts" / "bench-work"))
    args = parser.parse_args(argv)

    if args.all:
        results = run_all_via_subprocess(args.workdir)
        print(json.dumps({"results": results}, ensure_ascii=False, indent=2))
        return 0 if all(r["ok"] for r in results) else 2
    if not args.scenario:
        parser.error("either --scenario or --all is required")
    result = run_scenario(args.scenario, args.workdir)
    print("BENCH_RESULT " + json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

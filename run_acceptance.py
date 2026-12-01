#!/usr/bin/env python3
"""一键验收：物化小夹具 -> 运行全部 unittest（含双引擎对照与大镜像测量）
-> 汇总基准结果 -> 写 artifacts/acceptance_report.json。

用法：``python run_acceptance.py``
"""

from __future__ import annotations

import json
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from delta_audit.bench import run_all_via_subprocess  # noqa: E402
from delta_audit.fixtures import materialize  # noqa: E402


def run_tests() -> tuple[bool, dict]:
    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    started = time.perf_counter()
    result = runner.run(suite)
    elapsed = time.perf_counter() - started
    info = {
        "elapsed_seconds": round(elapsed, 2),
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "successful": result.wasSuccessful(),
    }
    return result.wasSuccessful(), info


def main() -> int:
    artifacts = ROOT / "artifacts"
    artifacts.mkdir(exist_ok=True)

    print("== [1/3] 物化教学夹具到 fixtures/ ==")
    dirs = materialize(ROOT / "fixtures")
    print(f"  {len(dirs)} fixture cases materialized")

    print("\n== [2/3] 运行验收测试套件 ==")
    tests_ok, test_info = run_tests()
    print(f"  tests: {test_info}")

    print("\n== [3/3] 大镜像 / 长回引用受控测量（独立子进程） ==")
    bench_results = run_all_via_subprocess(artifacts / "bench-work")
    bench_summary = []
    bench_ok = True
    for r in bench_results:
        m = r["measurements"]
        mem = m["memory"]
        bench_ok = bench_ok and bool(r["ok"])
        bench_summary.append({
            "scenario": r["scenario"],
            "ok": r["ok"],
            "python_traced_peak_bytes": mem.get("python_traced_peak_bytes"),
            "peak_working_set_bytes": mem.get("peak_working_set_bytes"),
            "old_bytes_read_total": m["old_bytes_read_total"],
            "output_written_bytes": m["output_written_bytes"],
            "output_ref_file_read_bytes": m["output_ref_file_read_bytes"],
            "output_ref_logical_bytes": m["output_ref_logical_bytes"],
            "elapsed_seconds": m["elapsed_seconds"],
            "checks": r["checks"],
        })
        print(f"  {r['scenario']:20s} ok={r['ok']} "
              f"py_peak={ (mem.get('python_traced_peak_bytes') or 0)/1048576:.2f}MiB "
              f"ws_peak={(mem.get('peak_working_set_bytes') or 0)/1048576:.2f}MiB")

    report = {
        "task": "DUDA 差分更新写入审计器验收",
        "date": time.strftime("%Y-%m-%d"),
        "python": sys.version.split()[0],
        "stdlib_only": True,
        "fixture_cases": [d.name for d in dirs],
        "tests": test_info,
        "benchmarks": bench_summary,
        "acceptance_passed": tests_ok and bench_ok,
    }
    out = artifacts / "acceptance_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(f"\n验收汇总写入 {out}")
    print(f"ACCEPTANCE {'PASSED' if report['acceptance_passed'] else 'FAILED'}")
    return 0 if report["acceptance_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

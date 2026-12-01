#!/usr/bin/env python3
"""运行大规模受控内存/读取量测量并打印表格、写出 artifacts/benchmark.json。

用法：``python tools/run_benchmark.py``
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from delta_audit.bench import SCENARIOS, run_all_via_subprocess  # noqa: E402


def main() -> int:
    workdir = ROOT / "artifacts" / "bench-work"
    results = run_all_via_subprocess(workdir)

    print()
    print(f"{'scenario':20s} {'ok':>5s} {'pyPeakMiB':>10s} {'wsPeakMiB':>10s} "
          f"{'oldReadMiB':>11s} {'outWriteMiB':>12s} {'refReadMiB':>11s} {'sec':>7s}")
    all_ok = True
    payload = []
    for r in results:
        m = r["measurements"]
        mem = m["memory"]
        ok = bool(r["ok"])
        all_ok = all_ok and ok
        row = {
            "scenario": r["scenario"],
            "ok": ok,
            "checks": r["checks"],
            "measurements": m,
            "summary": r["summary"],
        }
        payload.append(row)
        print(
            f"{r['scenario']:20s} {str(ok):>5s} "
            f"{(mem.get('python_traced_peak_bytes') or 0) / 1048576:10.2f} "
            f"{(mem.get('peak_working_set_bytes') or 0) / 1048576:10.2f} "
            f"{m['old_bytes_read_total'] / 1048576:11.2f} "
            f"{m['output_written_bytes'] / 1048576:12.2f} "
            f"{m['output_ref_file_read_bytes'] / 1048576:11.2f} "
            f"{m['elapsed_seconds']:7.2f}"
        )
        if not ok:
            print("  FAILED CHECKS:")
            print(json.dumps(r["checks"], ensure_ascii=False, indent=2)[:4000])

    out = ROOT / "artifacts" / "benchmark.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"scenarios": SCENARIOS, "results": payload},
                              ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(f"\nwrote {out}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""临时性能定位脚本：按尺寸计时流式审计与独立解释器（开发用）。"""
from __future__ import annotations

import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from delta_audit.auth import Manifest
from delta_audit.format import PatchBuilder
from delta_audit.interpreter import interpret
from delta_audit.streaming import audit_files


def main(size_mib: int) -> None:
    size = size_mib * 1024 * 1024
    work = ROOT / "artifacts" / "profile" / f"{size_mib}m"
    work.mkdir(parents=True, exist_ok=True)
    old_p = work / "old.bin"
    patch_p = work / "patch.dua"
    auth_p = work / "auth.json"
    new_p = work / "new.bin"

    table = bytes((i * 7 + 3) & 0xFF for i in range(256))
    old = table * (size // 256)
    old_p.write_bytes(old)
    ch = size // 2
    change = b"\x00" * 64
    b = PatchBuilder(old)
    b.old_copy(0, ch)
    b.literal(change)
    b.old_copy(ch + 64, size - ch - 64)
    patch_p.write_bytes(b.finish())
    auth_p.write_text(
        '{"manifest_format":"dupa-auth/1","items":[{"id":"A","start":0,"end":%d}]}' % size,
        encoding="utf-8",
    )
    manifest = Manifest.load(auth_p)

    t0 = time.perf_counter()
    report = audit_files(old_p, patch_p, manifest, new_p, chunk_size=64 * 1024)
    t_audit = time.perf_counter() - t0
    m = report["measurements"]
    print(f"[size={size_mib}MiB] audit {t_audit:.2f}s "
          f"py_peak={m['memory'].get('python_traced_peak_bytes')} "
          f"ws_peak={m['memory'].get('peak_working_set_bytes')} "
          f"runs={len(report['changed_ranges'])}", flush=True)

    t0 = time.perf_counter()
    interp = interpret(old, patch_p.read_bytes(), manifest)
    t_interp = time.perf_counter() - t0
    print(f"[size={size_mib}MiB] interpret {t_interp:.2f}s "
          f"sha_match={interp.report['output_sha256'] == report['output_sha256']}",
          flush=True)
    print("tracemalloc tracing:", tracemalloc.is_tracing(), flush=True)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 1)

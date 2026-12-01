#!/usr/bin/env python3
"""把合成教学夹具物化到仓库 ``fixtures/`` 目录（old.bin / patch.dua / auth.json）。

用法：``python tools/build_fixtures.py``
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from delta_audit.fixtures import build_cases, materialize  # noqa: E402


def main() -> int:
    written = materialize(ROOT / "fixtures")
    cases = build_cases()
    print(f"materialized {len(written)} fixture cases into {ROOT / 'fixtures'}")
    for case, d in zip(cases, written):
        tag = f"error={case.expect_error}" if case.expect_error else \
            f"status={case.expects.get('status', '?')}"
        print(f"  - {case.name:28s} {case.title}  [{tag}]  -> {d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

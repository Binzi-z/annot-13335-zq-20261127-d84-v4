"""命令行入口：``python -m delta_audit.cli audit ...``

退出码契约（供验收流水线使用）：

* ``0``  审计成功且无出处/授权阻断项（报告 status=ok）；
* ``3``  审计完成但存在未授权/歧义写入（报告 status=violations）；
* ``1``  输入/格式/冻结钉/源边界等工具错误（stderr 打印 [CODE]）。

审计始终只处理教学字节流与合成清单；不访问网络、不接触真实固件。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .auth import Manifest, ManifestError
from .format import AuditError, FormatError
from .report import write_report_json
from .streaming import audit_files


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m delta_audit.cli",
        description="DUDA 教学差分更新写入审计器（标准库 only）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="流式审计一个 DUA/1 补丁")
    audit.add_argument("--old", required=True, help="冻结旧镜像字节流路径")
    audit.add_argument("--patch", required=True, help="DUA/1 指令流路径")
    audit.add_argument("--auth", required=True, help="合成授权清单 JSON 路径")
    audit.add_argument("--report", required=True, help="审计报告 JSON 输出路径")
    audit.add_argument("--new-out", default=None,
                       help="重建的新镜像输出路径（默认与报告同目录 new.bin）")
    audit.add_argument("--chunk", type=int, default=64 * 1024,
                       help="流式分块字节数（默认 65536）")
    audit.add_argument("--ref-seed-cache", type=int, default=256 * 1024,
                       help="REF 距离窗口有界缓存上限（默认 262144）")
    return parser


def cmd_audit(args: argparse.Namespace) -> int:
    try:
        manifest = Manifest.load(args.auth)
    except ManifestError as exc:
        print(f"[MANIFEST_ERROR] {exc}", file=sys.stderr)
        return 1

    report_path = Path(args.report)
    new_out = args.new_out or str(report_path.parent / "new-image.bin")
    try:
        report = audit_files(
            old_path=args.old,
            patch_path=args.patch,
            manifest=manifest,
            output_path=new_out,
            chunk_size=args.chunk,
            ref_seed_cache_max=args.ref_seed_cache,
        )
    except (AuditError, FormatError) as exc:
        code = getattr(exc, "code", "FORMAT_ERROR")
        print(f"[{code}] {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"[IO_ERROR] {exc}", file=sys.stderr)
        return 1

    write_report_json(report, report_path)

    s = report["summary"]
    m = report.get("measurements", {})
    mem = m.get("memory", {})
    print("=" * 72)
    print(f"DUDA audit: {args.patch}")
    print(f"  status            : {report['status']}")
    print(f"  old/new size      : {s['old_size']} -> {s['new_size']}")
    print(f"  blocks/instructions: {s['block_count']} / {s['instruction_count']}")
    print(f"  segments          : {s['segment_count']} "
          f"(authorized={s['authorized_segments']}, "
          f"unauthorized={s['unauthorized_segments']}, "
          f"ambiguous={s['ambiguous_segments']})")
    print(f"  changed bytes     : {s['changed_bytes']} "
          f"in {s['changed_range_count']} ranges")
    print(f"  covered-unchanged : {s['unchanged_covered_bytes']} bytes "
          f"in {s['unchanged_covered_range_count']} ranges")
    print(f"  deleted bytes     : {s['deleted_bytes']} "
          f"in {s['deleted_range_count']} ranges")
    print(f"  provenance gaps   : {s['provenance_gap_count']}")
    if m:
        print(f"  reads (bytes)     : old verify={m['old_verify_bytes']}, "
              f"old source={m['old_source_bytes']}, "
              f"old compare={m['old_compare_bytes']}, "
              f"patch={m['patch_bytes_read']}")
        print(f"  output            : written={m['output_written_bytes']}, "
              f"ref file reads={m['output_ref_file_read_bytes']}, "
              f"ref logical={m['output_ref_logical_bytes']}")
        print(f"  memory peak       : python tracked="
              f"{mem.get('python_traced_peak_bytes')} bytes, "
              f"working set peak={mem.get('peak_working_set_bytes')} bytes")
    print(f"  report            : {report_path}")
    print(f"  rebuilt image     : {new_out} (sha256={report.get('output_sha256')})")
    print("=" * 72)
    return 0 if report["status"] == "ok" else 3


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "audit":
        return cmd_audit(args)
    parser.error(f"unknown command {args.command!r}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

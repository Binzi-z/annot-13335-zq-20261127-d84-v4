"""审计报告聚合与 JSON 序列化。

两个执行引擎（interpreter / streaming）各自产出**字节级游程**与
**段证据**，再统一经 :func:`build_report` 聚合为同构报告，因此双引擎
对照可以直接比较结构化结论。报告固定包含四类需求产出：

1. ``changed_ranges``        最终字节相对冻结旧版实际变化的位置；
2. ``unchanged_covered_ranges`` 被写入段显式覆盖、但新旧字节碰巧相同的
   授权保护区（按授权项切分，相邻授权绝不合并）；
3. ``deleted_ranges``        输出尺寸缩短导致的旧镜像尾部删除；
4. ``provenance_gaps``        无法证明唯一授权出处的写入段
   （无包含项 / 跨相邻授权接缝 / 多授权重叠歧义）。

``segment_evidence`` 给出每段写入与其**唯一**授权项的匹配证据。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import REPORT_SCHEMA
from .auth import Manifest
from .classify import Range, deleted_range, intersect_ranges


def segment_changed_counts(seg: dict[str, Any], runs: list[Range]) -> dict[str, int]:
    s, e = seg["out_start"], seg["out_end"]
    counts = {"changed_bytes": 0, "equal_bytes": 0, "inserted_bytes": 0}
    for r in runs:
        overlap = intersect_ranges(s, e, r.start, r.end)
        if overlap is None:
            continue
        n = overlap[1] - overlap[0]
        if r.kind == "modified":
            counts["changed_bytes"] += n
        elif r.kind == "equal":
            counts["equal_bytes"] += n
        elif r.kind == "inserted":
            counts["inserted_bytes"] += n
    return counts


def build_report(
    *,
    tool: str,
    inputs: dict[str, Any],
    manifest: Manifest,
    segments: list[dict[str, Any]],
    runs: list[Range],
    new_size: int,
    old_size: int,
    block_count: int,
    instruction_count: int,
    measurements: dict[str, Any] | None = None,
    output_sha256: str | None = None,
    output_path: str | None = None,
) -> dict[str, Any]:
    change_ranges = [r.to_dict() for r in runs if r.kind == "modified"]
    inserted_ranges = [r.to_dict() for r in runs if r.kind == "inserted"]
    equal_ranges = [r.to_dict() for r in runs if r.kind == "equal"]

    # 每段写入的实际字节效果（与段证据放在一起）。
    for seg in segments:
        seg["comparison"] = segment_changed_counts(seg, runs)

    # 2) 显式覆盖但碰巧未改变的保护区：相等游程 ∩ 每个授权项，按项切分。
    #    游程本身是跨段极大合并的；segment_parts 给出它与各写入段的精确
    #    交切，使“交界处相同字节归属于哪一段写入”可逐段举证。
    unchanged_covered: list[dict[str, Any]] = []
    for er in equal_ranges:
        for item in manifest.items:
            clip = intersect_ranges(er["start"], er["end"], item.start, item.end)
            if clip is None:
                continue
            s, e = clip
            parts: list[dict[str, Any]] = []
            for seg in segments:
                seg_clip = intersect_ranges(s, e, seg["out_start"], seg["out_end"])
                if seg_clip is not None:
                    parts.append({
                        "segment_index": seg["index"],
                        "start": seg_clip[0],
                        "end": seg_clip[1],
                        "opcode": seg["opcode"],
                    })
            unchanged_covered.append({
                "start": s,
                "end": e,
                "bytes": e - s,
                "auth_id": item.id,
                "auth_range": [item.start, item.end],
                "segment_indices": [p["segment_index"] for p in parts],
                "segment_parts": parts,
            })
    # 按位置、授权稳定排序（报告确定性）。
    unchanged_covered.sort(key=lambda r: (r["start"], r["auth_id"]))

    # 3) 尺寸调整导致的删除（旧尾部），并标注与之相交的授权项。
    deletion = deleted_range(new_size, old_size)
    deleted_ranges: list[dict[str, Any]] = []
    if deletion is not None:
        auth_ids = [
            it.id for it in manifest.items
            if it.overlap(deletion["start"], deletion["end"]) > 0
        ]
        deleted_ranges.append({**deletion, "auth_ids": auth_ids})

    # 4) 出处无法证明：段级授权匹配不是 matched。
    provenance_gaps: list[dict[str, Any]] = []
    blocker_findings: list[dict[str, Any]] = []
    n_authorized = 0
    n_unauthorized = 0
    n_ambiguous = 0
    for seg in segments:
        ev = seg.get("auth_evidence", {})
        verdict = ev.get("verdict")
        if verdict == "matched":
            n_authorized += 1
            continue
        if verdict == "ambiguous":
            n_ambiguous += 1
            code = "AMBIGUOUS_AUTHORIZATION"
        else:
            n_unauthorized += 1
            code = "UNAUTHORIZED_WRITE"
        gap = {
            "segment_index": seg["index"],
            "block_index": seg["block_index"],
            "instruction_offset": seg["instruction_offset"],
            "opcode": seg["opcode"],
            "output_range": [seg["out_start"], seg["out_end"]],
            "length": seg["length"],
            "source": seg["source"],
            "verdict": verdict,
            "reason": ev.get("reason", ""),
            "overlapping_items": ev.get("overlapping_items", []),
        }
        provenance_gaps.append(gap)
        blocker_findings.append({
            "code": code,
            "severity": "blocker",
            "segment_index": seg["index"],
            "block_index": seg["block_index"],
            "output_range": [seg["out_start"], seg["out_end"]],
            "message": ev.get("reason", ""),
        })

    warnings: list[dict[str, Any]] = []
    for dr in deleted_ranges:
        warnings.append({
            "code": "PROTECTED_RANGE_DELETED" if dr["auth_ids"] else "IMAGE_SHRINK_DELETION",
            "severity": "warning",
            "range": [dr["start"], dr["end"]],
            "bytes": dr["bytes"],
            "auth_ids": dr["auth_ids"],
            "message": (
                f"输出尺寸 {old_size} -> {new_size}，旧镜像尾部 "
                f"[{dr['start']},{dr['end']}) 被删除"
                + (f"，与授权项 {', '.join(dr['auth_ids'])} 相交"
                   if dr["auth_ids"] else "")
            ),
        })

    unchanged_bytes = sum(r["bytes"] for r in unchanged_covered)
    info_findings = [{
        "code": "COVERED_BUT_UNCHANGED",
        "severity": "info",
        "range_count": len(unchanged_covered),
        "bytes": unchanged_bytes,
        "message": "存在被写入段显式覆盖、但最终字节与冻结旧版相同的保护区",
    }] if unchanged_covered else []

    status = "violations" if blocker_findings else "ok"
    changed_bytes = sum(r["end"] - r["start"] for r in change_ranges)
    inserted_bytes = sum(r["end"] - r["start"] for r in inserted_ranges)
    deleted_bytes = sum(r["bytes"] for r in deleted_ranges)

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "tool": tool,
        "status": status,
        "inputs": inputs,
        "pin_verified": True,
        "manifest": manifest.to_dict(),
        "summary": {
            "old_size": old_size,
            "new_size": new_size,
            "size_shrunk": new_size < old_size,
            "size_grew": new_size > old_size,
            "block_count": block_count,
            "instruction_count": instruction_count,
            "segment_count": len(segments),
            "authorized_segments": n_authorized,
            "unauthorized_segments": n_unauthorized,
            "ambiguous_segments": n_ambiguous,
            "changed_bytes": changed_bytes,
            "changed_range_count": len(change_ranges),
            "inserted_bytes": inserted_bytes,
            "inserted_range_count": len(inserted_ranges),
            "unchanged_covered_bytes": unchanged_bytes,
            "unchanged_covered_range_count": len(unchanged_covered),
            "deleted_bytes": deleted_bytes,
            "deleted_range_count": len(deleted_ranges),
            "provenance_gap_count": len(provenance_gaps),
        },
        "changed_ranges": change_ranges,
        "inserted_ranges": inserted_ranges,
        "unchanged_covered_ranges": unchanged_covered,
        "deleted_ranges": deleted_ranges,
        "provenance_gaps": provenance_gaps,
        "segment_evidence": segments,
        "findings": blocker_findings + warnings + info_findings,
    }
    if output_sha256 is not None:
        report["output_sha256"] = output_sha256
    if output_path is not None:
        report["output_path"] = output_path
    if measurements is not None:
        report["measurements"] = measurements
    return report


def write_report_json(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def report_to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)

"""合成授权清单（teaching authorization manifest）与唯一授权匹配。

清单是 JSON，结构::

    {
      "manifest_format": "dupa-auth/1",
      "description": "教学用合成授权清单",
      "items": [
        {"id": "AUTH-001", "start": 0, "end": 16, "note": "保护区 A"}
      ]
    }

区间一律半开 ``[start, end)``，坐标是镜像家族共享的线性字节地址空间
（旧/新镜像在教学格式中前缀同址对齐）。

匹配铁律
--------
* 一个写入段 ``[s, e)`` 只有在**恰好被一个**授权项包含
  （``item.start <= s and e <= item.end``）时才算“有唯一授权”。
* 相邻但仅端点相接的两项（如 ``[0,16)`` 与 ``[16,32)``）永远是两个
  独立授权项；跨越接缝的单段不会被合并成 ``[0,32)`` 来通过校验。
* 被多个项同时包含（清单重叠）→ ``ambiguous``，同样属于出处无法证明。
* 没有任何包含项 → ``unauthorized``；若与若干项部分重叠，证据中列出
  这些重叠项，便于定位“跨授权边界”。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import AUTH_SCHEMA


class ManifestError(Exception):
    """授权清单结构非法。"""


@dataclass(frozen=True)
class AuthItem:
    id: str
    start: int
    end: int
    note: str = ""

    @property
    def length(self) -> int:
        return self.end - self.start

    def contains(self, start: int, end: int) -> bool:
        return self.start <= start and end <= self.end

    def overlap(self, start: int, end: int) -> int:
        """与 [start, end) 的重叠字节数（0 表示不相交，端点相接也算 0）。"""
        return max(0, min(self.end, end) - max(self.start, start))

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"id": self.id, "start": self.start, "end": self.end}
        if self.note:
            d["note"] = self.note
        return d


@dataclass
class Match:
    verdict: str  # "matched" | "unauthorized" | "ambiguous"
    item: AuthItem | None
    containing: list[AuthItem] = field(default_factory=list)
    overlapping: list[AuthItem] = field(default_factory=list)
    reason: str = ""

    def evidence(self, seg_start: int, seg_end: int) -> dict[str, Any]:
        """生成可落盘的匹配证据（每段写入一份，指向唯一授权项）。"""
        base: dict[str, Any] = {
            "verdict": self.verdict,
            "unique": self.verdict == "matched",
            "segment_range": [seg_start, seg_end],
            "rule": "exact containment in exactly one manifest item: "
                    "item.start <= segment.start and segment.end <= item.end",
        }
        if self.verdict == "matched" and self.item is not None:
            it = self.item
            base["item_id"] = it.id
            base["item_range"] = [it.start, it.end]
            base["containment"] = {
                "item_start": it.start,
                "segment_start": seg_start,
                "segment_end": seg_end,
                "item_end": it.end,
                "inside_offset": seg_start - it.start,
                "slack_before": seg_start - it.start,
                "slack_after": it.end - seg_end,
            }
            if it.note:
                base["item_note"] = it.note
        else:
            base["reason"] = self.reason
            base["containing_items"] = [
                {"id": it.id, "range": [it.start, it.end]} for it in self.containing
            ]
            base["overlapping_items"] = [
                {
                    "id": it.id,
                    "range": [it.start, it.end],
                    "overlap_range": [
                        max(it.start, seg_start),
                        min(it.end, seg_end),
                    ],
                    "overlap_bytes": it.overlap(seg_start, seg_end),
                }
                for it in self.overlapping
                if it.overlap(seg_start, seg_end) > 0
            ]
            base["note"] = (
                "相邻授权项仅端点相接时不得合并为一项；跨接缝的写入段"
                "不存在唯一授权项，记为出处无法证明。"
            )
        return base


class Manifest:
    def __init__(self, items: list[AuthItem], source: str | None = None,
                 raw: dict[str, Any] | None = None):
        self.items = items
        self.source = source
        self.raw = raw

    @classmethod
    def from_dict(cls, data: dict[str, Any], source: str | None = None) -> "Manifest":
        if not isinstance(data, dict):
            raise ManifestError("manifest root must be a JSON object")
        fmt = data.get("manifest_format", AUTH_SCHEMA)
        if not isinstance(fmt, str) or not fmt.startswith("dupa-auth/"):
            raise ManifestError(f"unsupported manifest_format: {fmt!r}")
        raw_items = data.get("items")
        if not isinstance(raw_items, list):
            raise ManifestError("manifest.items must be a list")
        items: list[AuthItem] = []
        seen_ids: set[str] = set()
        for i, row in enumerate(raw_items):
            if not isinstance(row, dict):
                raise ManifestError(f"items[{i}] must be an object")
            item_id = row.get("id")
            if not isinstance(item_id, str) or not item_id:
                raise ManifestError(f"items[{i}].id must be a non-empty string")
            if item_id in seen_ids:
                raise ManifestError(f"duplicate authorization item id: {item_id}")
            seen_ids.add(item_id)
            start = row.get("start")
            end = row.get("end")
            # bool 是 int 子类，显式排除。
            if isinstance(start, bool) or isinstance(end, bool) or \
                    not isinstance(start, int) or not isinstance(end, int):
                raise ManifestError(f"items[{i}] ({item_id}) start/end must be integers")
            if start < 0 or end < start:
                raise ManifestError(
                    f"items[{i}] ({item_id}) requires 0 <= start <= end, "
                    f"got [{start}, {end})"
                )
            note = row.get("note", "")
            if note is None:
                note = ""
            if not isinstance(note, str):
                raise ManifestError(f"items[{i}] ({item_id}).note must be a string")
            items.append(AuthItem(id=item_id, start=start, end=end, note=note))
        return cls(items=items, source=source, raw=data)

    @classmethod
    def load(cls, path: str | Path) -> "Manifest":
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise ManifestError(f"cannot read manifest {p}: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ManifestError(f"manifest {p} is not valid JSON: {exc}") from exc
        return cls.from_dict(data, source=str(p))

    def match(self, seg_start: int, seg_end: int) -> Match:
        containing = [it for it in self.items if it.contains(seg_start, seg_end)]
        if len(containing) == 1:
            return Match(verdict="matched", item=containing[0],
                         containing=containing, reason="")
        if len(containing) == 0:
            overlaps = [it for it in self.items if it.overlap(seg_start, seg_end) > 0]
            if overlaps:
                ids = ", ".join(it.id for it in overlaps)
                reason = (
                    f"segment [{seg_start},{seg_end}) is not contained in any "
                    f"single item; it overlaps {len(overlaps)} item(s): {ids}. "
                    f"Adjacent items must not be merged."
                )
            else:
                reason = (
                    f"segment [{seg_start},{seg_end}) is outside every "
                    f"authorization item"
                )
            return Match(verdict="unauthorized", item=None,
                         containing=[], overlapping=overlaps, reason=reason)
        ids = ", ".join(it.id for it in containing)
        return Match(
            verdict="ambiguous", item=None, containing=containing,
            overlapping=containing,
            reason=f"segment [{seg_start},{seg_end}) is contained in "
                   f"{len(containing)} overlapping items ({ids}); no unique "
                   f"authorization can be proven",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_format": AUTH_SCHEMA,
            "source": self.source,
            "items": [it.to_dict() for it in self.items],
            "item_count": len(self.items),
        }

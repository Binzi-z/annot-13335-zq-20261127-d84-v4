"""位置分类：最终新镜像 vs 冻结旧镜像的同偏移字节。

三类基本游程（半开区间）：

* ``modified`` —— 位置 ``i < old_size`` 且 ``new[i] != old[i]``
  （最终字节实际发生变化）；
* ``equal``    —— 位置 ``i < old_size`` 且 ``new[i] == old[i]``
  （被写入但与旧版相同，供“显式覆盖但碰巧未改变”报告使用）；
* ``inserted`` —— 位置 ``i >= old_size``（新镜像增长部分，旧版无对应字节）。

输出尺寸缩短时，旧镜像尾部 ``[new_size, old_size)`` 没有新字节，由
:func:`deleted_range` 单独报告为删除，不进入上面三类。

:class:`StreamingClassifier` 按输出顺序接收分块，只保留当前游程状态，
内存与块大小同阶；独立解释器则直接全量扫描（见 interpreter.py），
两条路径必须给出相同游程。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

KIND_MODIFIED = "modified"
KIND_EQUAL = "equal"
KIND_INSERTED = "inserted"


@dataclass(frozen=True)
class Range:
    start: int
    end: int
    kind: str

    def to_dict(self) -> dict[str, int | str]:
        return {"start": self.start, "end": self.end, "kind": self.kind}

    @property
    def length(self) -> int:
        return self.end - self.start


def build_runs_from_kinds(kinds: list[str], base: int = 0) -> list[Range]:
    runs: list[list] = []
    for j, kind in enumerate(kinds):
        pos = base + j
        if runs and runs[-1][2] == kind and runs[-1][1] == pos:
            runs[-1][1] = pos + 1
        else:
            runs.append([pos, pos + 1, kind])
    return [Range(s, e, k) for s, e, k in runs]


def scan_image_runs(new: bytes, old: bytes) -> list[Range]:
    """独立解释器使用的单遍直接游程扫描（不构造 kinds 大列表）。

    与 :class:`StreamingClassifier` 是两条独立代码路径，但产出相同游程。
    坐标约定同模块文档：``i < len(old)`` 按同偏移比较，否则为 inserted。
    """
    runs: list[Range] = []
    cur_kind: str | None = None
    cur_start = 0
    n = len(new)
    old_len = len(old)
    for i in range(n):
        if i >= old_len:
            kind = KIND_INSERTED
        elif new[i] == old[i]:
            kind = KIND_EQUAL
        else:
            kind = KIND_MODIFIED
        if cur_kind is None:
            cur_kind, cur_start = kind, i
        elif kind != cur_kind:
            runs.append(Range(cur_start, i, cur_kind))
            cur_kind, cur_start = kind, i
    if cur_kind is not None:
        runs.append(Range(cur_start, n, cur_kind))
    return runs


class StreamingClassifier:
    """顺序喂入 ``(output_position, new_bytes)`` 的游程状态机。

    ``read_old_at(pos, n)`` 由流式审计器提供（带读取量计数），用于读取
    同偏移旧字节做比较。调用方必须保证 feed 的块按输出位置严格递增、
    首尾相接。
    """

    def __init__(self, old_size: int,
                 read_old_at: Callable[[int, int], bytes]):
        self.old_size = old_size
        self._read_old_at = read_old_at
        self._pos = 0
        self._cur_kind: str | None = None
        self._cur_start = 0
        self.runs: list[Range] = []

    def _close_run(self, end: int) -> None:
        if self._cur_kind is not None:
            self.runs.append(Range(self._cur_start, end, self._cur_kind))

    def _advance(self, pos: int, kind: str) -> None:
        if self._cur_kind is None:
            self._cur_kind = kind
            self._cur_start = pos
        elif kind != self._cur_kind:
            self._close_run(pos)
            self._cur_kind = kind
            self._cur_start = pos

    def _feed_uniform(self, pos: int, kind: str) -> None:
        """整块同 kind（快路径）：同 kind 延续当前开放游程，无需逐字节。"""
        if self._cur_kind is None:
            self._cur_kind = kind
            self._cur_start = pos
        elif kind != self._cur_kind:
            self._close_run(pos)
            self._cur_kind = kind
            self._cur_start = pos

    def feed(self, pos: int, new_bytes: bytes) -> None:
        if pos != self._pos:
            raise RuntimeError(
                f"classifier feed out of order: expected {self._pos}, got {pos}"
            )
        n = len(new_bytes)
        if n == 0:
            return
        comparable = min(n, max(0, self.old_size - pos))
        if comparable > 0:
            old_bytes = self._read_old_at(pos, comparable)
            if len(old_bytes) != comparable:
                raise RuntimeError(
                    f"old reader returned {len(old_bytes)} bytes for "
                    f"[{pos}, {pos + comparable})"
                )
            new_cmp = new_bytes[:comparable]
            if new_cmp == old_bytes:
                # 绝大多数 OLD 同偏移拷贝块走这里：C 层比较，零逐字节循环。
                self._feed_uniform(pos, KIND_EQUAL)
            else:
                # 仅在确有差异的块上做紧循环，且只在游程切换时落盘 Range；
                # 坐标整数只在切换处计算，避免热循环每字节分配。
                cur_kind = self._cur_kind
                cur_start = self._cur_start
                for j in range(comparable):
                    if new_cmp[j] == old_bytes[j]:
                        kind = KIND_EQUAL
                    else:
                        kind = KIND_MODIFIED
                    if cur_kind is None:
                        cur_kind, cur_start = kind, pos + j
                    elif kind != cur_kind:
                        p = pos + j
                        self.runs.append(Range(cur_start, p, cur_kind))
                        cur_kind, cur_start = kind, p
                self._cur_kind = cur_kind
                self._cur_start = cur_start
        if comparable < n:
            self._feed_uniform(pos + comparable, KIND_INSERTED)
        self._pos = pos + n

    def finish(self, total_new_size: int) -> list[Range]:
        if self._pos != total_new_size:
            raise RuntimeError(
                f"classifier finished at {self._pos} but new_size={total_new_size}"
            )
        self._close_run(total_new_size)
        self._cur_kind = None
        return self.runs

    def ranges(self, kind: str) -> list[dict[str, int]]:
        return [{"start": r.start, "end": r.end} for r in self.runs if r.kind == kind]


def deleted_range(new_size: int, old_size: int) -> dict[str, int] | None:
    """输出尺寸调整导致的删除：旧镜像尾部 ``[new_size, old_size)``。"""
    if new_size < old_size:
        return {"start": new_size, "end": old_size, "bytes": old_size - new_size}
    return None


def intersect_ranges(a_start: int, a_end: int,
                     b_start: int, b_end: int) -> tuple[int, int] | None:
    s = max(a_start, b_start)
    e = min(a_end, b_end)
    return (s, e) if s < e else None

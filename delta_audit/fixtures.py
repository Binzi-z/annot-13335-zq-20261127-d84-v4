"""合成教学夹具：全部输入由确定性公式/字面量生成，不含任何真实固件。

每个 :class:`FixtureCase` 同时携带：

* ``old``      冻结旧镜像字节流；
* ``patch``    DUA/1 指令流；
* ``auth``     合成授权清单（dict）；
* ``expects``  手工核算的关键审计结论（测试断言依据）；
* ``expect_error`` 可选：双引擎都应抛出的 ``AuditError.code``。

覆盖验收要求的四类场景 + REF 自扩展语义 + 两个信任边界负例。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .format import (
    BLOCK_LEN_STRUCT,
    OP_LITERAL,
    OP_OLD_COPY,
    OP_REF_COPY,
    U32,
    U64,
    PatchBuilder,
    pack_header,
)


@dataclass(frozen=True)
class FixtureCase:
    name: str
    title: str
    description: str
    old: bytes
    patch: bytes
    auth: dict[str, Any]
    expects: dict[str, Any] = field(default_factory=dict)
    expect_error: str | None = None

    def auth_json(self) -> str:
        return json.dumps(self.auth, ensure_ascii=False, indent=2)


def _auth(*items: tuple[str, int, int, str]) -> dict[str, Any]:
    return {
        "manifest_format": "dupa-auth/1",
        "description": "合成授权清单（教学用，非真实授权）",
        "items": [
            {"id": item_id, "start": s, "end": e, "note": note}
            for item_id, s, e, note in items
        ],
    }


def _raw_patch(old: bytes, blocks: list[bytes], new_size: int) -> bytes:
    """绕过 PatchBuilder 的构造期预检，手工拼装（用于负例指令）。"""
    out = bytearray(pack_header(len(old), hashlib.sha256(old).digest(), new_size))
    for block in blocks:
        out += BLOCK_LEN_STRUCT.pack(len(block))
        out += block
    return bytes(out)


def _lit(data: bytes) -> bytes:
    return bytes([OP_LITERAL]) + U32.pack(len(data)) + data


def _old(off: int, n: int) -> bytes:
    return bytes([OP_OLD_COPY]) + U64.pack(off) + U32.pack(n)


def _ref(off: int, n: int) -> bytes:
    return bytes([OP_REF_COPY]) + U64.pack(off) + U32.pack(n)


# ---------------------------------------------------------------------------
# 1) 旧尺寸缩短：新 40 < 旧 64，尾部 24 字节删除，其中 AUTH-TAIL 被删
# ---------------------------------------------------------------------------

def case_shrink_old() -> FixtureCase:
    old = b"0123456789ABCDEF" * 4  # 64 字节，周期 16
    b = PatchBuilder(old)
    b.old_copy(0, 20)                 # [0,20)  同偏移拷贝 -> 相同
    b.literal(b"NEWBYTE!")            # [20,28) 8 字节显式变更
    b.old_copy(28, 12)                # [28,40) 同偏移拷贝 -> 相同
    patch = b.finish()                # new_size = 40
    auth = _auth(
        ("AUTH-ACTIVE", 0, 40, "新镜像活动保护区"),
        ("AUTH-TAIL", 40, 64, "尺寸缩短后被删除的尾部保护区"),
    )
    return FixtureCase(
        name="shrink_old",
        title="旧尺寸缩短与尾部删除",
        description=(
            "旧镜像 64B、新镜像 40B；[20,28) 为唯一实际变更；"
            "[40,64) 因尺寸调整被删除且与 AUTH-TAIL 相交。"
        ),
        old=old, patch=patch, auth=auth,
        expects={
            "status": "ok",
            "old_size": 64, "new_size": 40, "block_count": 1,
            "changed": [[20, 28]],
            "inserted": [],
            "deleted": [{"start": 40, "end": 64, "auth_ids": ["AUTH-TAIL"]}],
            "unchanged_covered": [
                {"start": 0, "end": 20, "auth_id": "AUTH-ACTIVE",
                 "segment_indices": [0]},
                {"start": 28, "end": 40, "auth_id": "AUTH-ACTIVE",
                 "segment_indices": [2]},
            ],
            "auth_matches": {0: "AUTH-ACTIVE", 1: "AUTH-ACTIVE", 2: "AUTH-ACTIVE"},
            "output_equals": old[0:20] + b"NEWBYTE!" + old[28:40],
        },
    )


# ---------------------------------------------------------------------------
# 2) 交界处的相同字节：一个 16B LIT 段中间改 8B，两端 4B 与旧版相同
# ---------------------------------------------------------------------------

def case_junction_same() -> FixtureCase:
    old = b"abcdefgh" * 6  # 48 字节，周期 8
    junction_lit = b"abcd" + b"XXXXYYYY" + b"efgh"  # 16B：两端恰好等于旧字节
    b = PatchBuilder(old)
    b.old_copy(0, 16)          # seg0 [0,16)
    b.literal(junction_lit)    # seg1 [16,32)：[16,20)/[28,32) 相同，[20,28) 变
    b.old_copy(32, 16)         # seg2 [32,48)
    patch = b.finish()
    auth = _auth(("AUTH-ALL", 0, 48, "整个镜像为单一教学保护区"))
    return FixtureCase(
        name="junction_same_bytes",
        title="交界处被显式覆盖但相同的字节",
        description=(
            "LITERAL 段 [16,32) 整体被显式写入，其中 [16,20) 与 [28,32) "
            "在交界处碰巧与旧版相同，必须进入 unchanged_covered 而非 changed。"
        ),
        old=old, patch=patch, auth=auth,
        expects={
            "status": "ok",
            "old_size": 48, "new_size": 48,
            "changed": [[20, 28]],
            # 相等游程跨段极大合并：[0,20) 含 seg0 全部与 LIT 段交界前缀；
            # [28,48) 含 LIT 段交界后缀与 seg2 全部。段级切分见 segment_parts。
            "unchanged_covered": [
                {"start": 0, "end": 20, "auth_id": "AUTH-ALL",
                 "segment_indices": [0, 1]},
                {"start": 28, "end": 48, "auth_id": "AUTH-ALL",
                 "segment_indices": [1, 2]},
            ],
            "auth_matches": {0: "AUTH-ALL", 1: "AUTH-ALL", 2: "AUTH-ALL"},
            "segment_comparison": {1: {"changed_bytes": 8, "equal_bytes": 8}},
            "output_equals": old[0:16] + junction_lit + old[32:48],
        },
    )


# ---------------------------------------------------------------------------
# 3a) 两个授权仅端点相接：[0,16) / [16,32)，两段分别唯一匹配
# ---------------------------------------------------------------------------

def case_adjacent_endpoint() -> FixtureCase:
    old = bytes(range(32))
    left = bytearray(range(16))
    left[4] = 0x5A
    left[5] = 0x5B
    b = PatchBuilder(old)
    b.literal(bytes(left))   # seg0 [0,16) -> AUTH-LEFT，[4,6) 变化
    b.old_copy(16, 16)      # seg1 [16,32) -> AUTH-RIGHT，完全相同
    patch = b.finish()
    auth = _auth(
        ("AUTH-LEFT", 0, 16, "左半保护区"),
        ("AUTH-RIGHT", 16, 32, "右半保护区（与 LEFT 仅在 16 处端点相接）"),
    )
    return FixtureCase(
        name="adjacent_auth_endpoint",
        title="两个授权仅端点相接（正向匹配）",
        description="两个半开授权项 [0,16) 与 [16,32) 仅端点相接；两段写入"
                    "必须各自匹配到唯一授权项，证据中不得出现合并授权。",
        old=old, patch=patch, auth=auth,
        expects={
            "status": "ok",
            "changed": [[4, 6]],
            "unchanged_covered": [
                {"start": 0, "end": 4, "auth_id": "AUTH-LEFT",
                 "segment_indices": [0]},
                {"start": 6, "end": 16, "auth_id": "AUTH-LEFT",
                 "segment_indices": [0]},
                {"start": 16, "end": 32, "auth_id": "AUTH-RIGHT",
                 "segment_indices": [1]},
            ],
            "auth_matches": {0: "AUTH-LEFT", 1: "AUTH-RIGHT"},
            "distinct_auth_evidence_ids": ["AUTH-LEFT", "AUTH-RIGHT"],
            "output_equals": bytes(left) + old[16:32],
        },
    )


# ---------------------------------------------------------------------------
# 3b) 单段跨越相邻授权接缝：不得把两项拼成一条授权
# ---------------------------------------------------------------------------

def case_adjacent_cross_boundary() -> FixtureCase:
    old = bytes(range(32))
    b = PatchBuilder(old)
    b.literal(bytes(range(32)))  # 单段 [0,32)，内容与旧版全同（显式覆盖但未变）
    patch = b.finish()
    auth = _auth(
        ("AUTH-LEFT", 0, 16, "左半保护区"),
        ("AUTH-RIGHT", 16, 32, "右半保护区"),
    )
    return FixtureCase(
        name="adjacent_cross_boundary",
        title="单段跨接两个端点相接授权（必须拒绝合并）",
        description="一条 [0,32) 写入段同时跨 [0,16) 与 [16,32)；不存在唯一"
                    "包含项，必须记为出处无法证明；相等字节仍按两个授权项"
                    "分别报告为 covered-but-unchanged。",
        old=old, patch=patch, auth=auth,
        expects={
            "status": "violations",
            "changed": [],
            "gap_segments": [0],
            "gap_verdict": "unauthorized",
            "gap_overlap_auth_ids": ["AUTH-LEFT", "AUTH-RIGHT"],
            "auth_matches": {0: None},
            "unchanged_covered": [
                {"start": 0, "end": 16, "auth_id": "AUTH-LEFT",
                 "segment_indices": [0]},
                {"start": 16, "end": 32, "auth_id": "AUTH-RIGHT",
                 "segment_indices": [0]},
            ],
            "output_equals": bytes(range(32)),
        },
    )


# ---------------------------------------------------------------------------
# 4) 未授权写入直到最后一个块才出现（3 个块，坏段在 block 2）
# ---------------------------------------------------------------------------

def case_last_block_unauthorized() -> FixtureCase:
    old = bytes((i * 3 + 1) & 0xFF for i in range(48))
    b = PatchBuilder(old)
    b.old_copy(0, 16)            # block 0 / seg0 [0,16)  AUTH-B0
    b.begin_block()
    b.old_copy(16, 16)           # block 1 / seg1 [16,32) AUTH-B1
    b.begin_block()
    b.literal(b"\xee" * 16)      # block 2 / seg2 [32,48) 无任何授权
    patch = b.finish()
    auth = _auth(
        ("AUTH-B0", 0, 16, "第 0 块对应保护区"),
        ("AUTH-B1", 16, 32, "第 1 块对应保护区"),
    )
    return FixtureCase(
        name="last_block_unauthorized",
        title="最后一个块才发现的未授权写入",
        description="前两个块的写入均有唯一授权；第 3 个（最后）块中的 "
                    "[32,48) 写入不在清单内，流式审计必须读完全部块并报告。",
        old=old, patch=patch, auth=auth,
        expects={
            "status": "violations",
            "block_count": 3,
            "changed": [[32, 48]],
            "gap_segments": [2],
            "gap_block_indices": [2],
            "gap_ranges": [[32, 48]],
            "gap_verdict": "unauthorized",
            "auth_matches": {0: "AUTH-B0", 1: "AUTH-B1", 2: None},
            "patch_fully_consumed": True,
        },
    )


# ---------------------------------------------------------------------------
# 5) REF 跨块自行扩展（重叠回引）：种子 ABCD + REF(0,12) => ABCD*4
# ---------------------------------------------------------------------------

def case_ref_self_extend() -> FixtureCase:
    old = b"abcd" * 4
    b = PatchBuilder(old)
    b.literal(b"ABCD")     # seg0 [0,4) 种子窗口 W=Out[0:4]
    b.ref_copy(0, 12)      # seg1 [4,16)：d=4，n=12>d，自行扩展
    patch = b.finish()
    auth = _auth(("AUTH-REF", 0, 16, "回引用语义保护区"))
    return FixtureCase(
        name="ref_self_extend",
        title="长重叠回引用的跨块自行扩展",
        description="种子 4B 后 REF(off=0,n=12) 按 Out[L+k]=W[k mod d] "
                    "扩展为 ABCD 重复，最终新镜像为 ABCD*4；流式引擎在 "
                    "1/3/5/64 字节分块下必须与逐字节解释器完全一致。",
        old=old, patch=patch, auth=auth,
        expects={
            "status": "ok",
            "changed": [[0, 16]],
            "auth_matches": {0: "AUTH-REF", 1: "AUTH-REF"},
            "ref_source": {
                "segment_index": 1, "ref_offset": 0, "length": 12,
                "distance": 4, "self_extending": True,
            },
            "output_equals": b"ABCD" * 4,
        },
    )


# ---------------------------------------------------------------------------
# 6) REF 非重叠回引 + 回引内容再次被回引
# ---------------------------------------------------------------------------

def case_ref_nonoverlap() -> FixtureCase:
    old = bytes(range(24))
    b = PatchBuilder(old)
    b.old_copy(0, 8)    # [0,8)  = old[0:8]
    b.ref_copy(0, 8)    # [8,16) 复制前缀窗口（n==d，不重叠自扩展）
    b.ref_copy(8, 8)    # [16,24) 回引刚生成的 [8,16)
    patch = b.finish()
    auth = _auth(("AUTH-REF2", 0, 24, "非重叠回引保护区"))
    return FixtureCase(
        name="ref_nonoverlap",
        title="非重叠回引与二级回引",
        description="两次 REF 均只读取当前已确定前缀；输出为 range(8) 重复三次。",
        old=old, patch=patch, auth=auth,
        expects={
            "status": "ok",
            "changed": [[8, 24]],
            "auth_matches": {0: "AUTH-REF2", 1: "AUTH-REF2", 2: "AUTH-REF2"},
            "output_equals": bytes(range(8)) * 3,
        },
    )


# ---------------------------------------------------------------------------
# 负例：REF 指向尚未确定的前缀（第一条指令就是 REF）
# ---------------------------------------------------------------------------

def case_ref_before_prefix_error() -> FixtureCase:
    old = bytes(range(16))
    patch = _raw_patch(old, [_ref(0, 4)], new_size=4)
    auth = _auth(("AUTH-X", 0, 16, "占位授权"))
    return FixtureCase(
        name="error_ref_before_prefix",
        title="负例：回引指向未确定前缀",
        description="out_len=0 时 REF(0,4) 违反信任边界，两个引擎都必须抛 "
                    "REF_PREFIX_VIOLATION。",
        old=old, patch=patch, auth=auth,
        expect_error="REF_PREFIX_VIOLATION",
    )


def case_old_out_of_range_error() -> FixtureCase:
    old = bytes(range(16))
    patch = _raw_patch(old, [_old(100, 4)], new_size=4)
    auth = _auth(("AUTH-X", 0, 16, "占位授权"))
    return FixtureCase(
        name="error_old_out_of_range",
        title="负例：OLD 引用越出冻结旧镜像",
        description="OLD_COPY off=100,n=4 超出 16B 旧镜像，两个引擎都必须抛 "
                    "OLD_RANGE。",
        old=old, patch=patch, auth=auth,
        expect_error="OLD_RANGE",
    )


def build_cases() -> list[FixtureCase]:
    return [
        case_shrink_old(),
        case_junction_same(),
        case_adjacent_endpoint(),
        case_adjacent_cross_boundary(),
        case_last_block_unauthorized(),
        case_ref_self_extend(),
        case_ref_nonoverlap(),
        case_ref_before_prefix_error(),
        case_old_out_of_range_error(),
    ]


def materialize(root: str | Path) -> list[Path]:
    """把全部夹具写成磁盘小夹具目录（old.bin / patch.dua / auth.json）。"""
    root_p = Path(root)
    written: list[Path] = []
    for case in build_cases():
        d = root_p / case.name
        d.mkdir(parents=True, exist_ok=True)
        (d / "old.bin").write_bytes(case.old)
        (d / "patch.dua").write_bytes(case.patch)
        (d / "auth.json").write_text(case.auth_json(), encoding="utf-8")
        # output_equals 是 bytes 预言值，仅供进程内测试，不写入 JSON 元数据。
        json_expects = {k: v for k, v in case.expects.items() if k != "output_equals"}
        meta = {
            "name": case.name,
            "title": case.title,
            "description": case.description,
            "expects": json_expects,
            "expect_error": case.expect_error,
        }
        (d / "expectations.json").write_text(
            json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        written.append(d)
    return written

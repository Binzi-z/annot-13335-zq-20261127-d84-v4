"""DUA/1 简明自有差分更新指令格式（小端、纯字节、教学用途）。

线布局
------
文件头（固定 58 字节，``<4sBBQ32sQI``，无对齐填充）：

====  ======  ==================================================
偏移  长度    字段
0     4       magic = ``b"DUA1"``
4     1       version = 1
5     1       flags（保留，必须为 0）
6     8       old_size  u64：冻结旧镜像字节数
14    32      old_sha256：冻结旧镜像的 SHA-256 摘要
46    8       new_size  u64：目标新镜像字节数（所有指令发射长度之和）
54    4       reserved  u32，必须为 0
====  ======  ==================================================

文件头之后是零个或多个**块（block）**，块是流式审计的分帧单位：

    u32 payload_len            本块指令字节数
    payload[payload_len]       指令序列，解析器必须恰好消耗 payload_len 字节

指令（每条以 u8 opcode 开头，所有整数小端）：

==========  =  ============================================================
opcode      名  编码与语义
----------  --  ------------------------------------------------------------
0x01        LIT ``u32 n; bytes[n]`` —— 直接发射指令流内联的 n 个字节。
0x02        OLD ``u64 old_off; u32 n`` —— 从**冻结旧镜像** ``old[old_off:old_off+n]``
              发射 n 字节；必须满足 ``old_off + n <= old_size``。
0x03        REF ``u64 ref_off; u32 n`` —— 从**当前已确定的输出前缀**回引
              n 字节，允许重叠自行扩展，语义见 :mod:`delta_audit.spec`
              与 SPEC.md；执行起点必须满足 ``ref_off < out_len``。
==========  =  ============================================================

约束：一个块内的指令不得越过该块 payload 边界；全部指令发射字节数必须
等于文件头 ``new_size``；块之后不得有尾随字节。

本模块只负责编解码与构造，不执行语义（执行见 interpreter / streaming）。
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

MAGIC = b"DUA1"
VERSION = 1

HEADER_STRUCT = struct.Struct("<4sBBQ32sQI")
HEADER_SIZE = HEADER_STRUCT.size  # 58
BLOCK_LEN_STRUCT = struct.Struct("<I")
U32 = struct.Struct("<I")
U64 = struct.Struct("<Q")

OP_LITERAL = 0x01
OP_OLD_COPY = 0x02
OP_REF_COPY = 0x03

OP_NAMES = {
    OP_LITERAL: "LITERAL",
    OP_OLD_COPY: "OLD_COPY",
    OP_REF_COPY: "REF_COPY",
}

# REF_COPY 跨块自行扩展的规范语义（两个引擎与报告共用同一表述）。
# L = 指令起点已确定输出长度；d = L - ref_off（距离窗口 W=Out[ref_off:L]）。
# 第 k 个发射字节 = W[k mod d]；等价于在增长中的 Out 上逐字节执行
# Out[L+k] = Out[ref_off+k]。该定义与流式分块/分块边界无关。
REF_SEMANTICS = (
    "Out[L+k] = W[k mod d], W=Out[ref_off:L], d=L-ref_off; "
    "equivalent to byte recurrence Out[L+k]=Out[ref_off+k] on the growing "
    "prefix; valid across arbitrary chunk and block boundaries "
    "(cross-block self-extension)"
)


class FormatError(Exception):
    """线格式非法（截断、魔数/版本错、越块、尾随字节等）。"""


class AuditError(Exception):
    """语义/信任边界错误：冻结钉不符、源越界、回引指向未确定前缀、尺寸不符。

    ``code`` 是稳定的机器可读错误码，测试与 CLI 依赖它。
    """

    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Header:
    old_size: int
    old_sha256: bytes
    new_size: int
    flags: int = 0
    reserved: int = 0

    @property
    def old_sha256_hex(self) -> str:
        return self.old_sha256.hex()


def pack_header(old_size: int, old_sha256: bytes, new_size: int,
                flags: int = 0) -> bytes:
    if len(old_sha256) != 32:
        raise ValueError("old_sha256 must be 32 bytes")
    return HEADER_STRUCT.pack(
        MAGIC, VERSION, flags, old_size, old_sha256, new_size, 0
    )


def parse_header(buf: bytes | bytearray | memoryview) -> Header:
    if len(buf) < HEADER_SIZE:
        raise FormatError(
            f"patch header truncated: need {HEADER_SIZE}, got {len(buf)}"
        )
    magic, version, flags, old_size, digest, new_size, reserved = (
        HEADER_STRUCT.unpack(bytes(buf[:HEADER_SIZE]))
    )
    if magic != MAGIC:
        raise FormatError(f"bad magic: expected {MAGIC!r}, got {magic!r}")
    if version != VERSION:
        raise FormatError(f"unsupported format version: {version}")
    if flags != 0:
        raise FormatError(f"unsupported flags: {flags}")
    if reserved != 0:
        raise FormatError("reserved header field must be zero")
    return Header(old_size=old_size, old_sha256=digest, new_size=new_size,
                  flags=flags, reserved=reserved)


def sha256_hex(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


class PatchBuilder:
    """按块构造 DUA/1 补丁。

    用法::

        b = PatchBuilder(old_image)
        b.begin_block()          # 可选：开启一个新的流式块（初始已有块 0）
        b.old_copy(0, 20)
        b.literal(b"NEWBYTE!")
        patch = b.finish()       # new_size 自动取累计发射长度
    """

    def __init__(self, old_image: bytes | bytearray):
        self._old = bytes(old_image)
        self._old_size = len(self._old)
        self._old_digest = hashlib.sha256(self._old).digest()
        self._finalized_blocks: list[bytearray] = []
        self._cur = bytearray()
        self._emitted = 0
        self._block_count = 1  # 初始块

    @property
    def emitted(self) -> int:
        """当前已累计发射的输出字节数（即下一条指令执行时的 out_len）。"""
        return self._emitted

    @property
    def block_count(self) -> int:
        return self._block_count

    def begin_block(self) -> "PatchBuilder":
        """结束当前块并开启下一块。空块也会被编码（测试需要显式分块）。"""
        self._finalized_blocks.append(self._cur)
        self._cur = bytearray()
        self._block_count += 1
        return self

    def literal(self, data: bytes | bytearray) -> "PatchBuilder":
        data = bytes(data)
        self._cur.append(OP_LITERAL)
        self._cur += U32.pack(len(data))
        self._cur += data
        self._emitted += len(data)
        return self

    def old_copy(self, old_off: int, length: int) -> "PatchBuilder":
        if old_off < 0 or length < 0:
            raise ValueError("OLD_COPY offset/length must be non-negative")
        if old_off + length > self._old_size:
            raise ValueError(
                f"OLD_COPY [{old_off}, {old_off + length}) outside frozen "
                f"old image of size {self._old_size}"
            )
        self._cur.append(OP_OLD_COPY)
        self._cur += U64.pack(old_off)
        self._cur += U32.pack(length)
        self._emitted += length
        return self

    def ref_copy(self, ref_off: int, length: int) -> "PatchBuilder":
        if ref_off < 0 or length < 0:
            raise ValueError("REF_COPY offset/length must be non-negative")
        # 构造期即可校验信任边界：回引起点必须落在“当前已确定前缀”内。
        if ref_off >= self._emitted:
            raise ValueError(
                f"REF_COPY ref_off={ref_off} not in determined prefix "
                f"[0, {self._emitted}); overlapping self-extension starts "
                f"inside the prefix window only"
            )
        self._cur.append(OP_REF_COPY)
        self._cur += U64.pack(ref_off)
        self._cur += U32.pack(length)
        self._emitted += length
        return self

    def finish(self, new_size: int | None = None) -> bytes:
        if new_size is None:
            new_size = self._emitted
        elif new_size != self._emitted:
            raise ValueError(
                f"declared new_size={new_size} != emitted={self._emitted}"
            )
        blocks = self._finalized_blocks + [self._cur]
        out = bytearray(pack_header(self._old_size, self._old_digest, new_size))
        for block in blocks:
            out += BLOCK_LEN_STRUCT.pack(len(block))
            out += block
        return bytes(out)

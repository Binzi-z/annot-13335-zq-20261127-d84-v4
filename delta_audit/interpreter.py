"""独立字节解释器（朴素内存参考实现 / oracle）。

这是与 :mod:`delta_audit.streaming` 完全独立的一条执行路径：

* 旧镜像、补丁、清单全部读入内存；
* 用最直白的索引解码循环逐条解释指令；
* REF_COPY 直接按 SPEC 的逐字节递归定义在 ``bytearray`` 上执行
  （``out.append(out[ref_off + k])``），不做任何分块/缓存优化；
* 分类用一次全量扫描构造游程。

它只进入**小夹具**做对照（验收测试），不用于大镜像测量——大镜像走
流式引擎。两个引擎对同一夹具必须产出相同的新镜像字节与同构审计报告。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .auth import Manifest
from .classify import scan_image_runs
from .format import (
    BLOCK_LEN_STRUCT,
    HEADER_SIZE,
    OP_LITERAL,
    OP_NAMES,
    OP_OLD_COPY,
    OP_REF_COPY,
    REF_SEMANTICS,
    U32,
    U64,
    AuditError,
    FormatError,
    parse_header,
)
from .report import build_report


@dataclass
class InterpResult:
    output: bytes
    report: dict[str, Any]


def _u32(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(buf):
        raise FormatError(f"truncated u32 at offset {pos}")
    return U32.unpack_from(buf, pos)[0], pos + 4


def _u64(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 8 > len(buf):
        raise FormatError(f"truncated u64 at offset {pos}")
    return U64.unpack_from(buf, pos)[0], pos + 8


def interpret(old_image: bytes | bytearray, patch: bytes | bytearray,
               manifest: Manifest, *,
               old_path: str | None = None,
               patch_path: str | None = None) -> InterpResult:
    """在内存中完整解释一个 DUA/1 补丁并生成审计报告。"""
    old = bytes(old_image)
    data = bytes(patch)

    if len(data) < HEADER_SIZE:
        raise AuditError("PATCH_TRUNCATED",
                         f"patch shorter than header ({len(data)} < {HEADER_SIZE})")
    header = parse_header(data[:HEADER_SIZE])

    # 信任边界 1：OLD 引用只能读冻结的旧版本——核对尺寸与 SHA-256 钉。
    if len(old) != header.old_size:
        raise AuditError(
            "OLD_SIZE_MISMATCH",
            f"frozen old image size {len(old)} != header old_size {header.old_size}",
        )
    digest = hashlib.sha256(old).digest()
    if digest != header.old_sha256:
        raise AuditError(
            "OLD_PIN_MISMATCH",
            "old image SHA-256 does not match the freeze pin in patch header",
        )

    out = bytearray()
    segments: list[dict[str, Any]] = []
    pos = HEADER_SIZE
    block_index = -1
    instruction_count = 0

    while pos < len(data):
        block_len, pos = _u32(data, pos)
        block_index += 1
        block_start = pos
        block_end = pos + block_len
        if block_end > len(data):
            raise FormatError(
                f"block {block_index} payload_len={block_len} exceeds patch end "
                f"(block starts {block_start}, patch size {len(data)})"
            )

        while pos < block_end:
            instr_offset = pos
            opcode = data[pos]
            pos += 1
            out_start = len(out)
            source: dict[str, Any]

            if opcode == OP_LITERAL:
                n, pos = _u32(data, pos)
                if pos + n > block_end:
                    raise FormatError(
                        f"LITERAL at {instr_offset} data [{pos},{pos + n}) "
                        f"crosses block {block_index} end {block_end}"
                    )
                payload = data[pos:pos + n]
                pos += n
                out.extend(payload)
                source = {
                    "kind": "LITERAL",
                    "stream_offset": instr_offset + 1 + 4,
                    "length": n,
                }

            elif opcode == OP_OLD_COPY:
                old_off, pos = _u64(data, pos)
                n, pos = _u32(data, pos)
                if old_off + n > len(old):
                    raise AuditError(
                        "OLD_RANGE",
                        f"OLD_COPY at {instr_offset} reads "
                        f"old[{old_off}:{old_off + n}) outside frozen old size "
                        f"{len(old)}",
                    )
                out.extend(old[old_off:old_off + n])
                source = {
                    "kind": "OLD_COPY",
                    "old_offset": old_off,
                    "length": n,
                    "frozen_old": True,
                }

            elif opcode == OP_REF_COPY:
                ref_off, pos = _u64(data, pos)
                n, pos = _u32(data, pos)
                # 信任边界 2：回引只能读当前已确定前缀。
                if ref_off >= len(out):
                    raise AuditError(
                        "REF_PREFIX_VIOLATION",
                        f"REF_COPY at {instr_offset} ref_off={ref_off} but only "
                        f"{len(out)} output bytes are determined; a back-reference "
                        f"must start inside the already emitted prefix",
                    )
                distance = len(out) - ref_off
                # 规范语义的逐字节直接实现：第 k 个发射字节读 out[ref_off+k]。
                # 由于 out 在本循环中增长，当 ref_off+k >= 初始前缀长度时，
                # 读到的正是本次回引刚自行扩展出的字节（跨任意分块同样成立）。
                for k in range(n):
                    out.append(out[ref_off + k])
                source = {
                    "kind": "REF_COPY",
                    "ref_offset": ref_off,
                    "length": n,
                    "distance": distance,
                    "self_extending": n > distance,
                    "semantics": REF_SEMANTICS,
                }

            else:
                raise FormatError(
                    f"unknown opcode 0x{opcode:02x} at patch offset {instr_offset}"
                )

            if len(out) > header.new_size:
                raise AuditError(
                    "NEW_SIZE_EXCEEDED",
                    f"emitted {len(out)} bytes exceeds header new_size "
                    f"{header.new_size}",
                )

            out_end = len(out)
            instruction_count += 1
            match = manifest.match(out_start, out_end)
            segments.append({
                "index": len(segments),
                "block_index": block_index,
                "instruction_offset": instr_offset,
                "opcode_code": opcode,
                "opcode": OP_NAMES.get(opcode, f"0x{opcode:02x}"),
                "out_start": out_start,
                "out_end": out_end,
                "length": out_end - out_start,
                "source": source,
                "auth_evidence": match.evidence(out_start, out_end),
            })

        if pos != block_end:
            raise FormatError(
                f"block {block_index} instruction stream consumed {pos - block_start} "
                f"bytes but payload_len={block_len}"
            )

    if pos != len(data):
        raise FormatError(f"trailing {len(data) - pos} bytes after last block")
    if len(out) != header.new_size:
        raise AuditError(
            "NEW_SIZE_MISMATCH",
            f"emitted total {len(out)} != header new_size {header.new_size}",
        )

    # 独立的全量单遍扫描分类（不使用 StreamingClassifier）。
    runs = scan_image_runs(bytes(out), old)

    inputs = {
        "old_path": old_path,
        "old_size": len(old),
        "old_sha256": header.old_sha256_hex,
        "patch_path": patch_path,
        "patch_size": len(data),
        "patch_sha256": hashlib.sha256(data).hexdigest(),
        "auth_source": manifest.source,
        "engine": "independent_byte_interpreter",
    }
    report = build_report(
        tool="delta_audit.interpreter",
        inputs=inputs,
        manifest=manifest,
        segments=segments,
        runs=runs,
        new_size=len(out),
        old_size=len(old),
        block_count=block_index + 1,
        instruction_count=instruction_count,
        output_sha256=hashlib.sha256(bytes(out)).hexdigest(),
    )
    return InterpResult(output=bytes(out), report=report)


def audit_paths(old_path: str | Path, patch_path: str | Path,
                auth_path: str | Path) -> InterpResult:
    old = Path(old_path).read_bytes()
    patch = Path(patch_path).read_bytes()
    manifest = Manifest.load(auth_path)
    return interpret(
        old, patch, manifest,
        old_path=str(old_path), patch_path=str(patch_path),
    )

"""文件分块流式审计器（受控内存 + 读取量计量）。

与 :mod:`delta_audit.interpreter` 的区别：

* 补丁按块/按指令增量解码，LITERAL 内联数据按 ``chunk_size`` 分块流过；
* 旧镜像用独立只读句柄按偏移读取（OLD 源读取与同偏移比较读取分别计数），
  启动时先做一次顺序 SHA-256 冻结钉校验；
* 新镜像写到输出文件（``output_path``），REF_COPY 通过独立读句柄回访
  “当前已确定前缀”，不把整个输出留在内存；
* REF 的跨块自行扩展按规范等价为“距离窗口 W 的循环复用”，用有界缓存
  （``ref_seed_cache_max``）或每次至多两段的跨度读取实现，内存与
  ``chunk_size`` + 缓存上限同阶；
* 全程统计各类字节读取/写入量，并用 ``tracemalloc`` + Windows PSAPI
  采样 Python 跟踪峰值与进程工作集峰值。

报告结构与解释器完全同构；小夹具上两者必须一致。
"""

from __future__ import annotations

import ctypes
import hashlib
import sys
import time
import tracemalloc
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .auth import Manifest
from .classify import StreamingClassifier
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

DEFAULT_CHUNK = 64 * 1024
DEFAULT_REF_SEED_CACHE_MAX = 256 * 1024
_VERIFY_CHUNK = 1 << 20


# ---------------------------------------------------------------------------
# 计量与内存采样
# ---------------------------------------------------------------------------

@dataclass
class Meter:
    chunk_size: int
    ref_seed_cache_max: int
    patch_bytes_read: int = 0
    old_verify_bytes: int = 0
    old_source_bytes: int = 0
    old_compare_bytes: int = 0
    output_written_bytes: int = 0
    output_ref_file_read_bytes: int = 0
    output_ref_logical_bytes: int = 0
    elapsed_seconds: float = 0.0
    memory: dict[str, Any] = field(default_factory=dict)

    @property
    def old_bytes_read_total(self) -> int:
        return self.old_verify_bytes + self.old_source_bytes + self.old_compare_bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_size": self.chunk_size,
            "ref_seed_cache_max": self.ref_seed_cache_max,
            "patch_bytes_read": self.patch_bytes_read,
            "old_verify_bytes": self.old_verify_bytes,
            "old_source_bytes": self.old_source_bytes,
            "old_compare_bytes": self.old_compare_bytes,
            "old_bytes_read_total": self.old_bytes_read_total,
            "output_written_bytes": self.output_written_bytes,
            "output_ref_file_read_bytes": self.output_ref_file_read_bytes,
            "output_ref_logical_bytes": self.output_ref_logical_bytes,
            "elapsed_seconds": round(self.elapsed_seconds, 6),
            "memory": self.memory,
            "buffer_budget_bytes": (
                self.chunk_size * 2 + self.ref_seed_cache_max
            ),
        }


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def sample_memory() -> dict[str, Any]:
    """采集 Python 分配跟踪峰值；Windows 上额外取 PSAPI 工作集峰值。"""
    snap: dict[str, Any] = {
        "python_traced_current_bytes": None,
        "python_traced_peak_bytes": None,
        "working_set_bytes": None,
        "peak_working_set_bytes": None,
        "sampler": "tracemalloc+psapi" if sys.platform == "win32" else "tracemalloc",
    }
    if tracemalloc.is_tracing():
        current, peak = tracemalloc.get_traced_memory()
        snap["python_traced_current_bytes"] = current
        snap["python_traced_peak_bytes"] = peak
    if sys.platform == "win32":
        try:
            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_ProcessMemoryCounters),
                ctypes.c_uint32,
            ]
            psapi.GetProcessMemoryInfo.restype = ctypes.c_int
            kernel32 = ctypes.windll.kernel32
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            ok = psapi.GetProcessMemoryInfo(
                kernel32.GetCurrentProcess(),
                ctypes.byref(counters),
                counters.cb,
            )
            if ok:
                snap["working_set_bytes"] = counters.WorkingSetSize
                snap["peak_working_set_bytes"] = counters.PeakWorkingSetSize
        except Exception as exc:  # 采样失败不应影响审计
            snap["psapi_error"] = repr(exc)
    return snap


# ---------------------------------------------------------------------------
# 读取辅助
# ---------------------------------------------------------------------------

def read_exact(f: Any, n: int) -> bytes:
    """从二进制文件对象读满 n 字节；EOF 提前到达即截断错误。"""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        part = f.read(remaining)
        if not part:
            break
        chunks.append(part)
        remaining -= len(part)
    if remaining > 0:
        raise FormatError(
            f"truncated stream: wanted {n} bytes, missing {remaining} "
            f"at offset {f.tell()}"
        )
    return b"".join(chunks)


def read_exact_or_eof(f: Any, n: int) -> bytes | None:
    """块头读取：干净 EOF（0 字节）返回 None；短读抛 FormatError。"""
    first = f.read(n)
    if not first:
        return None
    if len(first) == n:
        return first
    rest = read_exact(f, n - len(first))
    return first + rest


class PatchReader:
    """带块边界约束、计数与哈希的补丁顺序读取器。"""

    def __init__(self, f: Any, meter: Meter, hasher: Any):
        self.f = f
        self.meter = meter
        self.hasher = hasher
        self.block_end: int | None = None

    def tell(self) -> int:
        return self.f.tell()

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        if self.block_end is not None and self.f.tell() + n > self.block_end:
            raise FormatError(
                f"instruction read of {n} bytes at offset {self.f.tell()} "
                f"crosses block payload end {self.block_end}"
            )
        b = read_exact(self.f, n)
        self.meter.patch_bytes_read += len(b)
        self.hasher.update(b)
        return b

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return U32.unpack(self.read(4))[0]

    def u64(self) -> int:
        return U64.unpack(self.read(8))[0]


def verify_old_pin(old_path: Path, header: Any, meter: Meter) -> None:
    """顺序读取冻结旧镜像做尺寸 + SHA-256 钉校验（计数 old_verify_bytes）。"""
    hasher = hashlib.sha256()
    total = 0
    with open(old_path, "rb") as f:
        while True:
            chunk = f.read(_VERIFY_CHUNK)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
            meter.old_verify_bytes += len(chunk)
    if total != header.old_size:
        raise AuditError(
            "OLD_SIZE_MISMATCH",
            f"frozen old image size {total} != patch header old_size "
            f"{header.old_size}",
        )
    if hasher.digest() != header.old_sha256:
        raise AuditError(
            "OLD_PIN_MISMATCH",
            "old image SHA-256 does not match the freeze pin in patch header; "
            "OLD references may only read the frozen old version",
        )


# ---------------------------------------------------------------------------
# 流式引擎
# ---------------------------------------------------------------------------

_REF_SEMANTICS = REF_SEMANTICS


class _StreamEngine:
    def __init__(self, old_f: Any, out_w: Any, out_r: Any,
                 header: Any, manifest: Manifest, meter: Meter,
                 chunk_size: int, seed_cache_max: int):
        self.old_f = old_f
        self.out_w = out_w
        self.out_r = out_r
        self.header = header
        self.manifest = manifest
        self.meter = meter
        self.chunk = chunk_size
        self.seed_cache_max = seed_cache_max
        self.out_len = 0
        self.out_hash = hashlib.sha256()
        self.classifier = StreamingClassifier(header.old_size, self._read_old_compare)
        self.segments: list[dict[str, Any]] = []
        self.block_count = 0
        self.instruction_count = 0

    # -- 带计数的底层读取 --------------------------------------------------
    def _read_old_source(self, off: int, n: int) -> bytes:
        self.old_f.seek(off)
        b = read_exact(self.old_f, n)
        self.meter.old_source_bytes += len(b)
        return b

    def _read_old_compare(self, pos: int, n: int) -> bytes:
        self.old_f.seek(pos)
        b = read_exact(self.old_f, n)
        self.meter.old_compare_bytes += len(b)
        return b

    def _read_output_at(self, pos: int, n: int) -> bytes:
        self.out_r.seek(pos)
        b = read_exact(self.out_r, n)
        self.meter.output_ref_file_read_bytes += len(b)
        return b

    # -- 发射 + 分类 --------------------------------------------------------
    def emit(self, data: bytes) -> None:
        if not data:
            return
        pos = self.out_len
        self.out_w.write(data)
        self.out_w.flush()  # 保证独立读句柄能回访到本块
        self.out_hash.update(data)
        self.meter.output_written_bytes += len(data)
        self.out_len += len(data)
        self.classifier.feed(pos, data)

    # -- REF 的跨块自行扩展（分块实现，语义等价于规范逐字节递归） -------------
    def emit_ref(self, ref_off: int, n: int) -> dict[str, Any]:
        start_len = self.out_len
        if ref_off >= start_len:
            raise AuditError(
                "REF_PREFIX_VIOLATION",
                f"REF_COPY ref_off={ref_off} but only {start_len} output bytes "
                f"are determined; back-reference must start inside the prefix",
            )
        distance = start_len - ref_off
        self.meter.output_ref_logical_bytes += n

        if distance <= self.seed_cache_max:
            # 小距离窗口：一次性读入 W（有界），随后按 W 循环切片生成。
            seed = self._read_output_at(ref_off, distance)
            p = 0
            while p < n:
                c = min(self.chunk, n - p)
                phase = p % distance
                repeats = (phase + c + distance - 1) // distance
                chunk = (seed * repeats)[phase:phase + c]
                self.emit(chunk)
                p += c
        else:
            # 大距离窗口：每个发射块至多跨越 W 末端一次（chunk < distance），
            # 直接从输出文件按循环映射做跨度读取，不缓存整个窗口。
            p = 0
            while p < n:
                c = min(self.chunk, n - p)
                phase = p % distance
                chunk = bytearray()
                remaining = c
                cur_phase = phase
                while remaining > 0:
                    take = min(remaining, distance - cur_phase)
                    chunk += self._read_output_at(ref_off + cur_phase, take)
                    remaining -= take
                    cur_phase = 0
                self.emit(bytes(chunk))
                p += c

        return {
            "kind": "REF_COPY",
            "ref_offset": ref_off,
            "length": n,
            "distance": distance,
            "self_extending": n > distance,
            "semantics": _REF_SEMANTICS,
        }

    # -- 主循环 -------------------------------------------------------------
    def run(self, pf: Any, patch_hasher: Any) -> tuple[list[RangeLike], list[dict[str, Any]], int, int, str]:
        pr = PatchReader(pf, self.meter, patch_hasher)
        block_index = -1
        while True:
            header4 = read_exact_or_eof(pf, 4)
            if header4 is None:
                break
            if len(header4) < 4:
                raise FormatError("truncated block length field")
            self.meter.patch_bytes_read += 4
            patch_hasher.update(header4)
            payload_len = BLOCK_LEN_STRUCT.unpack(header4)[0]
            block_index += 1
            self.block_count += 1
            pr.block_end = pf.tell() + payload_len

            while pf.tell() < pr.block_end:
                instr_offset = pf.tell()
                opcode = pr.u8()
                out_start = self.out_len

                if opcode == OP_LITERAL:
                    n = pr.u32()
                    data_stream_offset = pf.tell()
                    remaining = n
                    while remaining > 0:
                        take = min(self.chunk, remaining, pr.block_end - pf.tell())
                        if take <= 0:
                            raise FormatError(
                                f"LITERAL at {instr_offset} exceeds block payload"
                            )
                        self.emit(pr.read(take))
                        remaining -= take
                    source = {
                        "kind": "LITERAL",
                        "stream_offset": data_stream_offset,
                        "length": n,
                    }

                elif opcode == OP_OLD_COPY:
                    old_off = pr.u64()
                    n = pr.u32()
                    if old_off + n > self.header.old_size:
                        raise AuditError(
                            "OLD_RANGE",
                            f"OLD_COPY at {instr_offset} reads "
                            f"old[{old_off}:{old_off + n}) outside frozen old "
                            f"size {self.header.old_size}",
                        )
                    produced = 0
                    while produced < n:
                        take = min(self.chunk, n - produced)
                        self.emit(self._read_old_source(old_off + produced, take))
                        produced += take
                    source = {
                        "kind": "OLD_COPY",
                        "old_offset": old_off,
                        "length": n,
                        "frozen_old": True,
                    }

                elif opcode == OP_REF_COPY:
                    ref_off = pr.u64()
                    n = pr.u32()
                    source = self.emit_ref(ref_off, n)

                else:
                    raise FormatError(
                        f"unknown opcode 0x{opcode:02x} at patch offset "
                        f"{instr_offset}"
                    )

                if self.out_len > self.header.new_size:
                    raise AuditError(
                        "NEW_SIZE_EXCEEDED",
                        f"emitted {self.out_len} exceeds header new_size "
                        f"{self.header.new_size}",
                    )

                out_end = self.out_len
                self.instruction_count += 1
                match = self.manifest.match(out_start, out_end)
                self.segments.append({
                    "index": len(self.segments),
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

            if pf.tell() != pr.block_end:
                raise FormatError("block payload not consumed exactly")
            pr.block_end = None

        if self.out_len != self.header.new_size:
            raise AuditError(
                "NEW_SIZE_MISMATCH",
                f"stream emitted {self.out_len} bytes but header new_size is "
                f"{self.header.new_size}",
            )
        runs = self.classifier.finish(self.out_len)
        return runs, self.segments, self.block_count, self.instruction_count, \
            self.out_hash.hexdigest()


# 仅用于类型注解的别名（避免循环导入感）。
RangeLike = Any


def audit_files(old_path: str | Path, patch_path: str | Path,
                manifest: Manifest, output_path: str | Path,
                *, chunk_size: int = DEFAULT_CHUNK,
                ref_seed_cache_max: int = DEFAULT_REF_SEED_CACHE_MAX,
                measure_memory: bool = True) -> dict[str, Any]:
    """流式审计一个补丁文件，返回与解释器同构的报告 dict。

    输出新镜像写入 ``output_path``（调用方负责其生命周期）；报告中带
    ``output_path`` 与 ``output_sha256``。
    """
    old_p = Path(old_path)
    patch_p = Path(patch_path)
    out_p = Path(output_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)

    if measure_memory:
        # 1 帧即可统计 Python 分配峰值；避免深栈捕获给逐字节分类热循环
        # 带来数量级的跟踪开销。
        tracemalloc.start(1)
        if hasattr(tracemalloc, "reset_peak"):
            try:
                tracemalloc.reset_peak()
            except Exception:
                pass

    meter = Meter(chunk_size=chunk_size, ref_seed_cache_max=ref_seed_cache_max)
    t0 = time.perf_counter()
    patch_hasher = hashlib.sha256()

    with open(patch_p, "rb") as pf:
        header_bytes = read_exact(pf, HEADER_SIZE)
        meter.patch_bytes_read += HEADER_SIZE
        patch_hasher.update(header_bytes)
        header = parse_header(header_bytes)

        verify_old_pin(old_p, header, meter)

        with open(old_p, "rb") as old_f, \
                open(out_p, "wb") as out_w, \
                open(out_p, "rb") as out_r:
            engine = _StreamEngine(
                old_f=old_f, out_w=out_w, out_r=out_r, header=header,
                manifest=manifest, meter=meter, chunk_size=chunk_size,
                seed_cache_max=ref_seed_cache_max,
            )
            runs, segments, block_count, instr_count, out_sha = engine.run(
                pf, patch_hasher
            )

    meter.elapsed_seconds = time.perf_counter() - t0
    meter.memory = sample_memory()
    # 计量完成后停止跟踪，避免同进程后续的 oracle 解释等工作承担
    # tracemalloc 的分配开销（峰值已快照进 meter）。
    if measure_memory and tracemalloc.is_tracing():
        tracemalloc.stop()

    inputs = {
        "old_path": str(old_p),
        "old_size": header.old_size,
        "old_sha256": header.old_sha256_hex,
        "patch_path": str(patch_p),
        "patch_size": patch_p.stat().st_size,
        "patch_sha256": patch_hasher.hexdigest(),
        "auth_source": manifest.source,
        "engine": "streaming_file_auditor",
    }
    report = build_report(
        tool="delta_audit.streaming",
        inputs=inputs,
        manifest=manifest,
        segments=segments,
        runs=runs,
        new_size=header.new_size,
        old_size=header.old_size,
        block_count=block_count,
        instruction_count=instr_count,
        measurements=meter.to_dict(),
        output_sha256=out_sha,
        output_path=str(out_p),
    )
    return report

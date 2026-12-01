# DUDA/1 差分更新写入审计器 —— 格式与语义规格

> 教学/验收用途。本系统只处理**教学用字节流**（合成旧镜像、合成 DUA/1
> 指令流）与**合成授权清单**（JSON），仅使用原生 Windows 上的
> Python 3.12 标准库；不读取真实固件、不访问设备、不发起网络请求。

实现包：`delta_audit/`；验收测试：`tests/test_acceptance.py`；
一键验收：`python run_acceptance.py`。

---

## 1. 审计目标与信任边界

审计器回答一个问题：**这条差分更新会改动哪些受保护字节，每段写入是否
有唯一授权支撑？** 三条不可逾越的边界：

1. **旧镜像引用只能读冻结的旧版本。** 补丁文件头携带旧镜像的
   `old_size` 与 SHA-256 钉；审计开始时对 `--old` 指定文件做一次顺序
   全量哈希校验，尺寸或摘要不符即抛 `OLD_PIN_MISMATCH` /
   `OLD_SIZE_MISMATCH` 并终止。`OLD_COPY` 指令的读取区间还必须落在
   `[0, old_size)` 内，否则 `OLD_RANGE`。审计过程中旧镜像文件以只读
   句柄打开，没有任何写路径。
2. **输出回引用只能读当前已确定的前缀。** 执行 `REF_COPY` 时，设当前
   已发射长度为 `L`，必须有 `ref_off < L`；否则 `REF_PREFIX_VIOLATION`。
   回引绝不读取尚未生成的输出位置（重叠自行扩展由第 4 节的递归语义
   定义，而不是“读未来字节”）。
3. **每段写入必须匹配唯一授权项。** 授权清单是半开区间
   `[start, end)` 的离散条目；匹配规则见第 5 节。相邻授权项即使端点
   相接（`A.end == B.start`）也永远是两个独立条目，**禁止合并**。

---

## 2. DUA/1 线格式（简明自有指令格式）

所有整数小端；多字节字段无对齐填充。

### 2.1 文件头（固定 58 字节，`struct.Struct("<4sBBQ32sQI")`）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 4 | magic | 固定 `b"DUA1"` |
| 4 | 1 | version | 固定 `1` |
| 5 | 1 | flags | 保留，必须为 `0` |
| 6 | 8 | old_size | 冻结旧镜像字节数 `u64` |
| 14 | 32 | old_sha256 | 冻结旧镜像 SHA-256 摘要 |
| 46 | 8 | new_size | 目标新镜像字节数（全部指令发射长度之和）`u64` |
| 54 | 4 | reserved | 必须为 `0` |

### 2.2 块（block，流式分帧单位）

文件头之后是零个或多个块：

```
u32 payload_len          # 本块指令字节数
payload[payload_len]     # 指令序列
```

解析器必须恰好消耗 `payload_len` 字节；一条指令的操作数/内联数据不得
越过块尾（越块即 `FormatError`）。块是流式审计的读取/记账单位；
输出语义与块边界无关（见第 4 节）。

### 2.3 指令

每条指令以 1 字节 opcode 开头：

| opcode | 名称 | 编码 | 语义 |
|---:|---|---|---|
| `0x01` | `LITERAL` | `u32 n; bytes[n]` | 发射指令流内联的 n 个字节 |
| `0x02` | `OLD_COPY` | `u64 old_off; u32 n` | 发射冻结旧镜像 `old[old_off:old_off+n]`；要求 `old_off+n <= old_size` |
| `0x03` | `REF_COPY` | `u64 ref_off; u32 n` | 按第 4 节语义，从当前输出前缀回引并可重叠自扩展 n 字节；要求 `ref_off < L` |

流结束约束：块之后不得有尾随字节；实际发射总长度必须等于头中
`new_size`（否则 `NEW_SIZE_MISMATCH` / `NEW_SIZE_EXCEEDED`）。

构造端见 `delta_audit.format.PatchBuilder`（`begin_block()` 显式分块，
`literal/old_copy/ref_copy` 累积发射长度，`finish()` 自动写头与分帧）。

---

## 3. 授权清单格式（合成，JSON）

```json
{
  "manifest_format": "dupa-auth/1",
  "description": "教学用合成授权清单",
  "items": [
    {"id": "AUTH-001", "start": 0, "end": 16, "note": "保护区 A"},
    {"id": "AUTH-002", "start": 16, "end": 32, "note": "保护区 B（与 A 端点相接）"}
  ]
}
```

规则：

* `id` 非空且全局唯一（重复即 `ManifestError`）；
* `start/end` 为整数且 `0 <= start <= end`，区间半开；
* 区间位于镜像家族共享的线性字节地址空间；教学格式中新旧镜像前缀同址
  对齐，因此授权坐标同时可与旧镜像尾部删除区间求交；
* 条目允许相邻（端点相接）；清单也允许区间重叠，但重叠会使落入交集的
  写入段产生 `ambiguous` 结论（见 5.2）。

---

## 4. REF_COPY 的跨块自行扩展语义（形式化定义）

设某条 `REF_COPY(ref_off, n)` 开始执行时，输出流 `Out` 已有 `L` 个
**已确定**字节（此前所有指令的发射结果）。定义距离

```
d = L - ref_off            # 必须 d >= 1（即 ref_off < L）
W = Out[ref_off : L]       # 长度 d 的“距离窗口”，完全位于已确定前缀中
```

该指令发射的 n 个字节定义为

```
Out[L + k] = W[k mod d]          对 k = 0, 1, ..., n-1
```

**等价的递归字节规则**（也是独立解释器的逐字节实现）：

```
对 k = 0..n-1:  Out.append( Out[ref_off + k] )
```

两条定义等价：第 k 步读取的下标 `ref_off + k` 始终小于当时输出长度
`L + k`（因为 `ref_off < L`）；当 `ref_off + k >= L` 时，读到的正是
本次回引在更早步骤刚自行扩展出的字节。归纳可得
`Out[L+k] = W[k mod d]`。

关键推论：

* **非重叠回引**：`n <= d` 时，源区间 `[ref_off, ref_off+n)` 完全落在
  确定前缀内（`n == d` 时恰好复制整个 W）。
* **自行扩展**：`n > d` 时，回引越过窗口末端，按 W 循环生长
  （例：种子 `ABCD`（`L=4`）后 `REF(0,12)` 产出 `ABCDABCDABCD`，
  最终段为 `ABCD*4`）。这正是 LZ 风格“匹配长度 > 距离”的重叠复制。
* **跨块/跨分块不变性**：该语义只依赖逻辑输出序列，与流式实现把 n
  切成多少个 `chunk_size` 块、是否存在审计块边界无关。流式引擎因此把
  回引实现为“循环窗口映射”：小距离窗口（`d <= ref_seed_cache_max`）
  有界读入 W 后按切片循环生成；大距离窗口按发射块做至多两段的跨度
  读取。验收以 `chunk_size = 1/2/3` 与极小缓存上限压测，要求与朴素
  逐字节解释器逐字节一致（`tests/test_acceptance.py`）。

---

## 5. 授权匹配与“每段证据”

### 5.1 匹配规则

对每个写入段 `[s, e)`（一条指令的全部发射范围），在清单中找**包含**
它的条目：

```
item 包含 segment  ⇔  item.start <= s 且 e <= item.end
```

* 恰有 1 个包含项 → `matched`，该段获得唯一授权；
* 0 个包含项 → `unauthorized`；若与若干条目部分相交，证据列出这些
  重叠项及其交区间（典型：单段跨越两个仅端点相接的授权接缝）；
* ≥2 个包含项（清单重叠）→ `ambiguous`。

**不得把相邻两项拼接成一条授权**：匹配只做“单条目包含”，不存在
`A ∪ B` 合并区间。夹具 `adjacent_auth_endpoint`（两段分别命中
`AUTH-LEFT [0,16)`、`AUTH-RIGHT [16,32)`）与 `adjacent_cross_boundary`
（一条 `[0,32)` 段跨接缝 → `unauthorized`，并列出两项重叠证据）
双向锁定该规则。

### 5.2 段证据（`segment_evidence[]`）

每段一条，字段包括：段序号、块序号、指令在补丁中的绝对偏移、opcode、
输出区间 `[out_start, out_end)`、长度、**来源出处**
（`LITERAL` 的流内偏移 / `OLD_COPY` 的旧偏移与长度 / `REF_COPY` 的
`ref_off、distance、self_extending、semantics`）、`auth_evidence`
匹配证据，以及该段相对旧版的实际字节计数 `comparison`
（changed/equal/inserted 字节数）。

`auth_evidence` 对 `matched` 给出 `item_id`、`item_range` 与包含关系
几何（段在授权项内的偏移与两侧余量）；对失败给出 `verdict`、
`reason`、候选/重叠条目及交区间。

---

## 6. 报告的四类产出

报告（`artifacts` 示例：`sample-shrink-report.json`、
`sample-cross-report.json`）顶层：

| 字段 | 含义 |
|---|---|
| `changed_ranges` | **最终字节实际发生变化的位置**：`i < old_size` 且 `new[i] != old[i]` 的极大游程（`{start,end,kind:"modified"}`） |
| `unchanged_covered_ranges` | **被显式覆盖但碰巧未改变的保护区**：相等游程与每个授权项求交、按授权项切分的极大区间；每条带 `auth_id`、`segment_indices` 与逐段交切 `segment_parts`。相邻授权绝不合并 |
| `deleted_ranges` | **输出尺寸调整导致的删除**：`new_size < old_size` 时旧尾部 `[new_size, old_size)`；标注与之相交的授权项 `auth_ids` |
| `provenance_gaps` | **出处无法证明的情况**：所有 `unauthorized` / `ambiguous` 段的定位、原因与重叠授权证据 |
| `inserted_ranges` | 附带：新镜像增长部分 `i >= old_size`（旧版无对应字节） |
| `segment_evidence` | 第 5 节的逐段写入—唯一授权匹配证据 |
| `findings` / `summary` / `measurements` | 阻断/警告/信息级发现、计数汇总、内存与读取量 |

分类坐标约定：位置 `i < min(old,new)` 按**同偏移**比较 `new[i]` 与
`old[i]`；`i >= old_size` 为 inserted；`[new_size, old_size)`（仅当
缩短）为 deleted。两条引擎路径（流式状态机 vs 全量单遍扫描）产出的
游程必须一致。

报告状态：`status = "ok"` 当且仅当没有任何 blocker
（`UNAUTHORIZED_WRITE` / `AMBIGUOUS_AUTHORIZATION`）；否则
`"violations"`。CLI 退出码：`0` 审计完成且 ok；`3` 审计完成但有
出处阻断；`1` 格式/钉/源边界/IO 错误（stderr 带稳定错误码）。

---

## 7. 双引擎对照与验收覆盖

| 引擎 | 位置 | 角色 |
|---|---|---|
| 独立字节解释器 | `delta_audit/interpreter.py` | 全量读入、最直白索引解码、REF 逐字节递归、单遍扫描分类；仅用于小夹具 oracle |
| 流式审计器 | `delta_audit/streaming.py` | 文件分块解码、有界缓冲、输出落盘 + 读句柄回访、增量游程分类、计量；用于全部场景与大镜像 |

`tests/test_acceptance.py::IndependentInterpreterVsStreaming` 对 9 个
合成夹具逐一比较：重建字节 SHA-256、投影后的完整报告
（区间/证据/汇总/findings），并对流式引擎施加
`(chunk=3,seed_cache=1)`、`(2,100)`、`(1,64KiB)` 极端分块压测。

指定验收场景（均有显式测试方法）：

1. **旧尺寸缩短** `shrink_old`：64B→40B；变更仅 `[20,28)`；删除
   `[40,64)` 且与 `AUTH-TAIL` 相交。
2. **交界处的相同字节** `junction_same_bytes`：16B LITERAL 段
   `[16,32)` 中仅 `[20,28)` 变化，交界 `[16,20)`、`[28,32)` 相同，
   经 `segment_parts` 举证归属于该 LITERAL 段。
3. **两个授权仅端点相接** `adjacent_auth_endpoint`（正向唯一匹配）
   + `adjacent_cross_boundary`（跨接缝单段被拒、不合并）。
4. **最后一个块才发现的未授权写入** `last_block_unauthorized`：3 块，
   坏段在 `block_index=2` 的最后一块 `[32,48)`；流式读完全部补丁
   （`patch_bytes_read == patch_size`）。
5. 额外：REF 自扩展/非重叠/二级回引、REF 与 OLD 越界负例（双引擎
   抛同一错误码）、清单重叠歧义、重复 ID、磁盘夹具往返、CLI 退出码。

运行：

```powershell
python -m unittest discover -s tests -v     # 16 个测试
python run_acceptance.py                       # 物化夹具 + 全套测试 + 基准 + artifacts/acceptance_report.json
python tools\build_fixtures.py                 # 重新物化 fixtures/
python tools\run_benchmark.py                  # 大镜像测量表 + artifacts/benchmark.json
```

---

## 8. 受控内存与读取量测量

测量在**独立子进程**中按场景进行（`delta_audit/bench.py`），每个场景
只跑一个审计，PSAPI `PeakWorkingSetSize` 与 `tracemalloc` 峰值不被
其他场景污染；计数器来自审计器内带计数的读取路径：

* `old_verify_bytes`（冻结钉顺序哈希）、`old_source_bytes`
  （OLD_COPY 载荷）、`old_compare_bytes`（同偏移比较）；
* `patch_bytes_read`、`output_written_bytes`；
* `output_ref_file_read_bytes`（回引实际从输出文件读回的字节）与
  `output_ref_logical_bytes`（REF 指令语义发射量）。

2026-12-02 在本机 Windows + Python 3.12（标准库）实测
（`artifacts/benchmark.json`、`artifacts/acceptance_report.json`）：

| 场景 | 规模 | Python 跟踪峰值 | 进程 WS 峰值 | 关键读取量 | 审计耗时 |
|---|---|---:|---:|---|---:|
| `large_change` 大镜像单段变更 | 旧/新 16 MiB；3 段（2 OLD + 64B LIT） | ≈ 2.02 MiB | ≈ 23.4 MiB | old 读合计 48.00 MiB（verify 16 + source 16−64 + compare 16）；patch 157 B；输出写 16 MiB | ≈ 0.05 s |
| `long_ref` 长输出回引用（大距离窗口） | 8 MB；3 MB OLD 前缀 + 5 MB REF(d=3 MB) | ≈ 2.02 MiB | ≈ 23.1 MiB | REF 逻辑 5 MB = 输出文件回读 5 MB；old 合计 18.12 MiB；输出写 7.63 MiB | ≈ 3.7–4.1 s（差异块逐字节分类） |
| `long_self_extend` 长自扩展回引 | 64B 种子 + REF(d=64, n=16 MiB) | ≈ 1.27 MiB | ≈ 21.6 MiB | 16 MiB 逻辑扩展仅触发 **64 B** 输出回读（窗口循环复用）；输出写 ≈16 MiB | ≈ 0.07 s |

断言上限（测试内固化）：Python 跟踪峰值 < 16 MiB、进程 WS 峰值
< 128 MiB；bench 自检上限分别为 32 MiB / 160 MiB。对照朴素全量
加载：16 MiB 镜像 + 16 MiB 输出仅字节对象就需 ≥32 MiB，而流式
数据路径缓冲上限为 `2*chunk_size + ref_seed_cache_max = 384 KiB`
（默认 64 KiB 分块、256 KiB 种子缓存）。每个场景还由独立字节检查
（循环公式校验 / 区域比对）与独立解释器 oracle 哈希对照确认输出正确。

---

## 9. 目录

```
delta_audit/
  format.py      DUA/1 线格式、异常码、PatchBuilder、REF 语义常量
  auth.py        合成清单加载/校验、唯一包含匹配与证据
  classify.py    流式游程状态机（整块快路径）+ 解释器单遍扫描
  report.py      报告聚合、四类产出、JSON
  interpreter.py 独立朴素字节解释器（小夹具 oracle）
  streaming.py   文件流式审计器、计数计量、内存采样
  fixtures.py    9 个合成教学夹具与期望
  bench.py       大镜像/长回引用场景与子进程测量
  cli.py         audit 命令与退出码
tests/test_acceptance.py  16 个验收测试
tests/test_fixture.py     仓库自带 fixture.json 格式检查（保持通过）
tools/build_fixtures.py   物化 fixtures/
tools/run_benchmark.py    测量表与 artifacts/benchmark.json
run_acceptance.py         一键验收
fixtures/                 物化的小夹具（old.bin/patch.dua/auth.json/expectations.json）
```

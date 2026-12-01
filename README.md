# DUDA —— 教学用差分更新写入审计器

固件团队验收前审计“差分更新会改动哪些受保护字节”的教学实现。
**只处理合成教学字节流与合成授权清单**：原生 Windows + Python 3.12
标准库（`json/struct/hashlib/dataclasses/unittest/subprocess/
tracemalloc/ctypes` 等），不接触真实固件或设备，无第三方依赖、无网络。

题面：[`task/PROMPT.txt`](task/PROMPT.txt)；完整格式与语义规格：
[`SPEC.md`](SPEC.md)。仓库自带的 `fixture.json` 格式检查由
`tests/test_fixture.py` 保留并通过。

## 它做什么

1. 定义简明自有指令格式 **DUA/1**（文件头钉住冻结旧镜像的尺寸与
   SHA-256；块分帧；`LITERAL / OLD_COPY / REF_COPY` 三种指令）。
2. 三条信任边界：
   - `OLD_COPY` 只能读**冻结旧版本**（启动全量哈希钉校验 + 区间越界检查）；
   - `REF_COPY` 只能读**当前已确定前缀**（`ref_off < out_len`），并给出
     形式化的**跨块自行扩展**语义 `Out[L+k] = W[k mod d]`（等价逐字节
     递归，与分块边界无关）；
   - 每段写入必须被清单中**恰好一个**授权项包含；相邻仅端点相接的授权
     **绝不拼接合并**，跨接缝段判 `unauthorized`。
3. 报告四类结论（另附段级匹配证据）：
   - 最终字节**实际变化**的位置 `changed_ranges`；
   - 被显式覆盖但**碰巧未改变**的保护区 `unchanged_covered_ranges`
     （按授权项切分，带逐段 `segment_parts` 举证）；
   - 尺寸缩短导致的**删除** `deleted_ranges`（含相交授权）；
   - **出处无法证明**的段 `provenance_gaps`（无授权/跨接缝/多授权歧义）；
   - `segment_evidence`：每段写入 ↔ 唯一授权项的完整匹配证据。
4. **双引擎对照**：独立朴素字节解释器（`delta_audit/interpreter.py`，
   全量内存、REF 逐字节递归）进入 9 个小夹具，与文件流式审计器
   （`delta_audit/streaming.py`，有界缓冲、输出落盘、读取量/内存计量）
   在默认与极端分块（chunk=1/2/3、缓存=1B）下逐字节、逐报告对照。
5. 验收覆盖题面四个必测场景 + 大镜像测量：
   - 旧尺寸缩短（`shrink_old`）；
   - 交界处相同字节（`junction_same_bytes`）；
   - 两个授权仅端点相接（`adjacent_auth_endpoint` /
     `adjacent_cross_boundary`）；
   - 最后一个块才发现的未授权写入（`last_block_unauthorized`）；
   - 16 MiB 大镜像单段变更、8 MB 长输出回引用（5 MB 回读）、
     16 MiB 自扩展回引（仅 64 B 窗口回读）的受控内存与读取量测量。

## 快速开始

```powershell
# 一键验收：物化 fixtures/ + 16 个 unittest + 三个大镜像基准，
# 写出 artifacts/acceptance_report.json（末尾打印 ACCEPTANCE PASSED）
python run_acceptance.py

# 只跑测试
python -m unittest discover -s tests -v

# 重新物化小夹具（fixtures/<case>/{old.bin,patch.dua,auth.json,expectations.json}）
python tools\build_fixtures.py

# 大镜像/长回引用测量表 -> artifacts/benchmark.json
python tools\run_benchmark.py
```

## 命令行审计

```powershell
python -m delta_audit.cli audit `
  --old fixtures\shrink_old\old.bin `
  --patch fixtures\shrink_old\patch.dua `
  --auth fixtures\shrink_old\auth.json `
  --report artifacts\report.json `
  --new-out artifacts\new-image.bin
```

退出码：`0` 报告 status=ok；`3` 审计完成但存在未授权/歧义写入；
`1` 格式/冻结钉/源边界/IO 错误（stderr 带 `[CODE]`）。
示例报告：`artifacts/sample-shrink-report.json`（缩短场景，ok）、
`artifacts/sample-cross-report.json`（跨相邻授权，violations，退出码 3）。

## 实测结果（2026-12-02，Windows + Python 3.12 标准库）

- 测试：**16/16 通过**（含双引擎对照、四场景、负例、CLI 冒烟、
  三个独立子进程大镜像测量），全套约 10 秒。
- 16 MiB 单段变更流式审计：Python 跟踪峰值 ≈ **2.0 MiB**、进程工作集
  峰值 ≈ **23 MiB**（数据路径缓冲预算 384 KiB）；旧镜像读取合计
  48 MiB（钉校验/源拷贝/同偏移比较各 16 MiB 量级），审计耗时 ≈ 0.05 s。
- 8 MB 长回引用：5 MB REF 逻辑量与输出文件回读量精确相等；
  Python 峰值 ≈ 2.0 MiB、WS ≈ 23 MiB。
- 16 MiB 自扩展回引：16 MiB 逻辑发射仅触发 **64 B** 输出回读
  （距离窗口循环复用）；Python 峰值 ≈ 1.3 MiB。

完整数字与逐项自检见 `artifacts/acceptance_report.json`、
`artifacts/benchmark.json`（运行 `run_acceptance.py` 后生成）。

## 目录

```
delta_audit/     格式、授权、分类、报告、双引擎、夹具、基准、CLI
tests/           test_acceptance.py（验收）+ test_fixture.py（仓库自带）
tools/           build_fixtures.py、run_benchmark.py、_profile_scale.py
fixtures/        物化的 9 个合成小夹具
task/PROMPT.txt 题面
SPEC.md          格式与语义规格（含 REF 跨块自扩展定义）
run_acceptance.py  一键验收
artifacts/       运行产物（gitignore）：报告/基准/示例
```

所有输入均为确定性生成的合成字节流与清单；`fixture.json` 中的
S01/S02/S03（sourceGeneration / writeIntent / protectedSpan）事件与本
实现的“源字节生成 → 写入意图指令 → 受保护跨度授权”三层模型对应。

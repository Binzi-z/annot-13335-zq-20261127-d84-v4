"""DUDA —— 教学用差分更新写入审计器（仅 Python 3.12 标准库）。

模块划分：
  format      自有 DUA/1 指令线格式与构造器
  auth        合成授权清单加载与“唯一授权项”匹配
  classify    流式 new-vs-old 游程分类
  report      审计报告聚合 / JSON 序列化
  interpreter 独立朴素字节解释器（小夹具对照基准）
  streaming   文件分块流式审计器（受控内存 + 读取量计量）
  fixtures    合成教学夹具
  bench       大镜像 / 长回引用测量
  cli         命令行入口

本包只处理教学字节流与合成清单，不接触真实固件或设备。
"""

__version__ = "1.0.0"
FORMAT_NAME = "DUA/1"
REPORT_SCHEMA = "dupa-audit-report/1"
AUTH_SCHEMA = "dupa-auth/1"

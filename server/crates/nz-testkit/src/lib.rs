//! 测试向量加载与差分驱动（Python oracle → Rust）。
//!
//! 向量由 `tools/export_vectors.py`（Python 侧，待建）导出到 `tests/vectors/*.json`：
//! AES/TSF4G/帧、GBK 码表、canonical JSON、TDR 编解码、错误表、SQLite fixture 初始化 SQL；
//! 以及 Gate-2 回放 `--variant rust` 收集/比对接口。

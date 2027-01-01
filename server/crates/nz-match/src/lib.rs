//! 局内数据面预留与 22 对局 DS 登记表。
//!
//! 当前阶段：`nz-lobby` 在 `C2ZN_ReqStartMatch`（41235）时为玩家分配一局 DS 记录（`match_id`、
//! 每局随机 16 字节 `DSKey`、DS 端点），原子写入本地 JSON 登记表；`nz22-gateway` 的 battle UDP
//! 数据面按 `session_id → uin` 查同一份登记表拿 `DSKey` 解 `aes_encrypt_wire`。
//! 这对应官方服务端“按 uin/对局保留 DS 并下发 DSInfo”的最小模型；多局/多成员的完整 `MatchActor`
//! （mpsc 上行、tick、出站批发送）仍待后续实现。

pub mod registry;

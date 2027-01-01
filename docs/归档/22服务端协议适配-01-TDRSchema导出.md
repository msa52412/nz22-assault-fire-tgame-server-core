# 22 服务端适配 · 01：22 TDR Schema 导出（协议层地基）

时间：2026-12-28 晚  
范围：把 21 服务端用的 TDR schema 机制迁到 22；**不含** 网关 TLS 实现与局内 DS 协议（后者仍未解开，另行推进）。

## 1. 做法

新增 `scripts/export_tdr_schema.py`：直接读 21/22 的 `proto_c2*.tdr`，导出与 `server/data/room_schema.json` 完全同构的 JSON
（`structures.<名>.fields[{name,type,size,capacity,count_ref,nested}]` + `source/source_sha256`）。

推导出的 TDR 字段规范化规则（全部来自 21 真实 TDR 与 21 现成 `room_schema.json` 的逐字段比对）：

| 项 | 规则 |
| --- | --- |
| 字符串 type 21 | `size=1, capacity=1, count_ref=null` |
| 结构体 type 1 | `nested` = 字段项 w[28]+0x110 指向的结构名；`size` = 该结构头尺寸；`capacity` = w[7] |
| 标量 | `size` = 类型宽度；type 3（u8）且容量>1 视为字节数组 `size=1`；type 17 为 4 字节（float，本轮补充） |
| 动态计数 | w[22] 指向另一字段项：`w[22]+0x11c` = 目标字段地址；仅当本字段是数组时写 `count_ref`（计数字段自身不写反向引用） |

## 2. 校验

- 用该脚本重生成 **21** `proto_c2zn.tdr`：1934 结构，与 21 `server/data/room_schema.json` 的 19 个结构逐字段比对 **0 差异**。
- 残留告警：c2zn 20 条（字段类型 1 但 w[28] 目标未通过 `tdr_parse` 严格校验，出现在 PVP 统计类结构，与登录/大厅/房间无关），字段 `nested=null` 保留其余信息。
- `proto_c2zn_x64.tdr` / `c2geo_x64` / `c2cs_x64` 与 21 的 `zn2ds/ds2dsm/player_db`（21/22 同字节）在 `tdr_parse` 下表结构为 0，沿用旧结论：线格式以 32 位 `proto_c2*.tdr` 为准。

## 3. 产物

| 文件 | 内容 |
| --- | --- |
| `server/data22/schemas/proto_c2zn_schema.json` | 22 全量 1985 结构 |
| `server/data22/schemas/proto_c2geo_schema.json` | 22 全量 624 结构 |
| `server/data22/schemas/proto_c2cs_schema.json` | 22 全量 644 结构 |
| `server/data22/room_schema.json` | 21 的 19 个房间/房间列表结构 + `ZN2C_NtfStartMatch`、`PersonMatch_LodingMember`（供 22 版 `nz-tdr` 直接内嵌） |

## 4. 21→22 语义差量（已核对，与旧评估文档有出入处以本节为准）

- `proto_c2zn`：1934 → 1985（**+51 结构，0 删除**）；共有结构里 **17 个**字段级变化，新增字段 28 个、删除 0。
- `proto_c2geo` / `proto_c2cs`：各 +14 结构（名字相同的一套），9 个结构有字段变化（与 c2zn 中同名结构一致）。

关键结构：

- **`ZN2C_NtfStartMatch` 与 `GameServerInfo` 字段布局 21/22 完全相同**（`Result(u16)+DSInfo:GameServerInfo(Ip4/Port2/DSKey[16]/Domain字符串/IsUseDomain1)+Count(u16)+Members:PersonMatch_LodingMember[32] count_ref=Count`）。
- **`MatchSettings` 末尾新增 `ClientVersion`（type 21 字符串）**——这是 22 与 21 房间/开局路径唯一实质差异；所有内嵌 `MatchSettings` 的结构（`MatchRoomInfo`、`BasicMatchRoomInfo`、`C2ZN_ReqCreateMatchRoom/SetMatchSettings`、`ZN2C_NtfSetMatchSettings/ResEnterMatchRoom/ResMatchRoomList` 等）随之增长，字符串是长度前缀+动态长度，因此是"尾部追加"兼容读法。
- **登录/建号/切区请求末尾新增 3 字段**：`C2ZN_ReqLogin`、`C2ZN_ReqCreateAccount`、`C2ZN_ReqSwitchZoneLogin` → `Is64Bit(u16)`、`Version(string)`、`IsNewUI(u16)`（22 客户端会带 `"1.0.x"/64位/新UI`，21 服务端按旧结构解析会缺这 3 个字段）。
- 其它（非大厅主链）：`PlayerInfo` +KillTotal98K/KillTotalTigerAK/KillTotalSSQXT/Th5TreasureResetTime；`PlayerGameScore` +IsCross/SourceZone；`RecycleDetailInfo` +Count；`MonsterInfo` +KillStatus；`CSWeaponPackConfig` 容量 100→300 且 +StarNum；`PVEPlayerStatisAD` 伤害值 32→64 位并 +2 字段；新增任务/天赋/预道具/隐私等 51 个结构（见 schema 文件）。

## 5. 下一步（服务端适配 22 的剩余工作，按依赖顺序）

1. `nz-tdr` 与新 crate 支持 22 schema：以 `data22/room_schema.json` 对齐 `room.rs` 行为（字段增补 `ClientVersion` 等，`RoomCodec` 编码需支持 22 结构）。
2. `nz-lobby` 登录/房间流程按 22 结构适配（登录 40960 持 `Is64Bit/Version/IsNewUI`、`StartMatch` 下发 `41242` 而不是 `local_match`）。
3. `nz22-gateway`（TLS 24443 + `4B len + JSON` 头分流 `account_api/geo/zone/city/battle`）——P2 的活，也是 22 客户端能连上的前提。
4. 局内 DS（battle/NZBT/DSKey/DS 宿主）仍按原评估留到 P4，且 DS 协议尚未解开。

## 6. 续：21 服务端代码接入 22 协议（已编译、已过测试）

- `nz-tdr`：`RoomCodec::embedded_21()` / `embedded_22()`（22 内嵌 `data22/room_schema.json`）。新增 `tests/room22.rs`：
  - 22 的 `MatchSettings` 缺省编码 = 21 字节 + `0000000100`；带 `ClientVersion="1.0.0.1"` 时与 Python 参考字节逐字节一致；
  - `ZN2C_NtfStartMatch` 155 字节向量（Result=0x8100 + DSInfo(127.0.0.3:17779, DSKey 01..10, Domain 空) + 2 个成员，含 GBK 昵称）编码/解码一致；
  - 22 房间 schema 21 个结构空对象编解码全通过。
- `nz-services::packets`：`parse_login_request` 同时接受 21（22 字节 body）与 22（末尾 `Is64Bit u16 + Version string(u32 len + GBK + NUL) + IsNewUI u16`）的 `C2ZN_ReqLogin`；`zone_login_response` 响应体不变（33 字节，22 响应是否相同待客户端实测）。新增 `crates/nz-services/tests/login22.rs`（3 用例）。
- `nz-lobby`：`RoomSession::handle` 增加 `codec: &RoomCodec` 参数；`LobbyOptions/LobbyStart` 增加 `room_codec` 字段；连接层诊断房间与房间命令均用注入的 codec；22 登录请求会额外发事件 `client_login_protocol_22{is64_bit,version,is_new_ui}`。新增 `crates/nz-lobby/tests/room22.rs`：22 建房→响应 41227/41221/41250，回包与房列表均保留 `MatchSettings.ClientVersion`；21 编解码器回归不变且读不了 22 字节。
- `nz-bin/nz-server`：新增 `--proto <21|22>`（默认 21；配置文件键 `proto`），选择内嵌 schema。
- `cargo build -p nz-bin` 通过；`cargo test --workspace` 全部通过（nz-tdr 18、nz-services 3+、nz-lobby 2 等）。
- 未验证/待办：22 登录响应（40961）布局是否与 21 相同、`C2ZN_ReqCreateAccount` 22 扩展字段的服务端处理、22 客户端经 TLS 网关接入（`nz22-gateway`）。


## 7. 续：`nz22-gateway` 单端口 TLS 网关（Python 标准库实现，已端到端自测）

- 说明：本机 cargo 无法从 rsproxy 拉新 crate（新增 rustls/tokio-rustls/rcgen 会失败），Rust 版网关暂缓；先用 Python 3.12 标准库实现并验证协议，后续可平移到 `nz22-gateway` Rust crate。
- 文件：`scripts/nz22_gateway.py`（网关）、`scripts/test_nz22_gateway.py`（端到端自测，真 TLS + 校验 SAN）。
- 能力：
  - `4B 大端长度 + JSON` 网关头（读上限 4096，回包紧凑 JSON）；`{version:1, service, ...}` 分流。
  - `account_api`：`register`（SQLite `nz22_accounts.sqlite`，PBKDF2-HMAC-SHA256）、`login`（签发 `credential{uin, invite_id(32hex), secret(64hex)}` + `expires_in/expires_at`）、`guard_begin`（校验凭据，回 `guard{lease,nonce,seq:0,heartbeat_seconds:5,expiry_seconds:25}`）、`guard_pulse`（回 `accepted/seq/nonce/state∈running|stopped`）；错误码走客户端安全码表（`username_taken`/`invalid_credentials` 等）。
  - `battle`：准入（invite/secret）后 `{"action":"poll"}` → 前 N 次 `{"status":"pending"}`（`--battle-ready-after-polls`，默认 2）→ `{"status":"ready", credentials{version,session_id,uin,match_id,generation,secret,expires_at}, server_udp{host,port}, local_udp_port:17779}`；同连接重复 poll 返回同一 session；`generation` 全局递增、退役 session 记录可查。
  - `geo/zone/city`：准入后与内部 TPDU 后端（`--geo-port 10170` / `--zone-port 10171` / `--city-port`）双向字节中继（`select`）。
  - `update`：回 `updates_unavailable`。
  - 证书：缺省用 `openssl` 生成自签 CA 证书（CN/SAN=`nz2022.private`，CA:TRUE），写出 `--cert-out/server_cert.pem`（可直接当客户端 `server_ca.pem` 信任锚）与 `server_key.pem`；也可 `--cert/--key` 指定。
- 自测结果：`python scripts/test_nz22_gateway.py` → `PASS: nz22_gateway end-to-end`（覆盖 register/重复注册/login/错密码/guard_begin/guard_pulse、battle pending→ready 凭据字段、geo 中继回显、错误 secret 拒绝、update 不支持、version 非法、TLS 校验证书 SAN）。
- 未验证：真实 22 登录器/客户端接入（需要改 `own_launcher_config.json` host 与 CA + 拉起 TGame，属 P0/P1 下一步）；`redeem`/CDK 未实现；`guard_pulse` 的 `state` 目前恒 running（除 stopped/blocked 输入）。


## 8. 续：Rust 版 `nz22-gateway` crate（已补齐并通过端到端测试）

- 镜像/代理排查：`C:\bin\rust\cargo\config.toml` 已配 `rsproxy-sparse` 镜像（正常）；之前拉包失败是因为 git 全局 `http.proxy=http://127.0.0.1:7897`（当前代理未启动）被 cargo 继承。已在 `server/.cargo/config.toml` 写 `[http] proxy = ""` 覆盖，cargo 可正常从 rsproxy 拉 `rustls 0.23 / tokio-rustls 0.26 / rcgen 0.13`（ring provider，无 aws-lc 原生编译）。
- crate：`server/crates/nz22-gateway`（workspace 成员，`nz22-gateway` 二进制，默认 `127.0.0.1:24443`），实现与 Python 版同协议：
  - `header.rs` 网关头（4B 大端 + JSON，入 4096 / 出 65536 上限）；
  - `db.rs` SQLite 账号库（PBKDF2-HMAC-SHA256，uin 自增从 100001 起）；
  - `gateway.rs` `account_api`(register/login/guard_begin/guard_pulse)、`battle`(pending N 次→ready 凭据 + `server_udp` + `local_udp_port=17779`，generation 递增)、`geo/zone/city` 准入后 `copy_bidirectional` 中继、其余 service 回 `unsupported_service`；
  - `tls.rs` 自签 CA 证书生成（CN/SAN=`nz2022.private`）或加载 `--cert/--key`，`--cert-out` 写出 `server_cert.pem`/`server_key.pem`。
- 运行：`cd D:\nz22\server && cargo run -p nz22-gateway -- --bind 127.0.0.1:24443 --cert-out ..\logs --db ..\logs\nz22_accounts.sqlite --geo-port 10170 --zone-port 10171`。
- 测试：
  - `cargo test -p nz22-gateway`：5 用例（网关头往返/超限/非对象、账号注册登录 guard 全流程、battle 凭据形状与 generation 递增、DB 注册登录）。
  - `python scripts/test_nz22_gateway.py --gateway-bin <path>/nz22-gateway.exe`：与 Python 版共用同一端到端脚本，真实 TLS 校验证书 SAN，`PASS: nz22_gateway end-to-end (rust)`。
  - `cargo test --workspace` 全部通过。


## 9. 续：真实 22 启动器模块对网关的端到端验证（Python/Rust 两版均通过）

- 脚本：`scripts/verify_22_client_against_gateway.py`（可加 `--gateway-bin <exe>` 测 Rust 版）。
- 用 `runtime/import_tree` 里的**原版 22 pyc 模块**（非测试替身）直连网关：
  - `online2022.account_client.AccountClient(..., sni_enabled=False)`：`register`（activation_code 需 8..128 位 `[A-Za-z0-9_-]+`）、重复注册 `username_taken`、`login`（拿到 `AccountSession`，`credential` 含 `uin/invite_id/secret`）、错密码 `invalid_credentials`。
  - `cloud_guard2022.exchange`：`guard_begin`（返回 `guard{lease,nonce,seq:0,heartbeat_seconds:5,expiry_seconds:25}`）与 `guard_pulse`。**修正**：`guard_pulse` 响应也必须包在 `{"ok":true,"guard":{accepted,seq,nonce,state}}` 里（`exchange` 只认 `reply['guard']`），已同步修 Python/Rust 两版网关与测试。
  - `online2022.verified_tls.create_verified_context(..., sni_enabled=False)` + `online2022.client_bridge.connect_gateway`：自签证书（CN/SAN=`nz2022.private`，无 SNI）通过 SAN 校验与准入。
  - `battle`：`remote.send_header({"action":"poll"})` → 2×`pending` → `ready`，`BattleCredentials.from_tls_payload` 校验通过（`session_id` 32hex、`secret` 64hex、`uin` 一致），`server_udp{host,port}`、`local_udp_port=17779` 正常。
  - `geo` 准入同样通过。
- 结果：`PASS: 22 client modules against gateway (python)` 与 `PASS: 22 client modules against gateway (rust)`；`cargo test -p nz22-gateway` 5/5；`scripts/test_nz22_gateway.py` 两版均 PASS。
- 下一步（P0 剩余 / P1）：
  1. 用自写轻量启动器（移植 `own_game_bootstrap.OwnGameRuntime`，绕开原启动器的 host/CA/哈希钉死）把 `own_launcher_config.json` 等效配置指向 `127.0.0.1:24443` + 生成的 `server_cert.pem`（作 `server_ca.pem`），拉起 Win64 `TGame.exe -q <uin> -NZOnlineToken=… -windowed -nosplash -nomovies`；
  2. 验证 TGame 回环连接到 geo/zone（网关当前原样中继到内部后端，22 TPDU 握手/信封差异是 P3 的活）；
  3. DS 门：Win64 TGame 能否 `?listen` 当主机（局内 DS 协议仍未解开，P4）。


## 10. 续：轻量启动器真机拉起 Win64 TGame（P0 闭环达成，卡在 22 TPDU 认证响应）

- 新增 `launcher/run_22_local.py`（P1-A2 雏形）：按需起网关（Rust 二进制优先，缺省 Python 版，默认 `127.0.0.1:24443`，证书写 `logs/certs/server_cert.pem`，账号库 `logs/nz22_accounts.sqlite`）→ 用真实 `AccountClient(..., sni_enabled=False)` 登录/注册拿 `AccountSession` → 借原版 `own_game_bootstrap.OwnGameRuntime`（回环中继 10001 geo / 10000 zone + `TCLS_SHAREDMEMEMORY<pid>` IPC + `-q <uin> -windowed -nosplash -nomovies -NZOnlineToken=…`）拉起 `client/Binaries/Win64/TGame.exe`（sha256 校验通过、管理员权限 OK）。不修改 `client/` 任何原文件；退出时杀进程（含 own_game_bootstrap 跟踪到的 TGame 子进程）。
- 实测（2026-12-28 20:46）：TGame 成功创建（`game_created`），约 15–20 秒后：
  - `battle admitted` → `battle ready uin=100001 session_id=… generation=1 udp=127.0.0.1:17779`（真实 22 `BattleController` 收到 ready）。
  - `geo admitted uin=100001 initial_key_ok=true`，TGame 经回环中继向网关发来首帧 TPDU：69 字节、`cmd=3`（`header_bytes=69 body_bytes=0`），`extension` 57 字节，`declared_auth_bytes=40`、`wrapper_version=1`、`wrapper_cipher_bytes=32`。
- 把 22 模式 `nz-server`（`--proto 22`，21 代码底座）挂在网关后端（10170/10171）后再跑：nz-server 收到同一帧并解析为 `auth{encryption:3, service:0, auth_type:3}`，回了 `cmd=8?` 控制帧（`550e08040000002d...`，45 字节 0x10 载荷），但 TGame 立刻主动断开（`Client closed connection`），游戏内提示“网络连接断开”。
- 结论：P0 客户端侧闭环已通（账号→battle ready→TGame→TLS 网关→回环中继→SPDU 首帧到达后端）。当前阻塞点明确在 **22 TPDU/tsf4g 认证响应**：21 服务端对 22 的 `cmd=3` 认证帧所回的控制帧不被 22 客户端接受（22 认证算法/响应布局或 `cmd`/封装差异，属 P3 协议适配；需按 22 `TGame.exe` 认证路径或 22 `game_srv_v5`/tsf4g mode 差异逐字节对齐）。
- 附：TGame 启动到真正连 geo 约需 15–20 秒；若只等 10 秒会看到 `geo_connections=0`（非失败）。


## 11. 续：IDA 逆向解开 22 TPDU 握手，真机 TGame 通过认证进入 zone 登录

详细报告：`D:\nz22\analysis\ida\00-README-22TPDU握手逆向结论.md`（含函数表、证据、脚本）。要点：

- **结论**：22 `ProtocalHandler.dll` 的 method=3 加密就是 **AES-128-CBC + 固定 IV + `tsf4g` 尾**（= 21 `nz-wire::seal/open_envelope`），但**会话密钥种子 = launcher LoginKey**（IPC key = `own_game_bootstrap.self.key` = 网关 admission `initial_key`），不是 21 固定 `LOGIN_KEY`，也不是账号库 login_key → 之前“网络连接断开”的根因。
- 22 AUTH 帧尾部 = `ext[16]=0x28` + 40 字节 `online2022.launcher_ipc.build_ipc` 的 `project_ticket`（`>HIH(1,issued_at,32)`+32 随机），纯不透明，服务端可忽略。
- 22 握手顺序与 21 一致：`AUTH(3)`→`SYN(8)`→`SYNACK(9)`→`IDENT(4)`→`PLAIN(2)`→`CHGSKEY(1)`→`cmd=0` AppPacket（新 key）。
- 落地：
  - Rust/Python 网关中继 geo/zone/city 时先向后端写 28 字节 `NZ22KEY1 + key16 + uin4`（key=initial_key）；
  - `nz-lobby` `proto22`：握手前读 prelude 覆盖 key/uin，跳过 21 store 逻辑并校验 AUTH uin；后续沿用 `seal/open_envelope`；
  - `nz-server --proto 22` 同时启用 `RoomCodec::embedded_22()` + `proto22`。
- 真机验证（`logs/p0_backend4`、`p0_backend5`）：完整握手 `synack_verified`、`session_key_sent`；geo ping/zone list 正确应答；zone 22 登录成功（`is64_bit=1 version="1.0.1.112" is_new_ui=0`），已下发 0xA001/0xA005/金钱/背包；下一请求 0xA008 装备因 `--no-account-api`（store=None）报 `Equipment requires persistent local account` → 下一步启用账号持久化（store/session）。
- 运行提示：geo 通告的 zone 必须指向启动器回环中继：本轮用 `--advertise-host 127.0.0.3 --zone-port 10000`（后端 zone 监听 127.0.0.1:10000，relay 在 127.0.0.3:10000，无冲突）；网关 `--zone-port 10000`。


## 12. 静态分析定位并修复：22 `ZN2C_ResLogin` 末尾新增 `IsCloseCharge i16`（真机验证通过）

- 现象回顾：22 客户端在 `0xA008 → 0xA009` 后静默 **10.000 秒**主动关闭 zone 连接，弹出“网络连接断开:非常抱歉，服务器现在已经爆满，请稍后再试”；服务端无报错。尝试 3 秒心跳、下发 `40973 NtfPlayerRoleType` 均无效（已回退）。
- 静态分析（离线）：
  - 22 客户端 `TGame.exe` 的 `.tp6/.tvm0` 段受保护无法反编译；其可读 UTF-16 日志串与 21 版逐条一致（`HandleMessage_Response_Login ... MainChannelID/SubChannelID/... Msg.wResult` 等）。
  - 关键：**`ZN2C_ResLogin` 实际是 TDR 结构**（在 `proto_c2zn.tdr` 结构表里，之前导出脚本因 `FreeProps` 容量 256×70=17920 超出过滤阈值而漏掉）。手写解析 TDR 结构表得到布局：
    `Result u16, MainChannelId u32, SubChannelId u32, ServerTime u64, TGamePoint i32, GoldPoint i32, FreePropCount i16, FreeProps[FreePropCount] PropInfo, IsNewbie u8, AreaId i32[, IsCloseCharge i16]`。
  - 21：10 字段（无 `IsCloseCharge`），FreePropCount=0 时 **33 字节**（与旧 21 服务端 33 字节响应吻合，故 21 客户端可用）。
  - 22：11 字段，末尾追加 `IsCloseCharge i16(2)`，最小 **35 字节**。旧响应少 2 字节 → 22 客户端 TDR 解码截断 → 登录处理未完成（所以不立刻发 `41476 GetPlayerDefineInfo`，10 秒后超时断线并弹通用断线语）。`0xA008` 是超时前另一路请求，误导了排查。
- 修复：
  - `nz-services::packets::zone_login_response(..., proto22: bool)`：`proto22=true` 时在 AreaId 后追加 `IsCloseCharge=0 i16`，21 保持 33 字节不变；`nz-lobby/connection.rs` 传入 `self.options.proto22`。
  - `crates/nz-services/tests/login22.rs`：22 响应 35 字节且前 33 字节与 21 相同、尾部 `00 00`；`cargo test -p nz-services -p nz-lobby -p nz-tdr` 全过。
  - 顺带把 22 `PlayerInfo`（末尾 +KillTotal98K/KillTotalTigerAK/KillTotalSSQXT/Th5TreasureResetTime，共 +20B）补齐：`server/data22/player_schema.json` + `PlayerCodec::embedded_22()`（`nz-tdr/tests/player22.rs`）。
- 真机验证（`logs/p0_backend13`，`--proto 22` + 账号库）：
  - 登录响应 35 字节后，客户端立刻发出 `41476`（GetPlayerDefineInfo）并进入与 21 相同的登录后大厅请求序列（`65285/61732/62721/64022×4/16643/16640/16389/16672/16674/17153/64039/16995/16993/16948/16998/44961/65282×2/40993/53250/44544/44560/44996/49165…`），不再出现 `0xA008` 抢先与 10 秒断线；连接持续存活（客户端每 5 秒 `49165 ReqCardInfo` + 心跳），服务端无报错。61 个未实现命令仍走 `zone_application_unimplemented`（与 21 基线相同）。
- 备注：`scripts/export_tdr_schema.py` 仍会漏掉带超大嵌套数组的结构（如 `ZN2C_ResLogin` 的 `FreeProps`），`server/data22/schemas/*.json` 未含该结构；协议修复以本节的 TDR 结构表手工核对为准，后续可按需把导出过滤阈值放宽。

## 13. 22 一键启停脚本（VBS 调 Python，参考 21 端）

- 入口 VBS（根目录，UTF-16LE+BOM，模板同 `D:\NZ21\*.vbs`）：
  - `一键启动本地服.vbs` → `start-all`；`一键停止本地服.vbs` → `stop-all`
  - `启动本地服务端.vbs` / `停止本地服务端.vbs` → `start-server` / `stop-server`
  - `启动本地客户端.vbs` / `停止本地客户端.vbs` → `start-client` / `stop-client`
  - `查看状态.vbs` → `status`
  - 统一逻辑：定位 `launcher\nz22_ctl.py`；Python 优先 `root\runtime\python\python.exe`，否则本机 `D:\ys7.3\app\runtime\python\python.exe`，再回退 `python`；`chcp 65001` + `PYTHONUTF8=1` 运行 `nz22_ctl.py <action> --pause`。
- 控制核心 `launcher/nz22_ctl.py`（纯标准库）：
  - `start-server`：以 detached 方式拉起 `nz-server --proto 22 --data-dir server/data --account-db logs/run22/accounts.sqlite --no-account-api --bind-host 127.0.0.1 --advertise-host 127.0.0.3 --geo-port 10170 --zone-port 10000 --output-dir logs/run22/server_out --seconds 86400 --stop-file logs/run22/server.stop`；等 10170/10000 就绪后再起 `nz22-gateway --bind 127.0.0.1:24443 --cert-out logs/certs --db logs/nz22_accounts.sqlite --geo-port 10170 --zone-port 10000 --battle-ready-after-polls 2`，等 24443 就绪。PID 写 `logs/run22/pids/{server,gateway}.pid`。
  - `stop-server`：写 `server.stop` 让后端优雅退出（6s 超时兜底 taskkill），再结束网关；并按映像名清理残留 `nz-server.exe` / `nz22-gateway.exe`。
  - `start-client`：要求网关 24443 已监听；detached 运行 `launcher/run_22_local.py --attach --port 24443 --seconds 0`（`run_22_local.py` 新增 `--attach` 连接已有网关、`--seconds<=0` 长驻），PID 写 `client.pid`，最多等 15s 确认 `TGame.exe` 出现。
  - `stop-client`：taskkill 启动器 PID（/T）+ 结束所有 `TGame.exe`。
  - `status`：显示 PID 状态、10170/10000/24443 端口、`TGame.exe` 等进程、证书与日志目录。
- 日志位置：`logs/run22/server.log`、`logs/run22/gateway.log`、`logs/run22/client.log`、证据 `logs/run22/server_out/server.jsonl`；证书 `logs/certs/server_cert.pem`。
- 验证：`py_compile` 通过；`status`（经 `--pause` 管道输入）只读运行正常。实际 `start-*`/`stop-*` 未在本轮执行（当时用户已有客户端会话，避免干扰）；如启动时提示端口被占用，先运行“一键停止本地服.vbs”清理残留。

## 14. 修复“建房正常、开始游戏一直连接中”：22 `StartMatch(41235)` 需回 `NtfStartMatch(41242)`（DSInfo+成员）

- 现象（`logs/run22/server_out/server.jsonl`，用户经 VBS 启动真机）：房间创建/进入/列表/频道/记录请求都正常（`41226→41227/41221/41250`、`41216→41218`、`41266→41267` 等）。点“开始游戏”时客户端发 `41235 C2ZN_ReqStartMatch`（body 1 字节 `00`），服务端走了 21 的 `local_match` 分支：只记录 `local_match_start_pending_ds`，回 `41236` 两字节 `019c`（Result=412，pending DS），之后客户端不再发任何房间命令，界面一直“连接中”（客户端每 5s `49165` 轮询仍在，连接没断）。
- 原因：21 服务端 `rooms.rs` 的 `41235` 只做本地切图/返回 pending，从不发 22 的 `ZN2C_NtfStartMatch(41242)`；22 客户端要等 0xA11A 的 DSInfo（Ip/Port/DSKey/Domain/IsUseDomain + 成员列表）才会进入加载/连接 DS。
- 修复（`crates/nz-lobby/src/rooms.rs`，`nz-tdr/src/room.rs`）：
  - `RoomCodec::has_structure()`；`RoomSession::handle` 的 `41235` 在 22（codec 含 `ZN2C_NtfStartMatch`）时：回 `41236 ZN2C_ResStartMatch` 且 Result=`33024(0x8100 SUCCESS)`，紧接着下发 `41242 ZN2C_NtfStartMatch`：`Result=33024`、`DSInfo{Ip=0x7f000003(127.0.0.3), Port=17779, DSKey=01..10(16B), Domain="", IsUseDomain=0}`、`Count=1`、`Members=[当前玩家：Uin/Nickname/Level=1/Camp=1...]`；事件 `local_match_start_ds_issued{room_id,uin,ds_ip,ds_port,ds_key,members}`。21 行为保持 `41236 + 019c` 不变。
  - 常量 `LOCAL_DS_IP/LOCAL_DS_PORT/LOCAL_DS_KEY` 目前为占位值（后续 DS/NZBT UDP 侧实现要与之一致）。
- 测试：`crates/nz-lobby/tests/room22.rs` 新增 `start_match_22_sends_res_and_ntf_with_dsinfo`（41236→33024 + 41242 解码校验 DSInfo/成员）、`start_match_21_unchanged_pending_ds`；`cargo build -p nz-bin`、`cargo test --workspace` 通过。
- 待验证/下一步：需要重启 22 服务端（旧进程还是旧二进制）再让客户端点开始；按文档 §11，客户端随后会尝试经本地回环 `127.0.0.3:17779/udp`（启动器战斗隧道）连 DS，而目前网关只实现了 TLS 控制面（battle `server_udp` 指向 `127.0.0.1:17779`，没有进程监听），下一步若卡在连接 DS/加载，需要实现 battle UDP 侧（NZBT 解封 + DSKey 层）与本地 DS 宿主（Win64 TGame `?listen` 待验证）。

## 15. 续：`DSInfo.Ip` 字节序修正（`0x0300007F` = `127.0.0.3`），加载后未发 DS UDP 的根因

- 第 14 节上线后真机（`logs/run22` 重启）：`41235` 收到 `41236 8100` + `41242`（94 字节），客户端从“连接中”进入加载画面；zone 每 5s `49165` 心跳正常、服务端无错误。
- 但检查发现客户端并未连本地 DS：`127.0.0.1:17779/udp` 抓包 0 个包；TGame 无 127.0.0.3 UDP 连接、无磁盘 IO（CPU 空转），说明它把 DS 地址解成了别的 IP（3.0.0.127）在等超时。
- 对照 `cloud_native_ping2022.handoff_key`（官方 `0xA11A` 校验函数）：
  - 期望 `>HIH == (33024, 50331775, 17779)`，其中 `50331775 = 0x0300007F`，即 `Ip` 字段为 `inet_addr` 语义（`127.0.0.3` → host u32 `0x0300007F`），TDR 大端上线字节应为 `03 00 00 7F`；
  - 其余布局与我们一致：`Domain` 字符串（长度含 NUL，空串 `00000001 00`，占 5 字节）→ `IsUseDomain=0` → `Count >H` → 成员（`Uin >Q` + 3 个字符串容量 12/32/32 + 26 字节固定段）；官方校验通过说明成员/字符串/计数布局正确。
  - 我们此前写的是 `0x7F000003`（字节 `7F 00 00 03`），客户端按 `inet_addr` 解释为 `3.0.0.127`。
- 修复：`crates/nz-lobby/src/rooms.rs` `LOCAL_DS_IP = 0x0300_007F`；`room22.rs` 新增断言 `body[0..8] == 81 00 03 00 00 7f 45 73`；用 Python 参考编码器生成 88B `ZN2C_NtfStartMatch` 交给 `cloud_native_ping2022.handoff_key(body, 10001)` 校验通过并返回 DSKey；`cargo test -p nz-lobby --test room22` 4/4 通过。
- 部署：新后端放在 `bin/nz-server.exe.new`；`launcher/nz22_ctl.py` 的 `start-server` 启动前自动 `os.replace` 切换（运行中文件被锁时需先停服）；`start-client` 改为 `-u`/无缓冲，`logs/run22/client.log` 以后可实时查看启动器/隧道统计。
- 下一步：需用户先“一键停止本地服”再“一键启动本地服”后重试；客户端若开始向 `127.0.0.3:17779/udp` 发 DS 握手包，目前 `server_udp 127.0.0.1:17779` 仍无监听，需要实现 battle UDP 侧（NZBT 解封 + DSKey 层）与本地 DS 宿主。

## 16. 续：battle UDP 入口（NZBT 解封 + DSKey 解包日志）已实现，等待抓取真实 UE3 握手包

- 第 15 节 IP 修正生效后的真机观测（`logs/run22/server_out/server.jsonl`，08:56:30 起）：`41242` 字节恢复为 `81000300007f4573...`；客户端进入“加载中”，每 ~0.2s 向 `127.0.0.3:17779/udp` 发 66~82 字节数据报，启动器隧道把它们以 NZBT 发到 `server_udp=127.0.0.1:17779`（6 秒 31 个包，源 `127.0.0.1:64520`）。此前该端口无监听，所以游戏一直“加载中”。
- 新增 `crates/nz22-gateway` battle UDP 数据面入口（`gateway.rs::run_battle_udp`，`main.rs` 随网关启动）：
  - 绑定 `server_udp_host:server_udp_port`；解析 NZBT 头 `!4sBB16sQ`（magic `NZBT`, ver=1, direction=1, session_id, seq）；
  - `GatewayState` 保存当前 `battle_creds`（`new_battle_creds(uin)` 时写入，按 `session_id` 查）；HKDF-SHA256（salt=session_id 16B、ikm=secret 32B、info=`NZ-online2022-battle-v1\0` + context，context=`uin u32 BE + generation u64 BE + match_id_len u16 BE + match_id`，64B → c2s key 前 32B）；AES-256-GCM（nonce=4 零字节+seq u64 BE，AAD=header30B+context，tag 取尾部 16B），与 `online2022.battle_tunnel.BattleCodec` 逐字段一致；
  - 解出 inner 后再按 `research.ds_wire2022.aes_decrypt_wire` 格式（`u32le len + AES-128-ECB(pad, DSKey=01..10)`）尝试解出原生 UE3 包；
  - 日志 `battle udp listening ...` / `battle udp rx ... inner_len=.. ds=len=.. hex=..`（前 30 包与每百包/失败时打印），当前只观测不回复。
- 依赖：gateway 增加 `aes`（workspace）、`aes-gcm 0.10`、`hkdf 0.12`；新增测试 `battle_udp_decrypts_nzbt_and_dskey_vector`（Python 参考向量：sid 00..ff、secret 00..1f、uin=100001、gen=1、match_id=nz22-m1，wire 66B → inner 20B → hello_payload `000190190000721b0000`）；`cargo test -p nz22-gateway` 6/6 通过。
- 部署：`bin/nz22-gateway.exe.new` 已暂存；`nz22_ctl.py` 的 `start-server` 启动前自动替换网关（同 server 机制）。
- 下一步：用户停止并重新启动本地服 → 重新建房开始 → 读取 `logs/run22/gateway.log` 中解出的 UE3 包（大概率是 UE3 ControlChannel 的 hello/challenge），再决定 DS 侧实现（listen-host / 最小握手响应）。

## 17. 已解开 battle UDP 载荷：客户端在发 UE3 ControlChannel Hello（等待 DS Challenge/Welcome）

- 第 16 节网关 UDP 入口上线后真机（09:01，session `b5c5ab3a96c4c4f46397a3d2b8878601`）：`gateway.log` 解出新西兰隧道 → DSKey 内层 UE3 包，6 秒 31 包：
  - 第 1 个（NZBT seq 0，66B）：inner 20B → DSKey 解密 17B `00800520804001400064060080dc060040` → `parse_ue3_packet`：`packet_id=0`，control 通道 0 open/reliable bunch，payload `000190190000721b0000` = `hello_payload(min=6544(0x1990), current=7026(0x1b72))`；
  - 中间为 `packet_id=1..4` 的 2 字节纯 ACK 包（`xx 40`）；随后每 5 个包重传一次 Hello（packet_id 5/10/15/20/25）。
  - 结论：NZBT + DSKey + UE3 信封解析全部正确；客户端卡在加载是因为没有 DS 回复 UE3 Challenge/Welcome（当前 gateway UDP 只记录不回复）。
- 下一步（DS 门）：优先尝试起第二个 22 `TGame.exe` 作为 `?listen` 主机（真实 UE3 NetDriver，代理透明转发 UE3 包）；需实测 Win64 TGame 能否无登录 IPC / 通过地图 URL 直接进 listen 地图。若不行，再评估在 gateway 实现最小 UE3 ControlChannel 应答（参考 `cloud_native_ping2022.handoff_key` / `research.ds_wire2022.native_control_messages` 的 NMT_Challenge/Welcome 格式：`0x03 + <I version + FString challenge`、`0x01 + FString map + FString game`）。

## 18. 模拟 DS 走到 Welcome：加载界面显示玩家后断联；直接传地图 URL 起 listen 主机未绑定 7777

- 网关 DS 转发桥（`--ds-udp 127.0.0.1:17780`）+ `scripts/ds22_fake.py`（Challenge→Welcome）真机：
  - Hello → 回 `NMT_Challenge(0x03 + ver 7026 + fstring)`，客户端回 `Login(0x04, netspeed=100000, response="0", url=:17779/UTFrontEnd?Name=Player1?Team=1?Uin=100001...)`；
  - 回 `NMT_Welcome(0x01 + "ATD17-Maya_21_Main" + "TGATD17Game.TGATD17Game")` 后客户端发送 control ch0 seq3 空 bunch，界面进入加载并显示玩家名单，随后因没有真实 DS 世界（Join 后 Actor 复制）断联；客户端停止发送（TGame 进程仍存活）。
- listen-host 试验：借用 `OwnGameRuntime` 机制（IPC + `-q/-NZOnlineToken`）并在命令行首位加 `ATD17-Maya_21_Main?Game=TGATD17Game.TGATD17Game?listen`，TGame 父/子进程存活 22 秒但未监听 UDP 7777（也未连本地 relay），说明仅靠地图参数不能让它无登录上下文直接进 listen 地图。
- 当前已停掉测试服务端/客户端/模拟 DS；后续要真正进图需真实 UE3 游戏世界（listen 主机需要从完整登录流程触发；或实现 UE3 服务端同步，成本高）。

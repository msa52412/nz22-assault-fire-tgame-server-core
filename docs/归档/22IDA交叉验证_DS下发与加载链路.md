# 22 IDA 库交叉验证：DS 下发 / 保留 / 加载链路的客户端侧证据

目的：上一轮对官方云服 `43.248.133.212:24443` 的探测只能拿到未认证行为（见 `docs/22官方云服服务端探测与DS下发机制.md`）。本轮回到 **IDA 库**（`analysis/ida/*.i64`，对象均为 **22 Win64** 客户端二进制）交叉核对：
官方“保留并回复 DS”在客户端侧到底被哪些消息、哪些字段消费，以及还有哪些我们没实现的 DS 相关命令。

- `TGame.exe.i64` ← `client/Binaries/Win64/TGame.exe`，sha256 `4ec4485311de…2ee560`
- `ProtocalHandler.dll.i64` ← `client/Binaries/Win64/ProtocalHandler.dll`，sha256 `a467052f556f…fa25`
- 本轮脚本：`analysis/ida/ida_protocal_ds_scan.py`、`ida_tgame_ds_scan.py`、`tgame_strings_ds.py`
- 本轮产物：`analysis/ida/protocal_ds_scan.txt`、`tgame_ds_scan.txt`、`tgame_ds_strings.txt`

---

## 1. 静态可达性（先说限制）

| 目标 | IDA 结果 | 结论 |
| --- | --- | --- |
| `ProtocalHandler.dll` | 23 条关键字命中、1 个命中函数；符号只有 `CGameServerProtocalHandler`（Tenio）、`CUDPClient`、`SessionKey` | **完全不包含 DS/Host/StartMatch/Handoff/battle/17779 逻辑**；它只是到 zone 的 TPDU 传输（握手/换钥那一套），DS 交接不在这里 |
| `TGame.exe` | 段全是 `.tp6`/`.tvm0`（保护/虚拟化），命中的 172 条字符串 **0 个函数 xref**，Hex-Rays 不可用 | 拿不到代码逻辑与交叉引用；但 `.rdata/.tp6` 数据区里客户端日志串是 **UTF-16LE 明文**，可得到完整的“客户端处理函数名 + 字段名 + 错误提示”清单（`tgame_ds_strings.txt`，141 条） |

因此下面全部是 **字符串/TDR 表层面的契约证据**，不是反编译出的算法；但每条都与 TDR 命令表对得上，足以约束服务端实现。

---

## 2. TGame 里与 DS 下发/保留相关的完整消息清单

命令号由 `client/TGame/TDR/proto_c2zn.tdr` 命令表解析（`analysis/tdr/tdr_cmd_names.py` 同法），日志名取自 `tgame_ds_strings.txt`：

| 命令 | TDR 符号 | 负载（22 schema） | TGame 日志串（节选） | 说明 |
| --- | --- | --- | --- | --- |
| 41235/41236 | `C2ZN_ReqStartMatch` / `ZN2C_ResStartMatch` | 请求 1B padding；响应 `Result u16` | `OnlineRequest_StartMatch`、`HandleMessage_Response_StartMatch` | 开局请求/受理 |
| **41242** | `ZN2C_NtfStartMatch` | `Result u16 + DSInfo:GameServerInfo + Count u16 + Members[32]:PersonMatch_LodingMember` | `HandleMessage_Notification_StartMatch, Count = %d`、`[Match Load] HandleMessage_Notification_StartMatch`、`Convert domain to ip failed when start match!`、`LoadPlayerProp , Uin = %s, Exp = %d, RoleID = %d, WeaponId = %d` | 开局后**第一次给 DS**：DSInfo+成员表 |
| 41237/41238 | `C2ZN_ReqJoinMatch` / `ZN2C_ResJoinMatch` | 请求 `PlayMode u16`；响应 `Result u16 + DSInfo + Count u16 + Members[32]` | `OnlineRequest_JoinMatch : PlayerMode = %d`、`HandleMessage_Response_JoinMatch, Count = %d`、同样的 `Convert domain to ip failed when start match!`（0x1200d30，紧跟 JoinMatch 分支） | **中途加入/断线重进也从这里拿同一份 DSInfo+成员表** |
| 41244/41245 | `C2ZN_ReqSetInMatch` / `ZN2C_NtfSetInMatch` | 请求 `IsInMatch u8`；通知 `SeatIndex u16` | `OnlineRequest_SetInMatch`、`HandleMessage_Notification_SetInMatch player seat is %d` | 客户端上报“我已进图/未进图”，服务端按座位广播——**加载玩家列表的进度状态** |
| **41333** | `ZN2C_NtfLoadingPlayer` | `Count u16 + Members[32]:PersonMatch_LodingMember` | `HandleMessage_Notification_LoadingPlayer, Count = %d`、`UpdateLoadingPlayerPropInfo, Uin = %s, MatchLevel = %d, Flag = %d` | 单独推送/刷新加载中的玩家属性（Uin/Level/Flag） |
| 41261 | `ZN2C_NtfDSExit` | `Result u16` | `HandleMessage_Notification_DSExit`（`[JalonXue]`）、委托 `OnTGOnlineDelegate_DsExit` | DS 退出/对局结束通知 |
| 61740/61739 | `C2ZN_NtfPMReconnect` / `ZN2C_NtfPMReconnectInfo` | 61740 `IsReconnect u16`；61739 `Result u32 + DSInfo + ModeId u32 + SubModeId u32 + MapId u16 + OnlineMatchType u32` | `OnlineRequest_NTFReconnectDS, bReconnect = %d`、`HandleMessage_Notification_ReconnectDSInfo,Result = %d, ModeId = %d, MapId = %d, SubModeId = %d, OnlineMatch = %d`、`Convert domain to ip failed when PMReconnect!` | **重连/换 DS 时再次回复同一 `GameServerInfo`** |
| 41243 | `ZN2C_NtfEndMatch` | （schema 名未导出） | `EndMatch` 系列 | 对局结束 |
| 41246/41247、41250 | `Req/SetMatchSettings`、`NtfSyncMatchRoomState` | `RoomFlags u32` 等 | `HandleMessage_Notification_MatchRoomState:RoomFlags=%d`、`HandleMessage_Notification_SetGameSettings` | 房间状态/设置 |

**关键结论**：服务端并不是只在 `41242` 回复一次 DS；`41242(NtfStartMatch)`、`41238(ResJoinMatch)`、`61739(NtfPMReconnectInfo)` 三条路径里都带同一个 `DSInfo:GameServerInfo`，客户端三条都用同一段 `Convert domain to ip failed …` 逻辑解析。任何一条没有给对（或 Domain 解析失败），对应流程就失败——这与官方 `handoff_key` 只盯 41242 的形状互相印证：官方三处统一用 `Ip=127.0.0.3(0x0300007f)/Port=17779/DSKey[16]/Domain=""`。

---

## 3. 客户端拿到 DSInfo 后怎么处理

`GameServerInfo`（21/22 相同）：`Ip u32`、`Port u16`、`DSKey[16]`、`Domain FString`、`IsUseDomain u8`。

1. **Domain/IP 二选一**：`Convert domain to ip failed when start match!` 在 StartMatch、JoinMatch、PMReconnect 三处都出现；只有 `Domain` 非空/`IsUseDomain` 为真才会走域名解析，失败即放弃本局。官方固定回 `Domain=""`（空串首字节 0），所以不会触发解析——与 `handoff_key` 里“非空 Domain → `unexpected_handoff_domain`”一致。
2. **每成员属性消费**：`LoadPlayerProp(Uin, Exp, RoleID, WeaponId)`、`UpdateLoadingPlayerPropInfo(Uin, MatchLevel, Flag)` 与 `PersonMatch_LodingMember` 字段对应：
   `Uin u64 → Uin`、`Experience u32 → Exp`、`RolePropId u32 → RoleID`、`MainWeaponPropId u32 → WeaponId`、`Level u16 → MatchLevel`、`Flag u32 → Flag`（另有 `MainWeaponSkinItemId`、`Alias/Nickname/PMTitleName`、`Camp/LestChampion/ReLiveFlag` 供加载 UI/阵营显示）。
   我们当前 41242 的成员只填了 Uin+三个串+定位字段，多成员时这些字段应带真实值，否则加载玩家信息为空。
3. **`DSKey`**：只作为 `GameServerInfo` 原生 16 字节交给引擎层（native 传输用），TGame 里没有额外的 `DSKey` 日志/字符串；`handoff_key` 也是按 16B 原样取出。说明 DSKey 对客户端是**每局连接密钥**，服务端应为每局生成（我们目前固定 `01..10`，属占位）。
4. **`bCanDirectlyConnectDS`**：出现在 TGame 的 `UTGame.TGGame` 属性名池（紧邻 `UTGame.TGGame`）以及 `TGATDBase.u/ATDGame.u/TGATD4Game.u/TGROTPersonalGame.u` 的 `AddDefaultInventoryEx` 脚本里：
   `if (!WorldInfo.bNoDefaultInventoryForPlayer || WorldInfo.NetMode == NM_StandAlone || bCanDirectlyConnectDS) { 生成 RefInvManager 并给默认背包 }`。
   它是“直连 DS/本地 DS”语义的世界/GameMode 开关（直连时按单机方式发初始装备，在线客户端不直连）。官方云服把客户端 `41242` 固定指到 `127.0.0.3:17779` + 启动器战斗隧道，走的正是**非直连（经隧道）**路径；这条与网络协议无关，但解释了为什么官方不下发真实 DS IP。

---

## 4. 客户端加载/进图生命周期（`[Match Load]` 日志串顺序）

从 `tgame_ds_strings.txt` 可拼出 TGame 进图计时埋点顺序（正是我们卡住的那段）：

```
StartMatch
 → [Match Load] OnlineRequest_StartMatch
 → HandleMessage_Response_StartMatch          (41236)
 → HandleMessage_Notification_StartMatch      (41242，含 DSInfo+Members)
 → HandleMessage_Notification_SetInMatch      (41245，按座位更新“已进图”玩家)
 → OnSendJoin / SendJoinTime                  (UE3 发送 NMT_Join)
 → OnFinishCharacterProcessing → OnRealCharacterProcessingComplete
 → OnLoadMapComplete (IsMCSPlay)
 → NotifyAcceptingConnection → Receive bSuccessfullyConnected = TRUE
 → LoadedMapSuccessfully, SendJoin
```

以及 QoS 埋点：`[TQos] StartMatch: ModeId:%d SubModeId:%d`、`UTGClientQosNetHandler::ReportConnectDSFailed`、`OnSendJoin / OnLoadMapComplete / EndMatch`。

对应到现状：
- 客户端在 41242 之后进入 `[Match Load]`，本地加载地图 `ATD17-Maya_21_Main` 并发 `NMT_Join`——这一步我们已实测到达；
- `LoadedMapSuccessfully / bSuccessfullyConnected` 之后需要 **UE3 DS 的 Actor/属性复制**才会结束加载屏——仍是硬阻塞（真实 DS 缺失）；
- 但 `41245 NtfSetInMatch`、`41333 NtfLoadingPlayer`、`41261 NtfDSExit`、`61739/61740` 我们**都还没实现**，所以多成员时的“队友已加载 x/y”/重连/DS 退出这些状态在当前本地服里也不会更新。

---

## 5. 对本地服务端的落实建议（按优先级）

1. **DS 回复三处统一**：把 `GameServerInfo` 抽成一处对局状态（match_id、DSKey、DS 端点、成员列表），`41242`、`41238(ResJoinMatch)`、`61739(PMReconnectInfo)` 都用同一份；`Domain` 恒为 `""`，`Ip=127.0.0.3`、`Port=17779`。
2. **DSKey 每局随机 16B**：与网关 `dskey_decrypt_wire/dskey_encrypt_wire` 同步（目前两处都写死 `01..10`，需要把对局 DSKey 从大厅传到网关，例如 battle `ready` 的 `match_id` 映射或网关向大厅查询）。
3. **补 DS 生命周期命令**（schema 已能从 `proto_c2zn_schema.json` 导出到 `room_schema.json`）：
   - `41244 C2ZN_ReqSetInMatch(IsInMatch)` → 回 `41245 ZN2C_NtfSetInMatch(SeatIndex)` 并按座位广播；
   - 成员属性变更时推 `41333 ZN2C_NtfLoadingPlayer`（成员列表 + `PersonMatch_LodingMember`）；
   - 对局结束/离开时推 `41261 ZN2C_NtfDSExit(Result)`；断线重连走 `61739/61740`。
4. **成员字段填实**：`PersonMatch_LodingMember` 的 `Experience/RolePropId/MainWeaponPropId/MainWeaponSkinItemId/Level/Flag/Camp` 从玩家存档/装备仓库取值，供 `LoadPlayerProp`/`UpdateLoadingPlayerPropInfo` 与加载 UI 显示。
5. 仍然：**真实 UE3 DS（或等价复制服务器）是加载屏消失的前提**，第 3/4 项只补齐大厅侧 DS 生命周期与进度显示，不能替代 DS 复制。

---

## 6. 仍未覆盖

- 官方真实 `battle ready` 回包与真实 `41242` 字节，仍需有效账号/激活码（无匿名入口）。
- TGame.exe 的 `.tp6/.tvm0` 保护段内代码（如 `LoadPlayerProp` 具体如何用这些字段、`DSKey` 在哪一层加解密）静态不可读，需要运行时内存/抓包（本轮按要求未截图、未动官方账号）。
- `41333/41245/61739` 等新命令的 22 TDR 结构只核对到字段级，尚未做真机回包验证。

---

## 7. 本轮已落地的服务端实现（2026-12-29 13:00）

按 §5 优先级 1~3 落地，目标仍是本地模拟 22 服务端（未动客户端）：

| 项 | 实现 |
| --- | --- |
| 22 房间 schema 扩展 | `scripts/extend_room_schema_22.py` 从 `proto_c2zn_schema.json` 按依赖闭包补 11 个结构进 `server/data22/room_schema.json`（现 32 个）：`C2ZN_ReqJoinMatch/ZN2C_ResJoinMatch`、`C2ZN_ReqSetInMatch/ZN2C_NtfSetInMatch`、`ZN2C_NtfLoadingPlayer`、`ZN2C_NtfDSExit`、`C2ZN_NtfPMReconnect/ZN2C_NtfPMReconnectInfo`、`C2ZN_Req/Res/ZN2C_NtfQuitMatch` |
| 对局 DS 状态 | `nz-lobby/src/rooms.rs` 新增 `MatchState{match_id, room_id, ds_key(每局随机16B), members, seat_index, in_match}`；`41235` 首次分配，之后复用（同局 DSKey/match_id 稳定） |
| 三处统一 DSInfo | `41242 ZN2C_NtfStartMatch`、`41238 ZN2C_ResJoinMatch`（`41237 ReqJoinMatch`）、`61739 ZN2C_NtfPMReconnectInfo`（`61740 NtfPMReconnect`）共用 `ds_info_json(ds_key)`：`127.0.0.3:17779 + 该局 DSKey + Domain="" + IsUseDomain=0` |
| 加载/退出生命周期 | `41244 ReqSetInMatch` → `41245 NtfSetInMatch(SeatIndex)` + `41333 NtfLoadingPlayer(Count+Members)`；`41239 QuitMatch` 追加 `41261 NtfDSExit(33024)`；`41223 LeaveMatchRoom` 释放对局 |
| DSKey 共享 | 新模块 `nz-match::registry`：`logs/run22/match_registry.json`（`nz-lobby` 原子写，`nz22-gateway` 按 `session_id→uin` 查），网关 `dskey_decrypt_wire/encrypt_wire` 改为显式传 key，查不到回退旧固定 `01..10`（兼容） |
| 修复 | 22 prelude 拿到网关 uin 后同时 `room.set_uin(uin)`（此前 `41242` 成员 Uin 用的是构造期默认 `10134`，日志已证实 `local_match_start_ds_issued.uin=10134`） |
| CLI | `nz-server --match-registry <path>`、`nz22-gateway --match-registry <path>`（默认 `logs/run22/match_registry.json`，`off` 关闭）；`launcher/nz22_ctl.py` 启动时清理并传同一路径，`run_22_local.py` 同步 |
| 测试 | `cargo test -p nz-match -p nz-lobby -p nz22-gateway` 通过（room22 7 项、registry 2 项、gateway 7 项）；`cargo test --workspace` 38 个测试目标全绿 |
| 部署 | `bin/nz-server.exe.new`、`bin/nz22-gateway.exe.new` 已暂存；下次 `22_start_all.cmd`/`nz22_ctl start-server` 自动替换（当前旧进程 pid 6912/16280 仍跑旧二进制） |

仍未解决（硬阻塞不变）：真实 UE3 DS 缺失 → 客户端 `NMT_Join` 后无 Actor/属性复制，加载屏不会结束。本轮只补齐大厅侧“对局/DS 保留 + 回复 + 生命周期”的协议闭环。多成员房间（当前单连接只含本玩家）、成员属性从存档填充（Level/Exp/RoleID/WeaponId）与按对局路由 `server_udp` 仍待后续。

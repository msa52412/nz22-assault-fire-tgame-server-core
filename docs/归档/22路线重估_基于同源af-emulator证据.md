# 22 服务端路线重估：基于同源项目 af-emulator / tgame 的证据

> 日期：2026-12-29　输入：`D:\nz22\in\af-emulator`（Python v143b 稳定线）、`in\af-emulator-main`（Rust 大厅线）、`in\tgame-main`（早期 Python v94）
> 结论先行：**放弃路线 B（自研 UE3 复制服务器），把路线 A 改写为 "A′：用加载器把 NZ22 的 `TGame.exe` 变成真正的对局服务进程"**。AF 两个项目七年走过的是同一条路，并且把每一步需要什么、为什么会失败都留了证据。
> **2026-12-29 18:55 复核**：见 `docs/22路线评估_独立复核与执行顺序.md`（独立复核 + 3 处修正 + D0–D6 执行顺序）。最重要的更正：§1 第 18 行"AF 用的是另取得的开发版 `TGame_AFDEV.exe`"有误——`TGame_AFDEV.exe` 是**零售 `TGame.exe` 的逐字节副本**（同一 SHA-256，`START_ASSAULT_FIRE.ps1` 的 `Ensure-AFDev` 直接复制），AF 证明的是零售 exe 本身服务端逻辑齐全；NZ22 的真实差异只有 Win64 + TP 加壳。另：`in/af-emulator-main` 最新 Rust 线已 ON HOLD、对局交给外部 Linux 专用服（NZ22 无对应物），可复用的是 Python v143b 线。

---

## 1. 同源性证据（不是"类似"，是同一套代码）

| 项 | Assault Fire PH（af-emulator 验证过的构建） | NZ22（本机实测） |
| --- | --- | --- |
| 单实例互斥体 | `TGAME_{D21F20CD-996C-4ae2-8BF8-F2A7B4CD20D5}`（`0x01D12F98`） | 同一字符串，明文在 `TGame.exe` 文件偏移 `0xEC5870`（另有 `…D6}` 变体 @`0x10CF530`） |
| DS 内置 AES-128 密钥 | `7467616d65 1fe92c9a971a0cd1f610fb`（"tgame"+后缀，`0x01DC0DA4`） | 同一 16 字节在 NZ22 `TGame.exe` 中命中 1 次（明文）；我们配置容器的密钥 `5447414d45 1fe92c9a971a0cd1f610fb`（"TAME"+同后缀） |
| 连接层 metalib | `tacc_client_protocol.tdr` / `DirInfo3_0.dll` / `tacc_2_1.dll` 与"逆战副本"逐字节相同（af rust/README §Connection layer） | 与我们 IDA 逆向出的 TPDU（AUTH/SYN/SYNACK/CHGSKEY）一致 |
| 局内 DS↔Zone 协议 | `proto_zn2ds.tdr`（TDR v8） | `proto_zn2ds.tdr` / `proto_ds2dsm.tdr` 头都是 `d6 02 08 00`（v8），AF 的 `rust/tools/zn2ds_v8.py`、`ds2dsm.py` **直接可解析** |
| 启动交接 | TCLS `TCLS_SHAREDMEMEMORY<pid>` 共享内存 + `CREATE_SUSPENDED` | 我们的 `client/启动器组件/own_game_bootstrap.py` 已经在用同一机制（`-q uin -NZOnlineToken=…`） |

差别只有两处，也是我们比 AF 多出的全部风险：**NZ22 是 Win64**，且 **`TGame.exe` 整体被腾讯 TP 加壳**（8 个 `.tp6` + 1 个 `.tvm0` 段，入口 `0x3FEC9AD` 在壳内；AF 的 PH 构建是未加壳的 Win32）。另外 AF 用的 `TGame_AFDEV.exe` 并非开发版，就是零售 `TGame.exe` 的本机副本（同 SHA-256；见文首 18:55 复核注）。

---

## 2. AF 是怎么解决"局内"的（已验证，可照抄的清单）

AF 从来没有写过 UE3 复制服务器。它的局内 = **一个被加载器改成服务进程的真实 TGame**，大厅和桥只做交接：

```
建房(A10A)  -> 只预留 DS 槽位，不起进程
开局(A113)  -> 返回 DS 端点，桥开始监听
客户端第一个 DS UDP 包 -> 桥"扣住"(latch)，此时才拉起 TGame 主机
主机就绪(SESSION_READY.json) -> 放行扣住的包 -> 之后逐字节转发
```

加载器 `AFDevLoader_v48`（7020 行）对进程做的事，逐条对应到我们的情况：

| # | AF 做的事 | 为什么必须 | NZ22 现状 / 对应做法 |
| --- | --- | --- | --- |
| 1 | 补丁 `TCLS LoginInfo` 失败路径 + `TGTenio::DevLogin` 改成立即失败 | 进程脱离 TCLS/Tenio 也要继续引擎初始化 | **已解决**：我们的 bootstrap 用共享内存交接把 TGame 拉到大厅，第二个实例可同样拉起（给一个"主机账号"即可） |
| 2 | `CREATE_SUSPENDED` 时把互斥体字符串改成每实例唯一 | 否则第二个 TGame 直接退出 | NZ22 同一互斥体，字符串明文；挂起期改内存可行（待实测） |
| 3 | 把启动路径里 `GIsServer=0` 的最终写 NOP 掉、`GIsClient=1` 改成写 0 → 进程进入 **GIsClient=0 / GIsServer=1 / GIsEditor=0** | 见 §3：这是 `OnlineDs=None` 的真正原因；且 PvE 的 `TimerCheckStartGame` 会被本地合成主机抢先吃掉 GameStart | **NZ22 最大未知数**：地址在壳内，需运行期特征扫描 + `VirtualProtectEx`；TP 是否校验代码待验 |
| 4 | **不在命令行传地图**，等引擎起来后在游戏线程执行 `OPEN map?game=PVEGame.TGSVGame?listen?MaxPlayers=N` | 这正是我们 E11（命令行直接给 map URL，22 秒无 7777 监听）失败的原因 | 可用 F8 控制台（`ConsoleKey=F8` 已解出）或注入 Exec |
| 5 | 真服务模式下 UDP 套接字自动选内置 DS 密钥；AF 把活套接字重设成全零 DSKey（因为 A11A 对客户端通告的就是全零） | 客户端用 DSKey 加密 UE3 包，两端密钥必须一致 | 我们的网关已经终结 DSKey/NZBT 层并转发**明文** UE3；若 NZ22 主机套接字也加密，只需网关对后端再用内置密钥 `tgame…` 包一层，或同样重设密钥 |
| 6 | 加载完成后把房间的 ModeId/MapId/SubModeId/Flags 写进 `GameSpecificSettings`（内存字段） | A114/A11A 等包里不带对局设置 | NZ22 x64 偏移未知，后续项 |
| 7 | 客户端构建里 `ServerMove` 外层是 `ret` 空桩，AF 用内层 `MoveAutonomous` + 纠错函数重建了服务端移动（v48 桥） | 否则远程客户端在服务端不动/回弹 | NZ22 是否同样被裁掉未知，需真机看；若同样，需在 x64 上重做 |
| 8 | DSM/Zone 连接只是诊断，**没有 DSM、没有 Zone 应答也能进图打完 PvE** | `TGGame.PreLogin` 依赖 `QueryPlayerWeaponIds`，缺省时降级 | 对 NZ22 是否同样宽容，待验；若需要，zn2ds 已能解析（§5） |

另外两点设计值得直接采用：**懒启动 + 首包扣留**（建房不占进程，首个 DS 包才拉主机），以及**玩家级清理**（`QuitMatch` 只移出该玩家，最后一个在局玩家离开才销毁主机，房间保留）。

---

## 3. 对我们此前判断的修正

1. **"硬阻塞 = 没有真实 UE3 DS"** → 改为 "缺一个把零售 TGame 切到服务模式的加载器"。AF 证明零售/开发版 TGame 进程本身就含全部服务端网络与脚本逻辑；不需要另找 DS 二进制。
2. **21 端 listen 主机在第二个客户端 `PreLogin` 崩溃（`OnlineDs=None`）** 的根因很可能不是"缺 Zone 桩"，而是 `GIsServer=0`：AF 明确记录 `UTGOnlineSubsystem` 的 DS 注册门检查 `GIsServer`，为 0 就跳过 `TGDsDsmNetHandler/TGDsDsaNetHandler`（及 OnlineLogic 的注册）。先修 `GIsServer`，再谈 Zone 桩。
3. **E11 失败**不是 "?listen 不可用"，而是命令行给地图这条路在 TGame 里不生效；必须引擎就绪后在游戏线程 `OPEN`。
4. **路线 B 正式关闭**：AF 以 12k 行 Rust 大厅 + 9.8k 行 Python 的投入也没有碰自研复制；UE3 的 PackageMap（`NMT_Uses/Have` + GUID）、ActorChannel、属性句柄、RPC 与 TG 自有的 Join 包校验（`Join failure: failed to match package`）全要重写，性价比为零。

---

## 4. 新路线 A′：分阶段与每阶段的"继续/停止"判据

### P0　零补丁探针（半天内可做，不改任何内存）
1. 用现有 bootstrap 再拉起一个 TGame（网关自动注册一个"主机账号"），挂起期不改任何东西。
2. 在该实例按 F8，执行 `OPEN ATD17-Maya_21_Main?Game=TGATD17Game.TGATD17Game?listen?MaxPlayers=4`。
3. 观察：UDP 7777 是否监听；`logs/` 与 `-log` 输出；再用第一个客户端连 7777（网关 `--ds-udp 127.0.0.1:7777`）。
- **通过**（监听 + 第二客户端进图 + 可移动）→ 直接进 P2，NZ22 不需要 P1。
- **`OnlineDs=None` 崩溃** → 进 P1，且这就是 AF 预期的结果。
- **根本不监听** → 进 P1 的第 4 项改用游戏线程 Exec 注入。

### P1　NZ22 版加载器（对应 AF v48 的 #2/#3/#5）
- 互斥体改名（挂起期，明文数据段）。
- `GIsServer/GIsClient`：TP 加壳无法静态找地址 → 运行期等壳解包后扫描"互斥体字符串引用附近的两条 `mov [rip+disp32], esi`"定位写点；或先定位两个全局变量地址后高频轮询改写。**首个实验只验证一件事：运行期改 1 字节代码是否被 TP 发现/恢复**。被恢复或崩溃 → A′ 的"真 DS 模式"不可行，退回 hybrid listen（GIsClient=1）并用 AF v24 的办法（把本地合成主机的 PRI 标 `bAlwaysObserver`）绕开 GameStart 被抢的问题。
- 套接字密钥：抓主机发往客户端的第一个包，判断是否为 `u32le len + AES-128-ECB` 且密钥为内置 `tgame…`；是则网关后端加一层包装（不动进程），否则按 AF 的办法重设密钥。
- 继续/停止：主机能在 `GIsServer=1` 下稳定加载 ATD17 地图并通过 `NMT_Join`。

### P2　接入现有服务端（纯我们这边的工作，已有基础）
- 网关 `run_battle_udp`：按 session 懒启动主机 + 扣留首包 + `SESSION_READY` 放行（照抄 AF v9 桥的结构）。
- `battle` 控制面：`entry_progress` 的 pending 步骤天然就是"主机加载中"的等待期，`SESSION_READY` 后再回 `ready`，比 AF 的扣包更干净。
- 对局/DS 槽位管理进 `nz-match`（已有 registry），按对局路由到不同主机端口。
- 继续/停止：真机客户端离开加载屏、看到场景。

### P3　对局质量
- 移动：若远程客户端在服务端不动，需复刻 AF v48 的 ServerMove 重建（x64 vtable 槽位 = AF 的偏移 ×2）。
- `GameSpecificSettings` 写入、多成员、结果上报 `DS2ZN_NOTIFY_GAMEREPORT`。

### P4　大厅广度（可选，低风险）
AF 的 `af-server`（rooms/teams/clans/friends/chat/mail/achievements/missions/records/daily）覆盖了我们尚未实现的 38 个可选请求的大部分语义，协议族相同，可按命令逐个移植到 `nz-services`/`nz-lobby`。

---

## 5. 可直接复用的 AF 产物

| AF 文件 | 用途 |
| --- | --- |
| `in/af-emulator-main/rust/tools/zn2ds_v8.py`、`ds2dsm.py`、`tdrlib.py`、`gen_tdr_structs.py` | TDR v8 / v11 解析；已用它们导出 NZ22 的 `analysis/tdr/zn2ds_22_structs.txt`（zn2ds 23 结构、114 宏） |
| `in/af-emulator-main/rust/crates/af-server/src/zn2ds.rs`、`dsm.rs`、`tickets.rs`、`match_results.rs` | Zone 侧对 DS 的接入点、票据/同步玩家信息、结算 |
| `in/af-emulator/tools/server_spawner/AFDevLoader_v48_spawner_multi_instance.py` | 加载器骨架：挂起创建、校验后补丁、互斥体、游戏线程 Exec、`GIs*` 验证、套接字重设密钥、移动桥 |
| `in/af-emulator/tools/bridge/af_ds_udp_bridge_v9_multi_peer_latch.py` | 多对等方首包扣留桥 + UE3 包诊断解析 |
| `in/af-emulator/server/assaultfire_ds_spawner.py` | DS 槽位/房间/在局玩家的生命周期状态机 |
| `in/af-emulator/docs/RESEARCH_FINDINGS.md`、`RE_TOOLING.md` | "已验证/单次观测/研究线索"三级证据标注法与符号库做法，建议我们的文档沿用 |

zn2ds 关键结构（NZ22 实测）：`ZN2DS_REQ_SYNC_PLAYER_INFO=0xCD` 载荷 `SyncPlayerInfoReq{PlayerNum, PlayerList[16]{Uin,NickName,License,Experience,ItemNum,ItemList[256]}}`；`DS2ZN_RES_SYNC_PLAYER_INFO=0xCE` 回 `SyncPlayerInfoRes{PlayerNum, {Uin,RoleID,Camp,Result}[16]}`；`DS2ZN_NOTIFY_GAMEREPORT=0xC9`；`DSM_FORWARDING_PACKET=0x1`。

---

## 6. 风险清单（按严重度）

1. **TP 加壳 vs 运行期补丁**：AF 的全部地址型补丁在 NZ22 都要改成运行期特征扫描；壳是否校验游戏代码段未知。P1 首个实验专门回答这个问题。
2. **ServerMove 空桩**：同源代码大概率同样被裁；若需在 x64 + 壳上重做移动桥，工作量最大。
3. **PreLogin 对 Zone 的依赖**：NZ22 脚本若比 PH 更严格，需实现 Zone 侧 zn2ds 应答（结构已能解析，工作量可控）。
4. **PvE 主机抢占 GameStart**：真 DS 模式可根治；若卡在 1 退回 hybrid，需 v24 式的 PRI 标记。
5. **x64 偏移**：`GameSettings`、`PRI` 标志、控制器字段都要重新定位。

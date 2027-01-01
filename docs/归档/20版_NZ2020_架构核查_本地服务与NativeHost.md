# 20 版（NZ2020 V3.0.2）架构核查：本地服务 + NativeHost，无自研局内 DS

> 日期：2026-12-30
> 核查对象：`D:/NZ21/2020/NZ2020`（来源 `NZ2020_试玩版_V3.0.2_v303-foundation-k10.zip`，30.2 GB）
> 方法：静态核查。文件清单/哈希/时间；解包 `nz2020启动器.exe` 的 PyInstaller PYZ（Python 3.12 字节码，未执行）；读取随包脚本与配置；未运行启动器与游戏。

---

## 0. 结论速览

1. **20 版不是 25 版那种"自研协议服务端"。** 启动器内 `battle2020` 的说明直写：`Opt-in native local travel experiment; not a replacement DS implementation.`（可选的原生本地 travel 实验，不是 DS 替代实现）。
2. **20 版做了两件事**：
   - **大厅/登录侧**：启动器内嵌 Python 本地服务，在 `127.0.0.1:16505(GEO)/16506(ZONE)` 说 2020 版 TPDU 协议（TEA + AES-CBC），提供登录、频道、房间、资料、货币、仓库、TDR 等；账号是本地 SQLite。
   - **局内**：**NativeHost / ColdRuntime**——把真实 Win32 `TGame.exe` 当作主机（listen host）。在内存里定位/改写客户端的 UnrealScript 字节码与 UObject 字段，借游戏自己的脚本 VM 执行 `open <map>?game=...?NumPlay=...`，由引擎自己创建 bot，Python 只做注入、触发器、结算与 UI 桥。
3. **和 22 评估的 A′ 路线同构**：真 `TGame.exe` 进程做对局主机 + 运行期改造 + 启动器桥；区别是 20 版是 Win32 老客户端、无 Win64 TP 壳的障碍，且作者已把这套打磨到 7 个模式 / 49 bot 的程度（PVE 仍标"半成品"）。
4. 20 版的防护很重：Ed25519 签名的文件清单与版别授权、出站防火墙全封、目录文件 NZP1 加密、Engine/TGame 配置 `F3F3F3F3` 加密（明文在 `Engine/Config_plain/*.txt`）、TCLS 共享内存注入。25 版则完全明文可读。

---

## 1. 包与客户端构成

### 1.1 顶层（`D:/NZ21/2020/NZ2020`）
- `VERSION.json`：`nz2020懒人一键启动包` V3.0.2 / build `v303-foundation-k10` / 2026-12-24 / 作者 B站刘哥 / edition `trial` / `formal_release_passed:false`。
- `nz2020启动器.exe`：33.4 MB，PE x64（machine `0x8664`），PyInstaller 打包 Python 3.12（cookie `pyver=312`、`python312.dll`）。
- `启动游戏.cmd`：仅 `start "" "%~dp0nz2020启动器.exe"`。
- `portable_setup.ps1`：运行库检查（VC2005/VC2008 x86、旧 DX）、**对 `login_lab` 下所有 `.exe` 逐条建出站 Block 防火墙规则**（组名 `NZ2020 Portable <sha256(root)前16位>`）、调用启动器 `--verify-package <root> <report> [--verify-all]` 做签名自检。
- 签名文档：`文件校验.json`（7,947 条文件哈希）、`整合包信息.json`、`版别授权.json`、`内容包清单.json`、`全局水印.txt`，均为 `liuge.*` 格式 + `liuge-r3-ed25519` 签名；`allowed_pairs` 限 30 个"模式/地图/子模式"组合（260×3 图×4 难度、4097 爆破×3、4098 团队×3、4099 歼灭×3、516 变异×3、521 英雄×3、8197 塔防×3）。
- `work/nz2020-offline-20261012/login_lab`：29 GB 完整客户端副本。
- `work/nz2020-offline-20261012/notes/*.json.bin`（12 个，全部 `NZP1` 加密）：`mode_map_catalog`、`release_playability`、`native_capabilities`、`economy_catalog`、`shop_catalog`、`unlock_catalog`、`equipment_management_catalog`、`player_levels`、`navigation_*` 等。

### 1.2 客户端（`login_lab`）
- 2020 版逆战：**Win32** `Binaries/Win32/TGame.exe`（17,959,576 B，SHA256 `b81bb4e1…`），节 `.tp3/.tvm0`（TenProtect 壳）。`TGameBase.dll` 35.8 MB、`ProtocalHandler.dll`。
- `TGame_test.exe` 与 `TGame.exe` 仅内嵌 manifest 换行不同；`TGame_2014.exe`（33.7 MB）为作者留档。
- `Engine/Config`（9 个）和 `TGame/Config`（171 个）ini 均以 `F3 F3 F3 F3` 头加密；`Engine/Config_plain/*.txt` 是对应的 UTF-16LE 明文原始配置（如 `BaseEngine.ini.txt` 67 KB）。
- `.u` 包以 `00 A9 27 3E` 开头（非标准 UE3 `C1 83 2A 9E`），内容仍可读类名/属性名（2020 版私有包格式），未整体加密。
- `TCLS/config/dirserver.xml` 仍写官方服务器；真正生效靠启动器注入。

### 1.3 启动器解包结果
PyInstaller 外层 CArchive 的 TOC/数据条目被加密（`NZP1`），但内嵌 **PYZ 为标准 zlib 压的 Python 3.12 字节码**，已解出 **577 个模块**（含 PIL、tkinter、cryptography、psutil、pywin 等三方库），其中作者业务模块约 170 个（`*2020` 或 `local_transport`/`transport_crypto`/`tcls_handoff`/`launcher`/`launcher_game` 等）。下文结论均来自这些模块的 docstring、字符串表与字节码结构，未执行。

---

## 2. 大厅侧：本地 GEO/ZONE 服务（Python 进程内）

| 模块 | 作用（docstring 摘要） |
| --- | --- |
| `local_transport` | 本地 2020 协议服务端：AUTH/SYN/ChgSkey、GEO 应答（`GEO2C_ResPingList/ResZoneList`）、ZONE 登录应答（`ZN2C_ResLogin`）、`NtfPlayerInfo/Props/Settings`、角色/装备操作、心跳（`ZN2C_NtfHeartbeat`，默认 25 s）、断线续传（`native_transport_resume`）、请求重放 `request_replay2020` |
| `transport_crypto` | 复刻 `tacc_2_1.dll`：`role_qqtea_decrypt`（QQ TEA）、`role_mode3_encrypt/decrypt`（AES-CBC，IV 00..0F，`tsf4g` 尾填充）；注明"copied without importing or starting the 2014 server"，来源 SHA256 `2ac13901…` |
| `tdr2020` | 读取客户端明文 `TDR` 元数据的受限编解器（GEO/ZONE 包）；"login fixture, not a complete TDR runtime" |
| `lobby2020` | 单人合成会话的频道/房间：`C2ZN_ReqMainChnlList`…、房间创建/进入/离开、`0xa113` 开局；**"Default runtime refuses starts without DS. An explicit lab adapter can test native local-map URLs"**；开局成功先回包再发 travel 通知；失败码含 `ZONE_GAME_CANNOT_FIND_DSAGENT` |
| `battle2020` | `NativeLocalBattle`：**native local travel 实验**；只接受白名单 map/GameInfo；拼 `?game=`、`?NumPlay=`；"No bot roster is fabricated"；环境变量 `NZ2020_DS_PROBE`、`native_local_travel_experiment` |
| `tcls_handoff` | 用 TCLS 的 `TCLS_SHAREDMEMEMORY` 共享内存写 `127.0.0.1:<port>` / `NZ2020 Local` 夹具（`build_handoff`、`seed_existing_mapping` 只覆盖空映射）；"No-server profile…not account authentication" |
| `account_store2020` / `account2020` / `inventory2020` | 原子本地账号快照（SQLite、格式版本、修订号、PRAGMA user_version），钱包/物品/天赋/碎片账本校验 |
| `local_profiles2020` / `equipment_manager2020` / `shop2020` / `economy2020` / `talent2020` / `inventory2020` | 本机账号、装备、商店、经济、天赋 |
| `mission_service2020` / `mission_client_state2020` | 任务定义/自动种入/客户端状态 |
| `hunt_offline_rewards2020` / `hunt_settlement_store2020` / `match_rewards2020` / `pve_settlement2020` / `end_match_codec2020` / `mbrecord_reply2020` / `request_replay2020` | 离线奖励、结算存储、终局编码 |
| `offline_network_guard2020` | 离线稳定性：127.0.0.1 的 **16505/16506** 端口自检、系统代理/ TUN 网卡/ ACE 内核服务检查；避免 `NativeHost.prepare()` 期间本地 ZONE 心跳饿死触发客户端 `ErrorCode -23` |
| `launcher_protection2020` / `launcher_patch2020` / `protected_data2020` | Ed25519 签名清单校验、离线"仅数据补丁"（拒绝可执行文件、拒绝覆盖账号库/签名元数据）、版别/水印校验 |
| `launcher*`（home_panel、control、settings、diagnostics、drop、environment、online_update…） | tkinter 图形界面与自检/诊断包/更新 |

要点：**登录和大厅是本地 Python 服务，协议是 2014/2020 代的 TPDU（TEA+AES-CBC）**，与 25 版、22 版的协议代际都不同。

---

## 3. 局内：NativeHost / ColdRuntime（无自研 DS）

### 3.1 定位
- `battle2020`：`Opt-in native local travel experiment; not a replacement DS implementation.`
- `lobby2020`：无 DS 时默认拒绝开局；实验适配器可让客户端以原生方式打开本地地图。
- `native_loading_handshake2020`：`Complete the standalone PVE loading handshake after the client world is ready… single-process ColdRuntime… Patch CheckClientLoadingProcessComplete without changing its extent.`

即：**把真实客户端变成"单进程主机"**（自己既是 server 也是 client），不是另写一个复制服务器。

### 3.2 关键手段（模块即能力清单）
| 能力 | 模块 |
| --- | --- |
| 进程/镜像定位（只读校验 TGame.exe PB/宏、防 ABI 不符） | `native_memory2020`（`image_layout`、`image_base`、`_parse_pe_header`、`query_page`、`read_exact`、stderr 里的 `TGame.exe 版本不受支持…SHA256=`）；`native_pointer2020` |
| 内存读写与对象/字段发现 | `inspect_native_objects2020`（61 KB）、`inspect_ai_state2020`（77 KB）、`native_capacity2020`、`native_player_state2020` |
| UnrealScript 字节码就地改写（等长、仅内存，不改磁盘） | `native_bytecode2020`（EX_* 操作码、`EX_Context`、`Array.Add` 追加/常量替换、`rewrite_constants`、`diff_regions`）、`native_host_mutation2020`、`native_host_lifecycle2020`（`merge_snapshot_row`、`script_record`） |
| 通过客户端自己的脚本 VM/Console 执行命令 | `native_script_bridge2020`（`ConsoleCommand`，`command_code`；"No remote thread executes game code"）、`native_cleanup_bridge2020` |
| 开局 URL | `native_host_lifecycle2020.native_open_command` 拼 `open <Map>?game=<GameClass>?NumPlay=..?Difficulty=..?MaxPlayers=..`；`local_rule_options` 拼 `?TimeLimit=150`、`?GoalScore=5` 等局规则 |
| 主机构建/生命周期 | `native_host2020`（322 KB，`NativeHost.prepare/select/close`、`ensure_pve_records`、`warm_mutation_records`、`refresh_lobby_snapshot`、`link_pve_bot_*`、`bind_manual_match`、`observe_return_to_lobby`、`read_current_match`…）、`native_host_lifecycle2020` |
| 加载握手 | `native_loading_handshake2020`（内存补丁 `CheckClientLoadingProcessComplete` 等 `HasClientLoadedCurrentWorld()`） |
| 机器人（引擎原生） | `bot_roster2020`、`native_bot_random2020`（80 KB，装备/角色模板注入）、`native_bot_timer2020`（pop 时序/间隔）、`native_bot_variant2020`、`native_bot_hero2020`、`native_bot_qualified2020`、`native_avatar_template2020`、`native_bot_*` |
| PVE（猎场/塔防）触发与修补 | `native_host_pve2020`、`native_pve2020`、`native_pve_repair2020`（181 KB，68 函数）、`native_pve_official_chain2020`、`native_pve_kismet_trigger2020`、`native_pve_mission_trigger2020`、`native_pve_room_trigger2020`、`native_pve_gamestart_trigger2020`、`native_pve_damage_trigger2020`、`native_pve_obstacle_break2020`、`native_pve_stone_natural2020`、`native_pve_stream_force2020`、`native_pve_esc_exit2020`、`native_pve_loadout2020` / `native_pve_player_loadout2020`、`pve_teammate_catchup2020`、`pve_bot_fire_gate2020`、`pve_bmenu2020`、`pve_chest2020`、`pve_difficulty2020` / `pve_hunt_difficulty2020`、`pve_hunt_*`、`pve_progress2020`、`pve_endgame_guard2020`、`pve_td_policy2020`、`atd_tech_service2020`、`trap_flow_probe2020` |
| 爆破（C4/目标/导航） | `bomb109_c4_objective2020`、`bomb109_c4_driver2020`、`bomb109_nav2020`、`bomb109_graph2020`、`bomb109_objective_nav2020`、`bomb109_bridge_spawner2020`、`bomb_objective_ai2020`、`bomb_nav_registry2020`、`bomb_finish_sync2020`、`navigation_assets/probe/raster/route`、`repair_parking_navigation`、`validate_parking_route` |
| 变异/英雄/PVP | `native_host_mutation2020`、`native_mutation2020`、`native_mutation_selection2020`、`read_mutation_round2020`、`native_hero2020`、`native_host_pvp2020`、`native_bot_hero2020`、`pvp_finish_pacing2020`、`capture_bot_runtime2020`、`capture_bomb_reflection2020` |
| 终局/回到大厅 | `native_match_finish2020`（150 KB）、`native_hunt_finish2020`、`pve_hunt_finish_codec2020`、`native_return_lobby2020`、`native_scoreboard_close2020`、`native_mode_switch2020`、`native_start_ui2020`、`native_lobby_policy2020`、`native_map_availability2020` |
| 观感/工具 | `native_avatar_template2020`、`native_bag_switch2020`、`native_loadout2020`、`native_hero2020`、`native_fps2020`、`native_resolution2020`、`native_jump2020`、`native_individual_spawn2020`、`native_capacity2020`、`pve_combat_telemetry2020`、`native_e2e_evidence2020` |

### 3.3 与 25 版/22 路线对比

| 维度 | 20 版（NZ2020） | 25 版（nz2025-local） | 22（待做） |
| --- | --- | --- | --- |
| 客户端 | Win32 2020 老版，TP3 壳（32 位） | Win64 2025，TP 加壳 | Win64 2022，TP 加壳 |
| 大厅 | Python 本地 GEO/ZONE `127.0.0.1:16505/16506`，TPDU TEA+AES-CBC | Python `127.0.0.1:65005/65006`，TPDU v14 | 需另行实现 |
| 局内 | **真客户端 NativeHost 单进程主机**（内存改脚本+Console `open`，引擎原生 bot） | Python 自研 UE3 复制服务端（实验，出厂 `experimental_handoff=false` 关闭） | A′：真 `TGame.exe` 做主机 |
| 局内范围 | 7 模式 30 组合，PVP/爆破/变异含 bot AI；PVE 自述"半成品" | 仅 2 图 PVE 靶场雏形 | — |
| 防护 | Ed25519 签名+自检、出站防火墙全封、NZP1 加密目录、配置加密、TCLS 共享内存注入 | 无（源码/配置明文） | — |
| 启动器 | 64 位 PyInstaller 冻结 Python 3.12，内嵌全部业务模块与加密数据 | Python 源码 + 随包解释器 | — |

### 3.4 对 22 的直接参考
- **路线验证**：20 版证明"真实客户端进程当主机 + 运行期内存级改写 + 启动器桥"能撑起完整模式、bot、结算，与 22 评估结论一致；22 要补的是 Win64 壳内的定位（dump 解包镜像、RVA/字段发现）。
- **可复用方法论**：`image_layout` 级 PE/镜像身份校验后再读内存；UnrealScript 字节码就地等长改写（只动 `Array.Add` 常量/分支 fixup）而不落盘；用游戏自身 `ConsoleCommand` 执行 `open ...?game=...`；补 `CheckClientLoadingProcessComplete` 加载握手；bot 由引擎创建、Python 只注入角色/装备模板；结算与奖励留在 Python 侧。
- **不可搬**：20 的 TPDU/TEA 协议与 2020 map/Class/字段数据只对应 2020 版；32 位过程的地址与对象布局与 22（Win64）完全不同；加密数据与 Ed25519 私有清单属于作者分发体系。

---

## 4. 未核查 / 保留项
- 未运行启动器、未进游戏、未改防火墙；所有结论为静态阅读（含 docstring 与字符串），**游戏实际可玩性/稳定性未经本人实测**；包内自述已知问题：个别图首次进入失败、PVE 部分图无法结算/队友不跟随、切模式 412、退出码 4660。
- CArchive 外层 TOC 与部分条目为 NZP1 加密，未解密；`notes/*.bin` 同为 NZP1 加密，未读内容；模块逻辑只读到 docstring/常量/字符串，未逐函数反编译。
- 本次为 20 版单独立项，未与 25 版文档交叉修订（25 见 `docs/25版局内DS_实现逻辑与现状核查.md`）。

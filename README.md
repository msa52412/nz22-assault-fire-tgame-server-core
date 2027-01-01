# NZ 22 tgame局内ds主机 server_core

本仓库为 22 版**服务端源码、启动链路脚本、注入层源码/构建产物与文档**。
**不包含客户端游戏资源（`client/TGame`、`client/Binaries` 等）**，客户端由使用者自行提供并放到本仓库根目录的 `client/` 下。
https://pan.quark.cn/s/3adbbe6ff027
---

## 1. 目录结构

```text
.
├─ 链路文档.md                      # 总体链路说明（推荐先读）
├─ *.vbs                            # Windows 一键启停 / 状态入口
├─ analysis/
│  ├─ scripts/bridge_game_report22.py   # 战绩桥（轮询主机 Launch.log）
│  └─ launcher_build/leaf_exec_test22.py # 旧主机 Python Exec，仅保留参考
├─ client/
│  └─ _launch/                      # Python 启动链（总控、客户端启动、import_tree）
├─ client_hook/
│  ├─ *.c / *.py / *.ini / *.def    # 注入 DLL 源码与配置
│  └─ out/                          # 已构建 DLL / nz22_servermove.bin
├─ docs/                            # 各系统专题文档与归档排查记录
└─ server/                          # Rust 服务端源码（Cargo workspace）
   ├─ crates/                       # nz-bin / nz-lobby / nz22-gateway 等
   ├─ data/                         # 地图表、装备目录、事件配置等
   └─ data22/                       # 22 版协议/房间数据
```

使用者需要自行提供并放入：
- `client/` 下的客户端游戏文件（`TGame`、`CookedPC`、`Binaries/Win64/TGame.exe` 等）
- `runtime/python/`（启动脚本优先使用该内嵌 Python；也可用系统 Python）
- 如直接运行而非自行编译：编译好的 `server/dist/nz-server.exe`、`server/dist/nz22-gateway.exe`

---

## 2. 整体链路

```text
VBS / nz22_ctl.py start-all
   │
   ├─ 启动 Rust 后端 nz-server.exe
   │    ├─ GEO 端口 10170 / Zone 端口 10000
   │    ├─ 内置 HostManager：
   │    │    ├─ TLS 登录/注册 HostPlayer（网关 24443）
   │    │    ├─ 生成 4096B launcher IPC，创建 TCLS_SHAREDMEMEMORY<pid>
   │    │    ├─ 挂起启动主机 TGame.exe（NZ22_HOOK_ROLE=host + d3_patch_gi）
   │    │    ├─ 启动 127.0.0.4:10001/10000 GEO/ZONE 回环代理
   │    │    └─ 等 GEngine/GWorld 后进入 host=idle 待机
   │    └─ 本地主机控制接口 127.0.0.1:10088
   │         ├─ GET  /v1/host/status
   │         ├─ POST /v1/host/start
   │         └─ POST /v1/host/stop
   ├─ 启动 Rust 网关 nz22-gateway.exe（TLS 24443 + battle UDP 17779 -> 127.0.0.1:7777）
   ├─ nz22_ctl 等待主机 host=idle
   ├─ 启动客户端 TGame.exe（Python run_22_client_d4.py + own_game_bootstrap）
   │    └─ version.dll 加载 nz22_client.dll（NZ22_HOOK_ROLE=client）
   └─ 启动战绩桥 analysis/scripts/bridge_game_report22.py
```

### 进入游戏 / 换图流程

```text
客户端点击开始
  → 发送 41235 StartMatch 到 Rust nz-lobby
  → nz-lobby 从房间 settings 读取 MapId/ModeId/MapString
  → HostManager.load_map()
       ├─ MapId=420 → ATD18-SteamPunk_1_Main / TGATD18Game.TGATD18Game
       ├─ 其他塔防地图按 server/data/nz_local_maps.json 解析并校验 .udk
       ├─ Rust 原生游戏线程 Exec 执行 OPEN <package>?Game=<class>?listen?MaxPlayers=4
       ├─ 等待主机 Launch.log 新增 "InitGameReplicationInfo called"
       └─ 写目标地图 GRI.Difficulty=3、TGATDBaseMapInfo.StartMoneyWithCashCard=30000
  → Rust 返回 41236/41242（DSInfo=127.0.0.3:17779）
  → 客户端加载同一地图并通过 battle 隧道连入主机 UDP 7777
```

### 端口约定

| 端口 | 用途 |
| --- | --- |
| 24443/TCP | 网关 TLS（account_api / geo / zone / battle） |
| 10170/TCP | 后端 GEO |
| 10000/TCP | 后端 Zone |
| 7777/UDP | 主机 TGame listen 端口 |
| 127.0.0.3:10000/10001 | 客户端回环代理 |
| 127.0.0.4:10000/10001 | 主机回环代理 |
| 127.0.0.1:17779/UDP | 网关 battle 入口 |
| 127.0.0.1:10088/TCP | Rust 主机控制接口 |

---

## 3. 启动与停止

### 启动

```text
一键启动本地服.vbs
```

或：

```bat
runtime\python\python.exe client\_launch\nz22_ctl.py start-all
```

### 状态 / 停止

```bat
runtime\python\python.exe client\_launch\nz22_ctl.py status
runtime\python\python.exe client\_launch\nz22_ctl.py stop-all
```

独立命令：`start-server`、`stop-server`、`start-host`、`stop-host`、`start-client`、`stop-client`、`start-bridge`、`stop-bridge`。

主机由 Rust 服务端承载：`start-host` 通过 `POST /v1/host/start` 确保/重启主机，`stop-host` 通过 `POST /v1/host/stop` 只停止主机进程树，不会误杀客户端 TGame。

---

## 4. 构建服务端

```bat
cd server
set CARGO_TARGET_DIR=C:\bin\rust\cache\target
cargo build -p nz-bin --bin nz-server
cargo build -p nz22-gateway
copy C:\bin\rust\cache\target\debug\nz-server.exe dist\
copy C:\bin\rust\cache\target\debug\nz22-gateway.exe dist\
```

部署二进制路径：`server/dist/nz-server.exe`、`server/dist/nz22-gateway.exe`。
详细依赖与工具链约定见 `链路文档.md` 与 `docs/22主机启动链迁移Rust服务端评估与流程_20270101.md`。

---

## 5. 客户端部署（由使用者提供客户端）

将本仓库 `client_hook/out/` 下的文件复制到客户端 `client/Binaries/Win64/`：

- `version.dll`（代理加载 `nz22_client.dll` 或 `nz22_host.dll`）
- `nz22_client.dll` + `nz22_client.ini`（客户端注入）
- `nz22_client_rpc.dll` + `nz22_client_rpc.ini`（客户端 RPC）
- `nz22_host.dll` + `nz22_host.ini`（主机注入）
- `nz22_servermove.bin`（ServerMove 桥数据）

客户端通过环境变量 `NZ22_HOOK_ROLE=client` / `host` 区分加载目标 DLL。

---

## 6. 生效的补丁与修改

### 6.1 客户端注入 DLL（`client_hook/`）

| 模块 | 生效功能 | 关键配置 / 说明 |
| --- | --- | --- |
| `version.dll` (`version_proxy.c`) | 代理加载注入 DLL | 按 `NZ22_HOOK_ROLE` 选择 `nz22_host.dll` 或 `nz22_client.dll` |
| `nz22_client.dll` (`nz22_client.c`) | 陷阱全解锁 | `auto_trap_unlock=1`；原地写 Tick 槽（不替换 GEngine vptr）；`APlayerController::ConsoleCommand("SetTrapLimit")`（RVA `0x6F3E00`）；每 200ms 保持 handler `bShouldUnlockAllTrap=1`、清空 `bLocked`。`[patch.*]` 当前为空 |
| `nz22_client_rpc.dll` (`nz22_client_rpc.c`) | 动态 RPC 管道 | `\\.\pipe\nz22_client_rpc_<pid>`；`PING/STATUS/EXEC/OPEN/READ/WRITE/TRAP/TRAPDEL/TRAPS/TRAPHITS/ALLOC/SYM/MODULES`；`CALL` 默认关闭 |
| `nz22_host.dll` (`nz22_host.c`) | 主机对齐与 ServerMove 桥 | `align=1`、`align_th=2.0`、`servermove=1`、`servermove_class=TGATD18PlayerController`；`open_cmd=` 空（OPEN 由 Rust 负责）；`open_delay_ms=15000` |
| `nz22_align.c` / `nz22_hook*.c` / `patch_*.py` | 历史对齐/补丁实验源码 | 保留供参考与重新构建 |

> 注意：客户端 DLL 不能克隆/替换 GEngine vptr，否则主机 `find_client_process` 识别不到客户端，导致人物不同步。

### 6.2 客户端资源补丁 `client/TGame/CookedPC/TGTrap.u`

本仓库不包含客户端文件，使用客户端时需确保 `TGTrap.u` 已应用以下等长数据补丁（详见外观修复文档）：

| 目标 | 偏移 | 修改 | 效果 |
| --- | ---: | --- | --- |
| `Default__ATDGameTrapOperabilityLaserTower.fSpecialBaseHeight` | `0x1D3683` | `10.0 → 0.0` | 天启去通用底座、贴地 |
| `Default__ATDGameTrapMortar.fSpecialBaseHeight` | `0x2587C7` | `10.0 → 0.0` | 破坏者/歼灭者去通用底座、开启主塔 4 级换色 |
| `Default__ATDGameTrapMortar_MultiHit_content.Materials` | `0x25C55B` | `Mat_Level_3_* → Mat_Level_4_*` | 歼灭者分支 4 级颜色 |
| `Default__ATDGameTrapSelfHealing.fSpecialBaseHeight` | `0x27EA78` | `10.0 → 0.0` | 自修复磁暴塔去通用底座 + 主塔 4 级换色 |
| 磁暴阵列皮肤组件 `export idx 16095` 模型/动画字段 | `0x386B98/0x386BB4/0x386BD0/0x386BEC` | 指回旧版 `ST_TrapSelfHealingTower` / `TrapSelfHealingTowerAnmSet` / `TrapSelfHealingTower` / `TrapSelfHealingTower_Bass` | 磁暴阵列换回旧模型 |
| 磁暴阵列 `SkinMaterials[0..3]` | `0x386C0C` | → `Mat_Level_4_B/G/R/Y_INST` | 分支只映射 4 级四色 |
| 磁暴阵列 CDO `Materials[0..3]` | `0x281546` | → `Mat_Level_4_B/G/R/Y_INST` | 皮肤兜底材质 |

最终 `TGTrap.u` 文件大小 `7,552,170` 字节，sha256：
`a54f4ae9e92ed052822b525625d1945e861965776f8910ebfc5cba05fc996f66`

### 6.3 Rust 服务端源码内的行为修改

- `nz-server` 新增内置主机监督器 `server/crates/nz-bin/src/bin/host_supervisor.rs`：
  - HostPlayer 登录/凭证定时刷新、launcher IPC、挂起启动主机 TGame、`d3_patch_gi`、回环代理、Rust 原生游戏线程 Exec、GObjects 写难度/金币、进程树清理；
  - 主机控制接口 `127.0.0.1:10088`。
- `nz-lobby`：
  - `41235 StartMatch` 前经 `HostMapLoader` 动态加载房间地图（`spawn_blocking` 执行，避免阻塞 Tokio）；
  - `41814 MainChnlList` 的 `MainChnlType=5`（EXPERT 高级营，20–200 级可进）；
  - 技能成长页协议 `13570/13571`、`13572/13573`、`40993/40994`；
  - `ZN2C_SyncATDInfo` 返回 56 条（30 主陷阱 + 26 分支，`Result=0`、`HasLearned=1`、`TimeRemaining=0`）；
  - 装备操作临时道具构造/装备位兜底（`equipment_tx.rs`）。
- 运行时规则写入：
  - 主机进图后写 `GRI.Difficulty=3`（`GameDifficulty_Hell`）与 `StartMoneyWithCashCard=30000`；
  - `d3_patch_gi` 在主机 TGame 启动早期把 `GIsClient=0,GIsServer=1`。

### 6.4 账号/存档数据修改

账号与存档库（`logs/run22/accounts.sqlite`、`logs/nz22_accounts.sqlite`）不在本仓库中，需在使用环境生成/迁移。相关修改记录：
- 账号 100 级、猎场天赋 30 级与路线 `2 2 2 3 2 2`；
- 天赋技能页 37 个技能道具 + 扩展技能格 101390（root owner=1 loc=8，负重 3→4）；
- 钢铁战士机甲 15 道具；
- 塔防缺失本体/分支解锁卡补发与全部主陷阱/分支解锁；
- 详见 `docs/` 下各专题文档。

---

## 7. 日志与调试

| 路径 | 说明 |
| --- | --- |
| `logs/run22/server.log` | Rust `nz-server` 输出 |
| `logs/run22/gateway.log` | Rust 网关输出 |
| `logs/run22/host.log` | Rust 主机监督器日志（登录/启动/地图加载/Exec/难度金币） |
| `logs/run22/host_rust_status.json` | 主机状态（`idle/loading/ready/stopped/failed`、pid、地图等） |
| `logs/run22/host_leaf_open.log` | 最近一次主机 Exec 结果 |
| `logs/run22/client.log` | 客户端 Python 启动器日志 |
| `logs/run22/nz22_client.log` | 客户端注入 DLL 日志 |
| `logs/run22/nz22_client_rpc.log` | 客户端 RPC 日志 |
| `logs/run22/pids/*.pid` | 进程 PID 记录 |
| `logs/run22/server_out/server.jsonl` | 后端协议事件证据 |
| `logs/run22/report_bridge.log` | 战绩桥日志 |
| `C:\Users\Administrator\Documents\逆战\TGame\Logs\Launch.log` | 主机 UE3 日志（XOR 0x73） |
| `C:\Users\Administrator\Documents\逆战\TGame\Logs\Launch_2.log` | 客户端 UE3 日志（XOR 0x73） |

---

## 8. 文档索引

- `链路文档.md`：整体链路总览与运行约定
- `docs/22主机启动链迁移Rust服务端评估与流程_20270101.md`：Rust 主机监督器/动态地图/Rust Exec/控制接口
- `docs/22陷阱难度解锁与客户端自动解锁_20270101.md`：陷阱难度与自动解锁
- `docs/22客户端注入_静态补丁与客户端RPC.md`：客户端注入与 RPC
- `docs/22破坏者与歼灭者底座去除和4级换色_20270101.md`
- `docs/22自修复磁暴塔底座去除和4级换色_20270101.md`
- `docs/22塔防开局金币5000改30000_20270101.md`
- 其他账号/技能/道具/塔防成长/频道修复文档见 `docs/`

# 22 客户端与主机补丁层：静态/动态注入、自动解锁与主机难度补丁（2027-01-01 整理版）

> 范围：22 版本地客户端/主机（`TGame.exe`）的注入与补丁体系，包括：
> - 客户端静态补丁层 `nz22_client.dll`
> - 客户端动态 RPC 热执行层 `nz22_client_rpc.dll`
> - 主机侧补丁 `nz22_host.dll` / `nz22_host.ini`（本次未改）
> - 主机启动脚本 `client/_launch/nz22_ctl.py` 的运行期补丁（2027-01-01 新增）
>
> 关联文档：[22陷阱难度解锁与客户端自动解锁_20270101.md](22陷阱难度解锁与客户端自动解锁_20270101.md)；旧版推导见 [22天启底座去除排查链路_20261231.md](22天启底座去除排查链路_20261231.md)。

---

## 1. 总览与分层

### 1.1 进程角色与加载链

```
TGame.exe（角色由环境变量 NZ22_HOOK_ROLE 决定）
  └─ version.dll（x64 侧载代理，转发 17 个 version 导出）
       ├─ NZ22_HOOK_ROLE=client → LoadLibrary("nz22_client.dll")
       │    ├─ 静态补丁层（nz22_client.ini）
       │    ├─ 原地改写 GEngine vtable Tick 槽（+648，RVA 0x7D2030）
       │    │    → nz22_client_tick（游戏线程，约 4ms 节流）
       │    │       ├─ 补丁自愈 patches_heal()
       │    │       ├─ 自动解锁陷阱 auto_trap_unlock（200ms 保持）
       │    │       └─ nz22_client_rpc_tick()
       │    └─ LoadLibrary("nz22_client_rpc.dll")
       │         └─ 命名管道 \\.\pipe\nz22_client_rpc_<pid>（动态热执行层）
       └─ NZ22_HOOK_ROLE=host → LoadLibrary("nz22_host.dll")
            ├─ 主机 GEngine Tick hook（align_tick）
            ├─ 主机位置对齐（读取客户端进程 Pawn Location 写入主机服务端 Pawn）
            ├─ 可选一次性 open_cmd（当前为空）
            └─ 可选 ServerMove 桥（默认启用）
```

- 代理日志：`logs/run22/proxy_loaded.log`（记录 `NZ22_HOOK_ROLE`、`LoadLibrary(...)` 返回值）。
- 主机与客户端进程共用同一套 `version.dll`，按环境变量选择加载 `nz22_host.dll` 或 `nz22_client.dll`。
- 客户端 `version.dll` 当前 md5：`c2e9e45ed2eba334d035ca7b565956f3`。

### 1.2 关键约束

- **客户端 DLL 不得克隆或替换 `GEngine->vptr`**：
  - 主机 `nz22_host.dll::find_client_process()` 通过 `GEngine->vptr == IMG_BASE + VT_RVA(0x2C17AB0)` 识别客户端进程；
  - 客户端只允许原地写原 vtable 的 Tick 槽（`VirtualProtect` + 写 `client_tick_leaf` + `FlushInstructionCache`）。
- 客户端是 `GIsClient=1, GIsServer=0`；主机是 `GIsClient=0, GIsServer=1`。
- 22 版主程序为解包后运行态映像，`IMG_BASE = 0x140000000`，以下 RVA 均相对该基址。

---

## 2. 客户端静态补丁层（`nz22_client.dll`）

源文件：`client_hook/nz22_client.c`
配置：`client/Binaries/Win64/nz22_client.ini`
部署：`client_hook/out/nz22_client.dll` → `client/Binaries/Win64/nz22_client.dll`
当前部署 md5：`cc07ca2117042b7e9f97b3615207e90a`

### 2.1 配置项（`[client]`）

```ini
[client]
enabled=1
tickhook=1
auto_trap_unlock=1
rpc=1
rpc_dll=nz22_client_rpc.dll
heal_ms=1000
```

| 键 | 默认 | 作用 |
| --- | --- | --- |
| `enabled` | 1 | 客户端静态层总开关 |
| `tickhook` | 1 | 是否安装 GEngine Tick 槽回调（RPC 热执行与自动解锁依赖） |
| `auto_trap_unlock` | 1 | 进入 ATD 地图后自动解锁全部陷阱并每 200ms 保持 |
| `rpc` | 1 | 是否加载 `nz22_client_rpc.dll` 并在 Tick 调用其导出 |
| `rpc_dll` | `nz22_client_rpc.dll` | 热执行层 DLL 名称 |
| `heal_ms` | 1000 | 静态补丁自愈复检周期（0=关闭） |

### 2.2 声明式静态补丁（`[patch.<name>]`）

- 当前默认 ini 中无实际 `[patch.*]` 条目（日志 `static patches: total=0 applied=0`）。
- 语法（每个补丁一个节）：
  - `rva=0x...` 相对 TGame.exe 基址 `0x140000000`；或 `addr=0x...` 绝对地址
  - `expect=AA BB CC` 应用前校验原始字节（可空=不校验）
  - `bytes=11 22 33` 替换字节（长度须与 expect 一致）
  - `heal=1` 按 `heal_ms` 周期复检，被引擎还原后重打
  - `enabled=1`
- 日志：`logs/run22/nz22_client.log`（`patch[..] applied/healed/expect mismatch`）。

### 2.3 游戏线程 Tick 回调

- 入口：`nz22_client_tick()`，由 `client_tick_leaf` 从 GEngine Tick 槽进入。
- 节流：约 4ms 一次；读取 `GWorld = *(u64*)(IMG_BASE + 0x327F810)` 并统计 `g_world_changes`。
- 导出状态：`nz22_client_state(u64 out[8])`，供 RPC `STATUS` 读取：
  `[ticks, patch_total, patch_applied, heals, world, rpc_loaded, tickhook_ok, pid]`。

### 2.4 内置功能：进图自动解锁全部陷阱（2027-01-01）

#### 背景

- 主机 `GRI.Difficulty=GameDifficulty_Hell(3)` 修复后，客户端 `SetTrapLock` 缺少 `GameDifficulty_Hell` 分支，仍按 `Lock_Easy(0)` 处理，导致 `Lock_Normal/Lock_Hard/Lock_Expert` 陷阱保持 `bLocked=true`（如防空导弹提示“困难英雄难度解锁”）。
- 利用内置脚本 GM 链路：
  `TGATDBasePlayerController.SetTrapLimit()`（exec）→ `ServerSetTrapLimit()` → `UnlockAll4Branches()` + `TGCommTrapPlacementHandler.UnLockAllTrap()`。

#### 实现（O(1) 指针路径，不扫描 GObjects）

1. 从引擎取本地 `PlayerController`：
   - `GEngine = *(u64*)(0x140000000 + 0x327B6F0)`
   - `GamePlayers.Data = *(u64*)(GEngine + 0x698)`，数量 = `*(int*)(GEngine + 0x6A0)`
   - `LocalPlayer = *(u64*)(GamePlayers.Data)`
   - `PlayerController = *(u64*)(LocalPlayer + 0x68)`
   - 校验 PC 类名同时包含 `ATD` 与 `PlayerController`。
2. 取陷阱处理器：
   - `MyTrapPlacementHandler = *(u64*)(PC + 0x1244)`（`TGATDBasePlayerController.MyTrapPlacementHandler`）。
3. 处理器出现后调用一次脚本命令：
   - 调用 `APlayerController::ConsoleCommand("SetTrapLimit")`（TGame.exe RVA `0x6F3E00`）；
   - 调用约定：`rcx=PC`、`rdx=输出 FString*`、`r8=输入 FString*`、`r9d=bWriteToLog`；
   - `FString` 布局 `{wchar_t* Data; int Num; int Max;}`，`Num = 字符数 + 1`；
   - 日志：`auto SetTrapLimit sent via PC=... handler=...`。
4. 每 200ms 保持防回锁：
   - 写 `TGCommTrapPlacementHandler.bShouldUnlockAllTrap`（偏移 `0x250`）= `1`；
   - 读 `TrapPlacementEntries`（数组偏移 `0x2CC`，数量偏移 `0x2D4`，条目大小 `0x40`）；
   - 若存在 `TrapPlacementEntries[i].bLocked`（条目偏移 `0x34`）为 `1`，调用 `handler_force_unlock_entries()` 全部清零；
   - 首次清零日志：`auto trap unlock: enforce bLocked=false (before=16 after=0 handler=...)`。
5. `GWorld` 变化（换图/回大厅/重新进图）时重置状态，下次进图重新执行；`RPC`/`Tick` 全程不做 GObjects 全量扫描。

#### 为什么必须 200ms 保持，而不是一次性

- `ServerSetTrapLimit()` 只调用 `UnLockAllTrap()`，**不会持久设置 `bShouldUnlockAllTrap=true`**；
- 后续客户端再次执行 `SetTrapLock()` 时会按难度重新把 `Lock_Normal/Lock_Hard` 条目置 `bLocked=true`；
- 实测一次性版本当时解锁成功，但随后条目 `TrapType 9/15/11/520/13/14/524` 等又重新 `bLocked=1`；
- 200ms 保持 `bShouldUnlockAllTrap=1` 并清零 `bLocked`，既不会回锁，也保证 `SetTrapLock` 末尾自带的 `if(bShouldUnlockAllTrap) UnLockAllTrap()` 生效。

#### 为什么不用 `UTGEngine::Exec`

- 引擎 `UTGEngine::Exec`（RVA `0x1D56A60`）只处理引擎命令，不会分发 `PlayerController` 的脚本 `exec function`；
- 实测 `EXEC SetTrapLimit` 返回 `rc=0`，脚本不执行；
- 正确路径为 `APlayerController::ConsoleCommand`。

---

## 3. 客户端动态 RPC 热执行层（`nz22_client_rpc.dll`）

源文件：`client_hook/nz22_client_rpc.c`
配置：`client/Binaries/Win64/nz22_client_rpc.ini`
当前部署 md5：`f43859c664c96556e5c0171511c31451`（本次未改）

### 3.1 传输与执行模型

- 命名管道：`\\.\pipe\nz22_client_rpc_<pid>`，行协议，一问一答。
- 管道线程只入队；游戏线程通过 `nz22_client_rpc_tick()` 执行；`EXEC/OPEN` 需 `GWORLD != 0`。
- 配置 `[rpc]`：
  ```ini
  enabled=1
  pipe=1
  exec=1
  exec_wait_ms=1500
  trap=1
  call=0
  ```
- 日志：`logs/run22/nz22_client_rpc.log`。

### 3.2 命令清单

| 命令 | 说明 |
| --- | --- |
| `PING` | `OK pong=1 pid=.. ticks=..` |
| `STATUS` | `OK pid=.. ticks=.. patches=.. applied=.. heals=.. world=.. tickhook=.. rpc_ticks=.. execs=.. pending=..` |
| `EXEC <cmd>` | 入队游戏线程执行 `UTGEngine::Exec`（RVA `0x1D56A60`）；`OK seq=N rc=R` / `rc=pending` |
| `OPEN <url>` | 等价 `EXEC open <url>` |
| `READ <hexaddr> [len]` | 读本进程内存，默认 64 字节、上限 256 |
| `WRITE <hexaddr> <hexbytes>` | 临时改页保护写内存 |
| `TRAP <addr>` / `TRAPDEL <addr>` / `TRAPS` / `TRAPHITS <addr> [n]` | `0xCC` + VEH 断点，24 槽×16 命中，记录寄存器与 `rdx` 上下文 |
| `MODULES` | Toolhelp32 枚举本进程模块 |
| `ALLOC` | 返回 DLL 内 4KB 零化缓冲地址 |
| `SYM <name>` | 解析 `nz22_client.dll` 导出地址 |
| `CALL <addr> [rcx] [rdx] [r8] [r9]` | 游戏线程调用任意函数指针；受 `call=0` 默认关闭，返回 `ERR call_disabled` |

### 3.3 重要注意事项

- **`EXEC` 不支持脚本 exec function**：如 `SetTrapLimit`、`ConsoleCommand` 等脚本命令不会由 `UTGEngine::Exec` 分发，返回 `rc=0`；脚本 exec 要调用 `APlayerController::ConsoleCommand`（见 §2.4）。
- `CALL` 风险高：被调 VM 函数会解引用参数，伪造上下文曾导致客户端崩溃；默认保持 `call=0`。
- VEH 断点需同时匹配 `ExceptionAddress == addr` 与 `addr+1`，并把 `Rip` 置回 `addr`、置 TF 单步后再回插断点。
- 管道客户端重连需处理 `ERROR_PIPE_BUSY=231`（`WaitNamedPipe` 200ms 重试）。
- 替换任一 DLL 前必须先停止客户端 `TGame.exe`。

---

## 4. 主机补丁层（`nz22_host.dll` / `nz22_host.ini`）

> 本次（2027-01-01 陷阱难度修复）未改动主机 DLL；当前部署状态如下，供整体文档一致。

源文件：`client_hook/nz22_host.c`
配置：`client/Binaries/Win64/nz22_host.ini`
当前部署 md5：`ecea0560ec9464c71c2c8c5a2ef8396b`

### 4.1 配置项（`[host]`）

```ini
[host]
align=1
align_th=2.0
open_cmd=
open_delay_ms=15000
servermove=1
servermove_class=TGATD18PlayerController
```

### 4.2 功能

- **位置对齐（`align_tick`）**：
  - 通过 Tick 回调运行；后台线程枚举客户端进程（校验 `GIs=(1,0)`、`GEngine->vptr == IMG_BASE+VT_RVA`）；
  - 读取客户端本地 Pawn `Location(+0x80)`，距离超过 `align_th` 时写入主机服务端 Pawn `Location(+0x80)`；
  - 状态写 `logs/run22/host_status.txt`，日志 `logs/run22/nz22_host.log`。
- **一次性 `open_cmd`**：
  - 当前配置为空（`open_en=0`），不执行；`open_delay_ms` 为默认 15000；
  - 若配置命令，则在世界稳定后由游戏线程执行一次 `UTGEngine::Exec`（RVA `0x1D56A60`）。
- **ServerMove 桥（`servermove=1`）**：
  - 当地图类 CDO 出现（`servermove_class=TGATD18PlayerController`）后，自动安装 `vtable+0x9B0` 叶子；
  - 加载 `nz22_servermove.bin` 数据；日志记录 `servermove bridge installed ...`。
- 主机 `version.dll` 通过 `NZ22_HOOK_ROLE=host` 选择加载 `nz22_host.dll`。

---

## 5. 主机启动脚本的运行期补丁（`nz22_ctl.py`）

> 这是启动器/运行期补丁，不属于 DLL 静态补丁；2027-01-01 新增用于修正主机难度。

### 5.1 问题

- 主机进图命令 `OPEN ATD18-SteamPunk_1_Main?Game=TGATD18Game.TGATD18Game?listen?MaxPlayers=4` 未带难度参数，且 22 引擎不解析 URL 中的 `?Difficulty=3`；
- 主机 `GRI.Difficulty` 默认为 `GameDifficulty_Standalone(4)`，复制给客户端后导致 `SetTrapLock` 按 `Standalone` 走默认 `Lock_Easy`。

### 5.2 实现

文件：`client/_launch/nz22_ctl.py`

- 常量：`HOST_DIFFICULTY_HELL = 3`（`EGameDifficulty`：Easy=0、Normal=1、Hard=2、Hell=3、Standalone=4、SpecialLevel=5）。
- `set_host_difficulty(pid, difficulty)`：
  - 遍历主机 `GObjects` 找到运行中的 `TGATD18GameReplicationInfo` 实例；
  - 写 `TGGameReplicationInfo.Difficulty` 字段（偏移 `0x3AC`）为 `3`。
- `apply_host_difficulty(host_pid, difficulty)`：
  - 先等待主机 UE 日志出现 `InitGameReplicationInfo called`（规避 `Game class` 日志早于 GRI 实例化）；
  - `set_host_difficulty` 失败自动重试最多 5 次。
- `start_host()` 确认进图后调用；`start-all` / `start-host` 均自动执行。

### 5.3 验证判据

- 客户端 UE 日志出现：
  ```
  TGCommTrapPlacementHandler:SetTrapLock GameDifficulty = GameDifficulty_Hell
  ```
- 主机初始化日志仍会先打印 `Standalone`（写入发生在其后）；以进图后客户端日志和内存 `GRI.Difficulty=3` 为准。

### 5.4 回滚

- 移除 `nz22_ctl.py` 的 `start_host()` 中对 `apply_host_difficulty()` 的调用；主机重启后难度恢复默认 `Standalone`。

---

## 6. 构建、部署与运维

### 6.1 客户端 DLL 构建

```
cd client_hook
zig cc -target x86_64-windows-gnu -shared -O2 -o out/nz22_client.dll nz22_client.c
zig cc -target x86_64-windows-gnu -shared -O2 -o out/nz22_client_rpc.dll nz22_client_rpc.c
zig cc -target x86_64-windows-gnu -shared -O2 -o out/nz22_host.dll nz22_host.c
copy out\nz22_client.dll        ..\client\Binaries\Win64\
copy out\nz22_client_rpc.dll    ..\client\Binaries\Win64\
copy out\nz22_host.dll          ..\client\Binaries\Win64\
copy nz22_client.ini            ..\client\Binaries\Win64\
copy nz22_client_rpc.ini        ..\client\Binaries\Win64\
copy nz22_host.ini              ..\client\Binaries\Win64\
```

> 构建命令在 `client_hook` 目录执行，产物部署目录固定为 `client/Binaries/Win64/`。

### 6.2 启停

- 停止：`runtime/python/python.exe client/_launch/nz22_ctl.py stop-all`
- 启动（脱离 Shell 的 WMI detached）：
  ```
  MSYS_NO_PATHCONV=1 powershell -NoProfile -ExecutionPolicy Bypass -File "D:/nz22/logs/run22/_startall_detached.ps1"
  ```
- `start-all` 顺序：服务端 `nz-server` + 网关 `nz22-gateway` → 主机（`run_22_d3.py` + `leaf_exec OPEN` + `apply_host_difficulty`）→ 客户端（登录）→ 战绩桥。
- 替换 `nz22_client.dll` / `nz22_client_rpc.dll` 前必须停止对应 `TGame.exe`，否则文件被占用。

### 6.3 客户端自动解锁验收

- `logs/run22/nz22_client.log` 预期：
  ```
  auto trap unlock: PC=... handler=... world=...
  auto SetTrapLimit sent via PC=... handler=...
  auto trap unlock: enforce bLocked=false (before=... after=0 handler=...)
  ```
- 客户端 UE 日志 `SetTrapLock GameDifficulty = GameDifficulty_Hell`。
- 实机结果：所有陷阱（含防空导弹等难度锁）可选，客户端不卡顿；用户已确认“可以了”。

### 6.4 备份与回滚

- 最终客户端 DLL 备份：
  - `logs/run22/backups/nz22_client.dll.bak-20270101-1130_200ms`（md5 `cc07ca2117042b7e9f97b3615207e90a`，当前采用）
  - 原始未改 DLL：`logs/run22/backups/nz22_client.dll.bak-20270101-1059`（md5 `4476a0e6636e819e9a6624e151d259e3`）
- 其他迭代备份：
  - `...bak-20270101-1109_exec_route`（`edc3a181...`）
  - `...bak-20270101-1115_gobjects_lag`（`cc7dc1fe...`）
  - `...bak-20270101-1120_early_call`（`7c624d2e...`）
  - `...bak-20270101-1125_done_once`（`9cfc3667...`）
  - `...bak-20270101-1135_per_tick`（`d126e3f6...`）
- 回滚客户端自动解锁：`stop-all` → 用备份覆盖 `client/Binaries/Win64/nz22_client.dll` → 重启；或设置 `auto_trap_unlock=0` 关闭自动解锁。

---

## 7. 附录：历史关键排查结论

- 2026-12-31 天启去底座：`TGTrap.u` `0x1C3E03` / `0x1D3683` 同长数据补丁，冷启动通过私有头魔数/AES/摘要解析，无 `Detected data corruption`/`checksum` 报错；详见 [22天启底座去除排查链路_20261231.md](22天启底座去除排查链路_20261231.md)。
- 客户端 Tick hook 不可克隆 vtable（会导致主机 `find_client_process` 失效、位置对齐不运行）；必须原地写原 vtable Tick 槽。
- 主机侧 `open_cmd` 在 DLL 内自动 `Exec` 曾崩（文档归档记录），当前配置为空，仍使用外部 `leaf_exec_test22.py` 执行 OPEN。
- 2027-01-01 陷阱难度解锁完整过程与版本迭代见 [22陷阱难度解锁与客户端自动解锁_20270101.md](22陷阱难度解锁与客户端自动解锁_20270101.md)。

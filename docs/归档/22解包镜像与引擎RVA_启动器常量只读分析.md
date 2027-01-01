# 22 解包镜像与引擎 RVA：官方启动器常量只读分析（2026-12-29 19:03）

> 输入：`analysis/launcher_build/pyz_start_cloud/` 下官方云服启动器模块（`read_globals2022`、`inspect_tgame64_globals`、`cloud_engine_heap2022`、`cloud_guard_profile2022`、`cloud_room_entry2022`、`cloud_*_vm2022`）
> 方式：只读（外部进程 `OpenProcess(PROCESS_VM_READ|QUERY_LIMITED_INFORMATION)` + `ReadProcessMemory`；无写入、无线程、无 hook）。验证脚本：`analysis/launcher_build/probe_engine22_readonly.py`、`list_ufunctions22_readonly.py`、`dump_unpacked_image22.py`。

## 1. 结论（先看）

1. **推论成立**：NZ22 `TGame.exe` 解包后位于首选基址 `0x140000000`，RVA 稳定；镜像可直接 dump 出来给 IDA 做常规静态分析。
2. 官方启动器本身就在用一套**已知可用的引擎 RVA/偏移表**（见 §2），涵盖全局变量、`UObject`/`FName` 布局、引擎入口函数。
3. 启动器对**代码页只读校验**（46 页摘要）、脚本补丁只改**堆上的 `UFunction::Script`**；改代码页没有先例，`GIsClient/GIsServer` 只是数据全局候选。
4. 阶段 B 卡住的 `GNames` 布局已确认：`FNameEntry` 为**变长**结构（flag@+8、文本@+0x14），不是 21 版的固定 +0x10 字符串。用已知 RVA 做外部只读枚举，1.4s 列出 72,914 个 `UFunction`，不需要进程内扫描/hook。

## 2. 启动器常量与实测对照

### 2.1 全局变量（`inspect_tgame64_globals.GLOBAL_RVAS`）

| 名称 | RVA | 实测值（pid 11820，外部只读） |
| --- | --- | --- |
| `GEngine` | `0x327b6f0` | `0x7ff4ea17c100` |
| `GWorld` | `0x327f810` | `0x7ff4e0d3f800` |
| `GLog` | `0x3135028` | `0x14319b9b0`（指向映像内） |
| `GNames` | `0x3261f98` | `{ptr=0xcb78000, count=223940, cap=244154}` |
| `GObjects` | `0x3262010` | `{data=0xc230000, count=545750, cap=577516}` |

- `GIsClient` 候选 `0x318bff8` = **1**，`GIsServer` 候选 `0x318bffc` = **0**（客户端状态；`read_globals2022.FLAG_CANDIDATES` 注释：“candidate only; must validate init assignment before writing”）。
- 注：本会话早先扫描命中的 `0x143261ff0`（RVA `0x3261ff0`）在另一次运行中读出全 0，**不是** `GObjects`；以启动器的 `0x3262010` 为准。

### 2.2 `FNameEntry` / `UObject` 布局（`read_globals2022.OFFSETS`，实测吻合）

| 字段 | 偏移 | 实测 |
| --- | --- | --- |
| `UObject::InternalIndex` | 8 | — |
| `UObject::Outer` | 64 (0x40) | — |
| `UObject::Name`（FName index） | 72 (0x48) | 读出对象名正确 |
| `UObject::Class` | 80 (0x50) | 读出类名正确（如 `TextBuffer`→`Class`） |
| `FNameEntry::EncodingFlag` | 8 | bit0=1 为 UTF-16 |
| `FNameEntry::Text` | 20 (0x14) | `name[0]='None'`, `name[1]='ByteProperty'` |

- `FNameEntry` 是**变长**的：`None` 条目在 `0x7b48000`，`ByteProperty` 在 `0x7b48019`（间隔 25 = 0x14 + 5），与 21 版（字符串固定在 +0x10）不同，这正是阶段 B 误判的原因。
- `GNames` 项是 `qword → FNameEntry*`；`GObjects` 项是 `qword → UObject*`。

### 2.3 引擎入口 RVA（`read_globals2022.ENGINE_ENTRY_RVAS`，实测均为 x64 函数序言）

| 名称 | RVA | 实测前 16 字节 |
| --- | --- | --- |
| `UTGEngine_FExec_Exec` | `0x1d56a60` | `48 8b c4 48 89 50 10 56 57 41 54 41 55 41 56 48 81 ec a0 04 00 00` |
| `UGameEngine_FExec_Exec` | `0x7c23e0` | `40 55 56 57 41 54 41 55 41 56 41 57 b8 10 1b 00 00 e8 …` |
| `UGameEngine_Browse` | `0x7bf020` | `48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 81 ec d0 00 00 00` |
| `UGameEngine_LoadMap` | `0x7c88f0` | `4c 89 4c 24 20 4c 89 44 24 18 48 89 54 24 10 48 89 4c 24 08 53 55 56 57 …` |
| `UWorld_Listen` | `0xd17910` | `48 8b c4 48 89 50 10 56 57 48 83 ec 60 …` |
| `FName_ToString` | `0x13b370` | `48 8b c4 41 54 41 55 41 56 48 81 ec 60 02 00 00 …` |
| `UObject_GetPathName` | `0x146ac0` | `48 89 54 24 10 53 48 83 ec 30 …` |

另：`UEngine_FExec` 偏移 96（`read_globals2022.OFFSETS`）；`UWorld_PersistentLevel` 128、`UWorld_CurrentLevel` 144、`UWorld_NetDriver` 288、`UWorld_NetworkNotify` 96、`ULevel_Actors` 96、`WorldInfo_GameInfo` 1336；`UStruct_SuperField` 120、`UStruct_Children` 128、`UField_Next` 96；`UProperty_ArrayDim/ElementSize/PropertyFlags/Offset` 104/108/112/140、`UBoolProperty_BitMask` 204、`UByteProperty_Enum` 204、`UEnum_Names` 104。

### 2.4 堆分配桥与脚本补丁（`cloud_engine_heap2022` / `cloud_*_vm2022`）

- `cloud_engine_heap2022`：`BASE=0x140000000`、`MALLOC_RVA=345200 (0x54470)`、`FREE_RVA=345344 (0x54500)`；另有全局指针 RVA `0x3183f48`（FMemory 单例）。文档写明“VirtualAllocEx 只用于私有调用桥，绝不用于 UE `TArray` 拥有的缓冲区；桥只调线程安全的 `FMemory::Malloc/Free`，并先注册 Win64 unwind 元数据”，失败标记含 `original_engine_allocator_code_changed`（说明调用前校验过分配器代码字节）。
- `cloud_guard_profile2022`：`IMAGE_SHA = 4ec44853…ee560`（= 磁盘 `TGame.exe` 的 sha256）、`IMAGE_BASE=0x140000000`、`PAGES` 46 项（每项 `(offset, size, sha256)`，覆盖 RVA `0x1000..0x37f4000`，共 `0xb2c000` 字节，含 256KB 大页 + 尾部小块）；说明“两次独立冷启动的离线批准代码摘要……只覆盖首选基址解包代码；磁盘代码比对另行保留”。
- `cloud_room_entry_vm2022` 等：`Original room UI control flow edits; pure bytes, no process access.`——对 `TGameGfxUI_New.GfxMovie_Room_New.*`、`GfxMovie_TGBase.*`、`StartMatchInternal/OnResJoinMatch/OnStartMatch/StartMatchResult` 的字节码补丁表（改跳转、改 `10.0/600.0` 定时器速率、改 `ErrorCode 33024` 分支等），由 `cloud_room_entry2022` 在 `GObjects`（RVA `0x3262010`）里按名定位 `UFunction`、校验原字节/元数据后写入；该模块还检查 `loading_original_tick_code_changed`、`loading_unapproved_native_code`，即**明确拒绝未批准的 native 代码改动**。

## 3. 解包镜像 dump 与校验（只读）

- 脚本：`analysis/launcher_build/dump_unpacked_image22.py <pid>`，`ReadProcessMemory` 一次性读出 `0x140000000..+0x3fee000`（67,035,136 字节，0.1s）。
- 产物：`analysis/dumps/TGame_unpacked_0x140000000.bin`；头部为 `4d 5a 90 00`（MZ），PE 头 `ImageBase=0x140000000`、`Entry=0x3fec9ad`、`SizeOfImage=0x3fee000`，9 个段名仍是 `.tp6`（壳头未改）但段内已是解包代码；无不可读页（0xff 页 0 个，全 0 页 174 个）。
- **校验**：`cloud_guard_profile2022.PAGES` 46 页 sha256 **46/46 全部一致**；`IMAGE_SHA` 与磁盘 `TGame.exe` sha256 一致；解包镜像整体 sha256 = `6aa433e815d6a49576d641fa9ed14b9867c56139a880f555e84abdb5e7c71b72`。
- 用途：IDA 以“Binary file”加载、基址填 `0x140000000`，即可按 RVA 做常规静态分析（`UTGEngine::Exec`、`UGameEngine::LoadMap/Browse`、`UWorld::Listen`、`UFunction::Script`、`TGGame::PreLogin` 等），不再受“壳内地址不可读”限制。

## 4. 外部只读枚举 `UFunction`（验证阶段 B 可无注入完成）

- 脚本：`analysis/launcher_build/list_ufunctions22_readonly.py <pid>`：读 `GNames`/`GObjects`，遍历 545,750 个对象、按 `Class.Name == 'Function'` 筛出 **72,914 个 `UFunction`**（1.4s），并按名命中：
  - `PreLogin` 6 个、`PostLogin` 6 个、`ConsoleCommand` 6 个、`ServerMove` 6 个、`Open` 3 个；
  - `OnResJoinMatch` 1 个（`0x7ff4df1e2e80`）、`OnStartMatch` 4 个、`StartMatchResult` 1 个（`0x7ff4df207b00`）——与 `cloud_room_entry_vm2022` 的补丁目标一致。
- 说明：读取到的对象地址是堆地址（每次运行不同），但**名字、类、`Script` 字节与代码页 RVA 是稳定的**；`UFunction::Script` 等字段偏移可从 dump 进 IDA 后直接读结构，或用只读探针实测。

## 5. 对路线的影响

- **阶段 B 不再需要进程内扫描/hook**：`GObjects/GNames` RVA + `UObject` 偏移已确定，外部只读就能列出全部脚本函数、类与字节；补丁目标定位、字节码比对、补丁表设计都可在外部完成。
- **RPC 入口已有现成锚点**：`UTGEngine::Exec`（`0x1d56a60`）、`UGameEngine::Exec`（`0x7c23e0`）、`Browse`（`0x7bf020`）、`LoadMap`（`0x7c88f0`）、`UWorld::Listen`（`0xd17910`）——`OPEN map?game=…?listen` 对应的就是 Exec/Browse/LoadMap/Listen 这条链，可先在 dump 里读清调用约定与参数（`FString`/`FOutputDevice`），再决定注入方式。
- **代码页 vs 堆**：启动器只校验代码页、只在堆上改 `UFunction::Script`；`GIsServer` 是数据全局（`0x318bffc`，候选值需按 `init assignment` 校验），改它不等于改代码页，但**没有先例**，只能作为脚本层补丁无效时的备选；改代码页（如强制 `GIsClient=0`）风险最高，应最后考虑。
- 下一步（仍只读）：在 dump 上用 IDA 定位 `UFunction::Script` 字段偏移、`ProcessInternal`（若要 hook）与 `TGGame::PreLogin` 的 `OnlineDs` 判空逻辑；再用外部只读探针核对目标函数的原始字节与长度，产出补丁表。

## 6. 本轮新增脚本/产物

- `analysis/launcher_build/dump_cloud_focus.py`、`dump_cloud_consts.py`、`dump_cloud_one.py`、`dump_cloud_numbers.py`、`dump_cloud_dis.py`：pyc 常量/反汇编只读导出工具。
- `analysis/launcher_build/probe_engine22_readonly.py`：外部只读引擎全局验证（GNames/GObjects/GEngine/GWorld/GIsClient/GIsServer/入口字节）。
- `analysis/launcher_build/list_ufunctions22_readonly.py`：外部只读 `UFunction` 枚举。
- `analysis/launcher_build/dump_unpacked_image22.py` + `analysis/dumps/TGame_unpacked_0x140000000.bin`：解包镜像 dump 与 guard 校验。

---

## 7. 第二轮只读：UFunction 布局、ProcessInternal 与启动器脚本补丁机制（19:10）

### 7.1 `UFunction` 字段偏移（`cloud_room_entry2022` 校验逻辑 + 外部只读实测一致）

| 字段 | 偏移 | 实测（`OnResJoinMatch`，owner `GfxMovie_MultiPlayerRoom <- TGameGfxUI`） |
| --- | --- | --- |
| `Script` 描述符（`TArray<BYTE>`：`ptr(Q)` / `Num(I)` / `Max(I)`，共 16B） | +140 (`0x8C`) | `ptr=0x7ff4df1fa160`、`num=130`、`max=130`；字节尾 `16 04 0b 53`（真实字节码） |
| `FunctionFlags` (u32) | +272 (`0x110`) | `0x420002`（`& 0x400` 为 0 → 非 native） |
| `iNative` (u16) | +276 (`0x114`) | 0 |
| 形参帧大小 (u16) | +290 (`0x122`) | 20（≤4096，启动器校验） |
| `Func`（Q） | +304 (`0x130`) | `0x1400bdce0` → **`ProcessInternal` RVA = `0xBDCE0`** |
| `UStruct::Children`（Q） | +128 (`0x80`) | `0x7ff4df1e88e0` |
| `UProperty::ArrayDim/ElementSize/PropertyFlags/Offset` | 104/108/112/140 | 与 `read_globals2022.OFFSETS` 一致 |

- 所有脚本函数的 `Func` 都指向 `0xBDCE0`；native 函数 `Func` 指向 `GNatives` 分发桩（如 `0x75bd70`）且 `FunctionFlags & 0x400` 置位。`ProcessInternal` 在 dump 中为正常 x64 函数序言（`40 53 55 56 57 41 54 48 81 ec 90 00 00 00 …`）。
- dump 中 `0x54470`/`0x54500` 的字节与 `cloud_engine_heap2022.MALLOC_CODE/FREE_CODE` 完全一致（`FMemory::Malloc/Free`）。

### 7.2 按名查到的目标函数（只读探针 `probe_named_ufunction22.py`）

- `PreLogin` 共 8 个：`TGGame`（582B，`0x7ff4eda196c0`）、`GameInfo`（425B）、`TGTeamGame`（727B）、`TGEscapeMatch`（40B）、`TGT2CBombMatch`（114B）、`TGMechaHumanMatch`（40B）、`TGBioMatch`（586B）、`AccessControl`（554B）。全部非 native，`Func=RVA 0xBDCE0`。
- `ConsoleCommand` 7 个：`PlayerController`/`Actor` 等 native 桩（25B，`Func=RVA 0x75BD70`）、`Console`（Engine，5B）、`TGOnlineMultiGameRoom::ConsoleCommand`（native）。
- 说明：堆地址随运行变化，**名字/字节/代码 RVA 稳定**。

### 7.3 启动器的脚本补丁与游戏线程机制（`cloud_room_entry2022` + `player_ui_leaf_publisher`）

- 脚本补丁对象 = `UFunction` 的 `Script` 描述符（`+140` 起 16 字节 `{ptr, Num, Max}`）。替换字节由 `cloud_engine_heap2022` 经 `FMemory::Malloc` 分配（保证游戏可释放），原字节/元数据/包摘要先校验。
- **游戏线程执行**：`player_ui_leaf_publisher`（"Pure x64 leaf assembler for one natural player-engine Tick publication"）生成一段 x64 叶子代码，由 `cloud_room_entry2022` 在进程内分配可执行缓冲并写入；同时克隆引擎对象 vtable（`clone_vtable`/`original_vtable`），把 Tick 槽（`TICK_SLOT`，原值为 `BASE+TICK_RVA`，并校验 `TICK_PREFIX` 32 字节）替换为叶子地址。叶子在主线程自然 Tick 时运行：校验旧/新描述符预像 → 写入替换描述符（16B）→ 尾调用原 Tick。**不改任何原代码页**（`unpacked_verified`/`loading_unapproved_native_code` 拒绝未批准的 native 代码改动；守卫摘要 46 页只读）。
- 另有 `EngineScriptHeap` 通过 `VirtualAllocEx` + `CreateRemoteThread` 调 `FMemory::Malloc/Free`，说明启动器会写进程内存/起远程线程，与 TP3/TerSafe 共存。

### 7.4 对 RPC 的直接可用结论

- **脚本补丁（静态层）**：目标 = `UFunction+140` 的 16B 描述符；先用外部只读探针核对原字节；替换字节建议走游戏 `FMemory::Malloc`（或等长就地写，若 `Num` 不变且 `Max>=Num`）。
- **游戏线程执行（动态层）**：启动器已给出完整先例——克隆 vtable + 换 Tick 槽 + 叶子代码；`UGameEngine::Exec`（`0x7c23e0`）/`UTGEngine::Exec`（`0x1d56a60`）是 `OPEN` 的最终入口，`Browse`/`LoadMap`/`Listen`（`0x7bf020`/`0x7c88f0`/`0xd17910`）是链上各级。
- **`GIsServer`（`0x318bffc`，数据全局）**：脚本层补丁够用时不碰它；若需要，属于数据写，不是代码页写。


---

## 8. 叶子 Tick + Exec 实验（19:17 暂停）

## 叶子 Tick + Exec 实验（19:17 暂停）

- 核对 dump：`vtable 0x2c17ab0 + slot 648 -> 0x7d2030 (Tick)`，`TICK_PREFIX` 32 字节匹配；自然调用点返回地址 `0x14a5012`（`call Tick` 后一条指令）。
- `leaf_tick_test22.py`：VirtualAllocEx 写叶子 → 克隆/改 vtable 槽 → 游戏线程 Tick 命中时计数并恢复 vptr → 尾调 Tick；验证游戏线程执行通路成立（进程存活）。
- `leaf_exec_test22.py`：叶子命中后调用 `UGameEngine::Exec`。19:12:05、19:14:49 两次崩在 `0x78408A`（旧参数把 `rdx` 设成 `GWorld`）；修正为 `rcx=GEngine`、`rdx=Cmd`、`r8=GLog`（UE3 `UEngine::Exec(const TCHAR*, FOutputDevice&)`）后，19:17:16 崩在 `0x7C2D2B`（`UGameEngine::Exec` 内 `call [rax+0x2a0]`，`rax=[rsi-0x60]`，异常 0xC0000005），BugTrace 栈：`0x14a5012`(Tick 返回点) → `0x14b8828` → `0x14b88da` → `0x14b8abd` → `0x1f992c3`。`OPEN ...?listen` 未生效，7777 无监听，TGame 19:17:19 退出。
- 结论：Exec 已被调进内部，但 `this`/分支所需状态不满足；未确认是参数（`GEngine` 实际对象/子对象偏移）还是命令分支假设问题。
- 暂停时状态：客户端目录无 `version.dll`/`nz22_hook.dll`（干净）；`nz-server.exe` 9452、`nz22-gateway.exe` 9368 仍在运行；无 TGame 进程。


---

## 9. D0 锚点表（19:28 完成）

见 `analysis/anchors/d0_anchors22.md`（完整表）与 `analysis/anchors/d0_offline22.txt`（原始 refs）。要点：GIs 写入 0x14b7f9e/0x14b7fa5（初始 1/1）与 0x14b802a/0x14b8031（最终 1/0）；互斥体 D5 0x2895870 / D6 0x2a9f530 经同一 IAT 0x23d63d0 调 CreateMutexW；ServerMove 虚槽 +0x9B0 → 0xA9C9A0 = ret 0（桩），邻槽 MoveAutonomous/纠错实现存在 → D5 需 x64 移动桥。

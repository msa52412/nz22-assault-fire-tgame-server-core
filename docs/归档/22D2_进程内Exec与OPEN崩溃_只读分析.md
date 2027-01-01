# 22 D2 进程内 Exec 与 OPEN 崩溃：进度与只读分析（19:39）

> 范围：D2（进程内通道 + 游戏线程 OPEN）本轮实测结果与崩溃只读分析；未改客户端文件。

---

## 10. D2 进度与问题（19:39 只读分析）

### 10.1 本轮进展（D2 第 1–2 步）

- 只读确认：`GEngine` 对象 vtable = `0x142c17ab0`（RVA `0x2c17ab0`，与之前 Tick hook 的 vtable 同一张）；`GEngine+0x60` 是 **FExec 子对象**，其 vtable `0x142c17e88` 槽 0 = `0x1d56a60`（`UTGEngine::Exec`）；`UTGEngine::Exec` 内有 4 处 `lea rcx,[r12-0x60]` → 证明 Exec 的 `this` 必须是 `FExec*` = `GEngine+0x60`（此前传 `GEngine` 导致 `0x7C2D2B` 崩溃）。
- `analysis/launcher_build/leaf_exec_test22.py` 修正：叶子 `rcx=GEngine+0x60`、`rdx=Cmd`、`r8=GLog`，执行后 `ret` 跳过本帧 Tick（避免 Tick 继续用旧世界）。
- `Exec("STAT")`：返回 `result=0`，0.05s 命中，进程存活。
- `Exec("OPEN ATD17-Maya_21_Main?Game=TGATD17Game.TGATD17Game?listen?MaxPlayers=4")`：返回 `result=1`，进程内存 1.46GB → 2.61GB（地图开始加载），但 19:38:24 崩溃；UDP 7777 未监听（probe：19:38:27 TGAME_EXITED）。

### 10.2 崩溃只读分析（用户贴的日志 + BugTrace 19:38:24）

栈（高位截断 0x40xxxxxx → RVA 0x4xxxxxx，实际 RVA 0x16b7bb/0x1124f7/0x7cc33e/0x7d4101）：

| 栈地址（RVA） | 位置 | 说明 |
| --- | --- | --- |
| 0x7d4101 | `0x7d40f0` 包装函数内 | `call 0x7c88f0 (UGameEngine::LoadMap); cmp eax,1; sete bl` —— LoadMap 返回点 |
| 0x7cc33e | `UGameEngine::LoadMap` 内部（0x7c88f0+0x3a4e） | 0x7cc32b `lea rdx,[rip+0x1e12e6e]` → `0x25df1a0` 格式串 `"%s not cleaned up by garbage collection!\r\n%s"`；0x7cc339 `call 0x140112450`（GLog 输出），r8/r9 为对象路径与引用链 |
| 0x1124f7 | `0x140112450` 内 `call [rax+0x10]` 之后 | 日志/错误对象虚调用返回点 |
| 0x16b7bb | `0x16b7a3..` 错误路径 | `mov ecx,1; call 0x1401094a0` |
| 0x1401094a0 | thunk | `xor r9d,r9d; xor r8d,r8d; xor edx,edx; jmp [rip+0x22cd099]` → `RaiseException(1,0,0,0)` |
| 0x3B699 (KERNELBASE) | RaiseException | BugTrace ExceptionCode 0x00000001 |

日志内容（用户贴）：`UTFrontEnd.TheWorld [target]`、`UTFrontEnd.TheWorld not cleaned up by garbage collection!`、引用链 `TGUIAvatarWidget Transient.TGUIAvatarWidget_0`、`GfxMovie_Avatar_0`、`TGOnlineClient Transient.TGOnlineSubsystem_0:TGOnlineClient_0 (root)`、`OnTGOnlineDelegate_NtfUpdatePlayerPropertyDelegates`。

**结论**：`OPEN` 成功进入 `UGameEngine::LoadMap`（返回前），LoadMap 尝试销毁旧世界 `UTFrontEnd.TheWorld` 时发现大厅 UI 对象（AvatarWidget / GfxMovie_Avatar / TGOnlineClient 等）仍持有引用、未被 GC 清理，触发 `not cleaned up by garbage collection!` 致命错误 → `RaiseException(1)` → 进程崩溃。UDP 7777 未监听。

### 10.3 问题判断

- 根因不在 Exec 调用约定（已修好），而在 **执行时机/进程状态**：当前是普通客户端（`GIsClient=1`），大厅 FrontEnd 世界和 GFx UI 仍在；在 Tick 入口直接 `OPEN` 让 LoadMap 清理旧世界失败。
- AF 的顺序是先在真 DS 模式（`GIsClient=0 / GIsServer=1`，没有 FrontEnd 世界/大厅 UI）下 `OPEN ...?listen`；我们跳过了 D3 直接在大厅世界 OPEN，所以撞到这个问题。
- 跳过本帧 Tick 已避免了上一次 `0x7D224A` 的 Tick 重入崩溃；本次崩溃发生在 LoadMap 清理旧世界，与 Tick 无关。

### 10.4 当前状态

- 无 TGame 进程（19:38:24 崩溃退出）；客户端目录干净（无 hook/proxy）；`nz-server.exe` pid 12660、`nz22-gateway.exe` pid 14160 仍在运行；UDP 7777 未监听；`client/Binaries/Win64/BugTrace.log` 已记录本次崩溃（5233/5240 行）。
- 未改客户端文件；本轮只读分析。

### 10.5 下一步（按 D0→D6 流程）

1. **先做 D3**（`GIsClient=0 / GIsServer=1` 实验）：按 D0 锚点（0x14b7f9e/0x14b7fa5 初始 1/1，0x14b802a/0x14b8031 最终 1/0）在壳解包后改写/跳过最终写入，或用数据写轮询维持 (0,1)；判据：进程稳定 + 全局 (0,1,0) + GObjects 出现非 CDO `TGDsDsmNetHandler` 或 `GetOnlineLogic('TGOnlineDS')` 非空。
2. 若 D3 通过：在 DS 模式（无 FrontEnd 世界/UI）下再执行 `OPEN ...?listen`，应避开旧世界清理问题；同时观察 UDP 7777 与外部 UE3 Hello。
3. 备选（若想先留在大厅世界验证 OPEN）：在 OPEN 前先让客户端正常退出大厅世界（如关闭 UI/切空世界/`DISCONNECT`），或改用 `Browse` 正常流程；或改在非 Tick 的主线程安全点执行（AF 主线程挂起+蹦床）。但这些只是绕行，根本仍建议走 D3。

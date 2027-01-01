# 22 D3/D2 进展：GIs 补丁生效 + DS 模式下 OPEN 监听 7777（19:53）

---

## 11. D3 与 D2 进展：GIs 补丁生效 + DS 模式下 OPEN 成功监听 7777（19:53）

### 11.1 D3 选项甲（早期代码页补丁）实测通过

实现：`client/启动器组件/own_game_bootstrap.py` 新增 `d3_patch_gi` 配置与 `_start_gi_patch(pid)`；对 stub 启动的真实 TGame 子进程轮询 RVA `0x14b802a` 的 7 字节（`44 89 35 c7 3f cd 01`），解包出现后改 2 个字节：
- `0x14b802c`：`0x35 → 0x3D`（`mov [GIsClient], r14d` → `r15d`，r15d=0）→ 最终 GIsClient=0
- `0x14b8033`：`0x3D → 0x35`（`mov [GIsServer], r15d` → `r14d`，r14d=1）→ 最终 GIsServer=1

实测（`launcher/run_22_d3.py`）：
- `patch state: {'patched': True, 'seen': True, 'err': None}`；GIsClient=0 / GIsServer=1 保持；进程存活（Tick 正常：Exec("STAT") result=0）。
- **D3 判据达成**：GIs 全局 (0,1)；出现非 CDO 实例 `TGDsDsaNetHandler`（0x7ff4ddb84a00）与 `TGDsDsmNetHandler`（0x7ff4ddb84b00），outer=`TGOnlineSubsystem<-Transient`。注意：未 OPEN 时只有 Class/CDO；OPEN 加载地图后这两个实例才出现（DS 注册在进图/世界初始化后完成）。

### 11.2 D2：DS 模式下 OPEN ...?listen 成功

在 D3 进程（GIsClient=0/GIsServer=1，pid 13156）上用叶子 Tick 通道执行：
`OPEN ATD17-Maya_21_Main?Game=TGATD17Game.TGATD17Game?listen?MaxPlayers=4`
- 返回 `result=1`，进程存活（内存 1.25GB → 1.33GB），无崩溃（大厅世界 OPEN 的 `UTFrontEnd.TheWorld not cleaned up` 崩溃不再出现）。
- **UDP 0.0.0.0:7777 由 pid 13156 监听**（probe：19:48:17 LISTEN；19:48:21 短暂 GONE；19:48:22 重新 LISTEN；`netstat` 当前仍在）。

### 11.3 未达成：外部 UE3 Hello 无 Challenge 回包

- 用 `scripts/probe_ue3_hello22.py` 发客户端同款 Hello 包（payload `000190190000721b0000`，packet_id=0、channel 0、seq=1、open=1，解析结构与客户端首包一致），向 `127.0.0.1:7777` 与 LAN IP `192.168.0.103:7777` 各发 3–5 次，均 timeout（无 Challenge）。
- 可能原因：服务器端 `UdpNetDriver` 收包/分发未就绪（`World`/`GameInfo` 初始化、`TickDispatch` 条件），或存在 `PacketHandler`/安全组件过滤；也可能是 7777 socket 不是 UE3 NetDriver（但它在 OPEN ?listen 后出现/重绑定，倾向于是）。待 D4 用真实客户端走网关验证。

### 11.4 当前状态

- TGame 主机 pid 13156（+ stub 12648）仍在运行：GIs=(0,1)、7777 监听、Tick 正常；服务端 `nz-server` 12660、`nz22-gateway` 14160 运行中；probe 7777 后台监视中。
- 新增/修改：`client/启动器组件/own_game_bootstrap.py`（d3_patch_gi）、`launcher/run_22_d3.py`、`scripts/probe_ue3_hello22.py`。

### 11.5 下一步 D4

1. 网关重启带 `--ds-udp 127.0.0.1:7777`（把解 NZBT+DSKey 后的 UE3 包转发到 TGame 主机 7777；原默认 `127.0.0.1:17780`）。
2. 启动普通客户端（loopback 127.0.0.3，relay 空闲）登录大厅；用户在大厅建房/开始游戏（需要你操作客户端）。
3. 观察：主机是否 `Join succeeded`、客户端加载屏是否消失（进图）、`TGDsDsmNetHandler`/`OnlineDS` 是否正常。

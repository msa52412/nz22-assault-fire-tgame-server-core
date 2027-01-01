//! 22 主机 TGame 内置监督器。
//!
//! 将原 `client/_launch/run_22_d3.py` + `own_game_bootstrap.py` 的主机启动职责迁入
//! `nz-server`：
//! - 登录/注册 HostPlayer（TLS account_api）；
//! - 生成 launcher IPC 种子并创建 `TCLS_SHAREDMEMEMORY<pid>` 共享内存；
//! - 挂起启动主机 TGame、设置 `NZ22_HOOK_ROLE=host`、写 `d3_patch_gi`；
//! - 监听 127.0.0.4 GEO/ZONE 回环代理并转发网关；
//! - 执行当前硬编码 OPEN 命令，等待进图后写 Difficulty=3 / StartMoney=30000。
//!
//! 地图命令暂时保持当前硬编码；后续再改为由房间 StartMatch 驱动。

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, BOOL, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAllocEx, VirtualFreeEx,
    VirtualProtectEx, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_RELEASE,
    MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, OpenProcess, ResumeThread, TerminateProcess,
    PROCESS_INFORMATION, STARTUPINFOW,
};

const TGGAME_BASE: usize = 0x140000000;
const RVA_GENGINE: usize = 0x327b6f0;
const RVA_GWORLD: usize = 0x327f810;
const RVA_GNAMES: usize = 0x3261f98;
const RVA_GOBJECTS: usize = 0x3262010;
const OFF_FNAME: usize = 0x48;
const OFF_CLASS: usize = 0x50;
const OFF_FNAME_STR: usize = 0x14;
const GRI_CLASS_NAME: &str = "TGATD18GameReplicationInfo";
const MAPINFO_CLASS_NAME: &str = "TGATDBaseMapInfo";
const GRI_DIFFICULTY_OFFSET: usize = 0x3ac;
const MAPINFO_CASH_OFFSET: usize = 0x580;
const HOST_DIFFICULTY_HELL: u8 = 3;
const HOST_START_MONEY_CASHCARD: i32 = 30000;
const DEFAULT_MAP_DISPLAY: &str = "ATD18-SteamPunk_1_Main / TGATD18Game";
const HOST_UE_LOG: &str = r"C:/Users/Administrator/Documents/逆战/TGame/Logs/Launch.log";

#[derive(Clone, Debug)]
pub struct HostSupervisorConfig {
    pub root: PathBuf,
    pub user: String,
    pub password: String,
    pub gateway_host: String,
    pub gateway_port: u16,
    pub server_name: String,
    pub ca_path: PathBuf,
    pub loopback_host: String,
    pub geo_proxy_port: u16,
    pub zone_proxy_port: u16,
    pub open_cmd: String,
}

impl HostSupervisorConfig {
    fn tgame_dir(&self) -> PathBuf {
        self.root.join("client/Binaries/Win64")
    }
    fn tgame_exe(&self) -> PathBuf {
        self.tgame_dir().join("TGame.exe")
    }
    fn python_exe(&self) -> PathBuf {
        self.root.join("runtime/python/python.exe")
    }
    fn leaf_exec(&self) -> PathBuf {
        self.root
            .join("analysis/launcher_build/leaf_exec_test22.py")
    }
    fn logs_dir(&self) -> PathBuf {
        self.root.join("logs/run22")
    }
    fn pids_dir(&self) -> PathBuf {
        self.logs_dir().join("pids")
    }
    fn host_log_path(&self) -> PathBuf {
        self.logs_dir().join("host.log")
    }
    fn status_path(&self) -> PathBuf {
        self.logs_dir().join("host_rust_status.json")
    }
    fn host_pid_path(&self) -> PathBuf {
        self.pids_dir().join("host_tgame.pid")
    }
    fn log(&self, msg: &str) {
        let line = format!(
            "[host-rust] {} {}\n",
            chrono::Local::now().format("%H:%M:%S"),
            msg
        );
        let _ = std::fs::create_dir_all(self.logs_dir());
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.host_log_path())
        {
            use std::io::Write;
            let _ = f.write_all(line.as_bytes());
        }
        eprintln!("{}", line.trim_end());
    }
    fn write_status(&self, value: Value) {
        let _ = std::fs::create_dir_all(self.logs_dir());
        let path = self.status_path();
        let tmp = self.logs_dir().join("host_rust_status.tmp");
        if let Ok(text) = serde_json::to_string_pretty(&value) {
            if std::fs::write(&tmp, text.as_bytes()).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
    fn status_snapshot(
        &self,
        state: &str,
        root_pid: Option<u32>,
        host_pid: Option<u32>,
        map_label: &str,
        error: Option<&str>,
    ) -> Value {
        json!({
            "state": state,
            "root_pid": root_pid,
            "host_pid": host_pid,
            "map": map_label,
            "open_cmd": self.open_cmd,
            "difficulty": HOST_DIFFICULTY_HELL,
            "money": HOST_START_MONEY_CASHCARD,
            "error": error,
            "updated_at": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        })
    }
}

#[derive(Default)]
struct SupervisorState {
    root_pid: Option<u32>,
    host_pid: Option<u32>,
    map_label: String,
    mappings: Vec<(usize, usize)>, // (mapping handle, view address)
    mapped_pids: HashSet<u32>,
    patched_pids: HashSet<u32>,
    proxy_tasks: Vec<tokio::task::JoinHandle<()>>,
}

struct HostRequest {
    settings: Value,
    reply: std::sync::mpsc::Sender<Result<(), String>>,
}

#[derive(Clone)]
pub struct HostController {
    tx: mpsc::UnboundedSender<HostRequest>,
}

impl HostController {
    /// 同步等待主机加载目标地图并写入难度/金币；供 nz-lobby StartMatch 回调调用。
    pub fn load_map(&self, settings: Value) -> Result<(), String> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.tx
            .send(HostRequest { settings, reply: tx })
            .map_err(|_| "host supervisor unavailable".to_string())?;
        eprintln!("[host-rust] controller load_map request sent; waiting supervisor");
        rx.recv_timeout(Duration::from_secs(120))
            .map_err(|_| "host map load timeout".to_string())?
    }
}

struct HostManagerInner {
    controller: Option<HostController>,
    stop_tx: Option<watch::Sender<bool>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

/// Rust 主机生命周期管理器：供 nz-server 启动、停止、状态查询与地图加载回调复用。
#[derive(Clone)]
pub struct HostManager {
    cfg: HostSupervisorConfig,
    inner: Arc<StdMutex<HostManagerInner>>,
}

impl HostManager {
    pub fn new(cfg: HostSupervisorConfig) -> Self {
        Self {
            cfg,
            inner: Arc::new(StdMutex::new(HostManagerInner {
                controller: None,
                stop_tx: None,
                task: None,
            })),
        }
    }

    pub async fn start(&self) -> Result<(), String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "host manager poisoned".to_string())?;
        if let Some(t) = &g.task {
            if !t.is_finished() {
                return Ok(());
            }
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        let (task, controller) = spawn(self.cfg.clone(), stop_rx);
        g.stop_tx = Some(stop_tx);
        g.task = Some(task);
        g.controller = Some(controller);
        Ok(())
    }

    pub async fn stop(&self) -> Result<(), String> {
        let (stop_tx, task) = {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "host manager poisoned".to_string())?;
            g.controller = None;
            (g.stop_tx.take(), g.task.take())
        };
        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
        if let Some(task) = task {
            let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
        }
        Ok(())
    }

    pub fn load_map(&self, settings: Value) -> Result<(), String> {
        let ctrl = self
            .inner
            .lock()
            .ok()
            .and_then(|g| g.controller.clone());
        match ctrl {
            Some(c) => c.load_map(settings),
            None => Err("host supervisor not running".into()),
        }
    }

    pub fn status(&self) -> Value {
        std::fs::read_to_string(self.cfg.status_path())
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_else(|| json!({"state": "unknown"}))
    }

    /// 本地 HTTP 控制接口：GET /v1/host/status、POST /v1/host/start、POST /v1/host/stop。
    pub async fn serve_control(self, listener: TcpListener, mut stop: watch::Receiver<bool>) {
        loop {
            if *stop.borrow() {
                return;
            }
            let mut stop_branch = stop.clone();
            tokio::select! {
                _ = async {
                    let _ = stop_branch.changed().await;
                } => return,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((mut stream, _peer)) => {
                            let mgr = self.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 4096];
                                let n = match tokio::time::timeout(
                                    Duration::from_secs(3),
                                    stream.read(&mut buf),
                                )
                                .await
                                {
                                    Ok(Ok(n)) if n > 0 => n,
                                    _ => return,
                                };
                                let req = String::from_utf8_lossy(&buf[..n]);
                                let line = req.lines().next().unwrap_or("");
                                let mut parts = line.split_whitespace();
                                let method = parts.next().unwrap_or("");
                                let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
                                let (code, body) = match (method, path) {
                                    ("GET", "/v1/host/status") => (200, mgr.status()),
                                    ("POST", "/v1/host/start") => match mgr.start().await {
                                        Ok(()) => (200, json!({"ok": true})),
                                        Err(e) => (500, json!({"ok": false, "error": e})),
                                    },
                                    ("POST", "/v1/host/stop") => match mgr.stop().await {
                                        Ok(()) => (200, json!({"ok": true})),
                                        Err(e) => (500, json!({"ok": false, "error": e})),
                                    },
                                    _ => (404, json!({"ok": false, "error": "not_found"})),
                                };
                                let body_text = serde_json::to_string(&body).unwrap_or_else(|_| "{}".into());
                                let reason = if code == 200 { "OK" } else { "ERR" };
                                let resp = format!(
                                    "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body_text.len(),
                                    body_text
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                let _ = stream.shutdown().await;
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct HostCredential {
    uin: u32,
    invite_id: String,
    secret: String,
}

pub fn spawn(
    cfg: HostSupervisorConfig,
    stop: watch::Receiver<bool>,
) -> (tokio::task::JoinHandle<()>, HostController) {
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = tokio::spawn(async move {
        run(cfg, stop, rx).await;
    });
    (handle, HostController { tx })
}

async fn wait_or_stop(stop: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    if *stop.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(dur) => false,
        _ = stop.changed() => true,
    }
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    if getrandom::fill(&mut v).is_err() {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678);
        for (i, b) in v.iter_mut().enumerate() {
            *b = ((seed >> ((i % 8) * 8)) as u8).wrapping_add(i as u8 * 37);
        }
    }
    v
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn put_u32_le(data: &mut [u8], off: usize, v: u32) {
    data[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn tlv(data: &mut Vec<u8>, payload: &[u8]) -> u32 {
    let at = data.len() as u32;
    data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    data.extend_from_slice(payload);
    at
}

fn scalar(data: &mut Vec<u8>, v: u32) -> u32 {
    tlv(data, &v.to_le_bytes())
}

/// 对齐 `online2022/launcher_ipc.py::build_ipc` 的 4096B 结构。
fn build_ipc(uin: u32, key: &[u8; 16], geo_host: &str, geo_port: u16, project_ticket: &[u8]) -> Result<Vec<u8>, String> {
    if project_ticket.len() < 8 || project_ticket.len() > 128 {
        return Err("invalid project ticket".into());
    }
    let mut data = vec![0u8; 260];
    put_u32_le(&mut data, 0, 64);
    let empty = tlv(&mut data, &[]);
    let mut slot = 4usize;
    while slot < 260 {
        put_u32_le(&mut data, slot, empty);
        slot += 4;
    }
    let issued_at = project_ticket
        .get(2..6)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0);
    for (s, val) in [(4usize, 0u32), (8, uin), (24, issued_at)] {
        let at = scalar(&mut data, val);
        put_u32_le(&mut data, s, at);
    }
    for (s, val) in [(68usize, 1u32), (72, 1), (112, 0), (128, 2)] {
        let at = scalar(&mut data, val);
        put_u32_le(&mut data, s, at);
    }
    let at = tlv(&mut data, &[project_ticket.len() as u8]);
    put_u32_le(&mut data, 12, at);
    let at = tlv(&mut data, project_ticket);
    put_u32_le(&mut data, 16, at);
    let at = tlv(&mut data, key);
    put_u32_le(&mut data, 20, at);
    let server_list = data.len() as u32;
    data.extend_from_slice(&[0u8; 4]);
    let nested = data.len() as u32;
    data.extend_from_slice(&[0u8; 64]);
    put_u32_le(&mut data, server_list as usize, nested);
    put_u32_le(&mut data, 80, server_list);
    let mut nslot = 0usize;
    while nslot < 64 {
        put_u32_le(&mut data, nested as usize + nslot, empty);
        nslot += 4;
    }
    let mut host_utf16 = Vec::new();
    for u in geo_host.encode_utf16() {
        host_utf16.extend_from_slice(&u.to_le_bytes());
    }
    host_utf16.extend_from_slice(&[0u8, 0u8]);
    let fields: Vec<(usize, Vec<u8>)> = vec![
        (0, vec![0u8; 32]),
        (4, host_utf16),
        (8, (geo_port as u32).to_le_bytes().to_vec()),
        (12, Vec::new()),
        (16, 2u32.to_le_bytes().to_vec()),
        (20, 1024u32.to_le_bytes().to_vec()),
        (24, 1u32.to_le_bytes().to_vec()),
        (28, vec![0u8]),
        (32, vec![0u8, 0u8]),
    ];
    for (s, payload) in fields {
        let at = tlv(&mut data, &payload);
        put_u32_le(&mut data, nested as usize + s, at);
    }
    if data.len() > 4096 {
        return Err(format!("launcher IPC seed too large: {}", data.len()));
    }
    data.resize(4096, 0);
    Ok(data)
}

fn build_ticket() -> Vec<u8> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut ticket = Vec::with_capacity(40);
    ticket.extend_from_slice(&1u16.to_be_bytes());
    ticket.extend_from_slice(&ts.to_be_bytes());
    ticket.extend_from_slice(&32u16.to_be_bytes());
    ticket.extend_from_slice(&random_bytes(32));
    ticket
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_mem_raw(handle: HANDLE, addr: usize, dst: &mut [u8]) -> bool {
    let mut got = 0usize;
    unsafe {
        ReadProcessMemory(
            handle,
            addr as *const c_void,
            dst.as_mut_ptr() as *mut c_void,
            dst.len(),
            &mut got,
        ) != 0
            && got == dst.len()
    }
}

fn write_mem_raw(handle: HANDLE, addr: usize, src: &[u8]) -> bool {
    let mut wrote = 0usize;
    unsafe {
        WriteProcessMemory(
            handle,
            addr as *const c_void,
            src.as_ptr() as *const c_void,
            src.len(),
            &mut wrote,
        ) != 0
            && wrote == src.len()
    }
}

fn read_u64(handle: HANDLE, addr: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    if read_mem_raw(handle, addr, &mut b) {
        Some(u64::from_le_bytes(b))
    } else {
        None
    }
}

fn read_i32(handle: HANDLE, addr: usize) -> Option<i32> {
    let mut b = [0u8; 4];
    if read_mem_raw(handle, addr, &mut b) {
        Some(i32::from_le_bytes(b))
    } else {
        None
    }
}

fn fname_from_idx(handle: HANDLE, base_names: u64, idx: i32) -> String {
    if idx < 0 || base_names == 0 {
        return String::new();
    }
    let ep = match read_u64(handle, base_names as usize + idx as usize * 8) {
        Some(v) if v >= 0x10000 => v,
        _ => return String::new(),
    };
    let mut raw = [0u8; 80];
    if !read_mem_raw(handle, ep as usize + OFF_FNAME_STR, &mut raw) {
        return String::new();
    }
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).to_string()
}

/// 对齐 nz22_ctl.py 的 `set_host_difficulty`：写 GRI.Difficulty 与 StartMoneyWithCashCard。
fn apply_host_rules(pid: u32, gri_class: &str, difficulty: u8, money: i32) -> bool {
    unsafe {
        let h = OpenProcess(0x438, 0, pid);
        if h == 0 {
            return false;
        }
        let mut head = [0u8; 12];
        if !read_mem_raw(h, TGGAME_BASE + RVA_GNAMES, &mut head) {
            CloseHandle(h);
            return false;
        }
        let base_names = u64::from_le_bytes(head[0..8].try_into().unwrap());
        let _name_count = i32::from_le_bytes(head[8..12].try_into().unwrap());
        if !read_mem_raw(h, TGGAME_BASE + RVA_GOBJECTS, &mut head) {
            CloseHandle(h);
            return false;
        }
        let obj_ptr = u64::from_le_bytes(head[0..8].try_into().unwrap());
        let obj_count = i32::from_le_bytes(head[8..12].try_into().unwrap());
        if base_names == 0 || obj_ptr == 0 || obj_count <= 0 || obj_count > 10_000_000 {
            CloseHandle(h);
            return false;
        }
        let count = obj_count as usize;
        let mut class_cache: HashMap<u64, String> = HashMap::new();
        let mut targets: Vec<usize> = Vec::new();
        let mut mapinfos: Vec<usize> = Vec::new();
        let mut chunk = vec![0u8; 8 * 1024];
        let mut i = 0usize;
        while i < count {
            let take = (count - i).min(1024);
            if !read_mem_raw(h, obj_ptr as usize + i * 8, &mut chunk[..take * 8]) {
                // fallback 单元素读取
                let mut single = [0u8; 8];
                if !read_mem_raw(h, obj_ptr as usize + i * 8, &mut single) {
                    i += 1;
                    continue;
                }
                chunk[..8].copy_from_slice(&single);
                // 以 take=1 处理
                let o = usize::from_le_bytes(chunk[..8].try_into().unwrap());
                i += 1;
                process_object(
                    h,
                    o,
                    base_names,
                    gri_class,
                    &mut class_cache,
                    &mut targets,
                    &mut mapinfos,
                );
                continue;
            }
            for k in 0..take {
                let o = usize::from_le_bytes(chunk[k * 8..k * 8 + 8].try_into().unwrap());
                process_object(
                    h,
                    o,
                    base_names,
                    gri_class,
                    &mut class_cache,
                    &mut targets,
                    &mut mapinfos,
                );
            }
            i += take;
        }
        if targets.is_empty() || mapinfos.is_empty() {
            CloseHandle(h);
            return false;
        }
        let mut ok = true;
        for o in &targets {
            if !write_mem_raw(h, o + GRI_DIFFICULTY_OFFSET, &[difficulty]) {
                ok = false;
                break;
            }
        }
        if ok {
            for o in &mapinfos {
                if !write_mem_raw(h, o + MAPINFO_CASH_OFFSET, &money.to_le_bytes()) {
                    ok = false;
                    break;
                }
            }
        }
        CloseHandle(h);
        ok
    }
}

fn process_object(
    h: HANDLE,
    o: usize,
    base_names: u64,
    gri_class: &str,
    class_cache: &mut HashMap<u64, String>,
    targets: &mut Vec<usize>,
    mapinfos: &mut Vec<usize>,
) {
    if o < 0x10000 || o > 0x7f_ffff_ffff_f0 || (o & 7) != 0 {
        return;
    }
    let mut head = [0u8; OFF_CLASS + 8];
    if !read_mem_raw(h, o, &mut head) {
        return;
    }
    let ni = i32::from_le_bytes(head[OFF_FNAME..OFF_FNAME + 4].try_into().unwrap());
    let cls = u64::from_le_bytes(head[OFF_CLASS..OFF_CLASS + 8].try_into().unwrap());
    if cls == 0 {
        return;
    }
    let cn = if let Some(v) = class_cache.get(&cls) {
        v.clone()
    } else {
        let cidx = match read_i32(h, cls as usize + OFF_FNAME) {
            Some(v) => v,
            None => return,
        };
        let name = fname_from_idx(h, base_names, cidx);
        class_cache.insert(cls, name.clone());
        name
    };
    if cn == gri_class {
        let nm = fname_from_idx(h, base_names, ni);
        if !nm.is_empty() && !nm.starts_with("Default__") {
            targets.push(o);
        }
    } else if cn == MAPINFO_CLASS_NAME || cn.ends_with("BaseMapInfo") {
        let nm = fname_from_idx(h, base_names, ni);
        if !nm.is_empty() && !nm.starts_with("Default__") {
            mapinfos.push(o);
        }
    }
}

fn list_processes() -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut pe);
        while ok != 0 {
            let end = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
            let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
            out.push((pe.th32ProcessID, pe.th32ParentProcessID, name));
            ok = Process32NextW(snap, &mut pe);
        }
        CloseHandle(snap);
    }
    out
}

fn descendant_processes(root: u32) -> Vec<(u32, String)> {
    let procs = list_processes();
    let mut ids: HashSet<u32> = HashSet::new();
    ids.insert(root);
    loop {
        let mut changed = false;
        for (pid, ppid, _) in &procs {
            if ids.contains(ppid) && ids.insert(*pid) {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    procs
        .into_iter()
        .filter(|(pid, _, _)| ids.contains(pid))
        .map(|(pid, _, name)| (pid, name))
        .collect()
}

fn tgame_pid_alive(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(0x1000, 0, pid);
        if h == 0 {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == 259 // STILL_ACTIVE
    }
}

fn engine_ready(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(0x410, 0, pid);
        if h == 0 {
            return false;
        }
        let ge = read_u64(h, TGGAME_BASE + RVA_GENGINE).unwrap_or(0);
        let gw = read_u64(h, TGGAME_BASE + RVA_GWORLD).unwrap_or(0);
        CloseHandle(h);
        ge != 0 && gw != 0
    }
}

fn create_shared_mapping(pid: u32, seed: &[u8], state: &mut SupervisorState) -> Result<(), String> {
    if state.mapped_pids.contains(&pid) {
        return Ok(());
    }
    let name = wide_null(&format!("TCLS_SHAREDMEMEMORY{}", pid));
    unsafe {
        let h = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            0,
            0x80000,
            name.as_ptr(),
        );
        if h == 0 {
            return Err(format!(
                "CreateFileMappingW failed pid={} err={}",
                pid,
                GetLastError()
            ));
        }
        let view = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 0x80000);
        if view.Value.is_null() {
            CloseHandle(h);
            return Err(format!(
                "MapViewOfFile failed pid={} err={}",
                pid,
                GetLastError()
            ));
        }
        std::ptr::copy_nonoverlapping(seed.as_ptr(), view.Value as *mut u8, seed.len());
        state.mappings.push((h as usize, view.Value as usize));
        state.mapped_pids.insert(pid);
    }
    Ok(())
}

fn spawn_d3_patch_thread(pid: u32, log_path: PathBuf) {
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            unsafe {
                let h = OpenProcess(0x1038, 0, pid);
                if h != 0 {
                    let mut buf = [0u8; 7];
                    let mut got = 0usize;
                    let pattern: [u8; 7] = [0x44, 0x89, 0x35, 0xc7, 0x3f, 0xcd, 0x01];
                    let ok = ReadProcessMemory(
                        h,
                        (TGGAME_BASE + 0x14b802a) as *const c_void,
                        buf.as_mut_ptr() as *mut c_void,
                        7,
                        &mut got,
                    );
                    if ok != 0 && got == 7 && buf == pattern {
                        let page = (TGGAME_BASE + 0x14b8000) as *const c_void;
                        let mut old = 0u32;
                        if VirtualProtectEx(h, page, 0x1000, PAGE_EXECUTE_READWRITE, &mut old) != 0 {
                            write_mem_raw(h, TGGAME_BASE + 0x14b802c, &[0x3d]);
                            write_mem_raw(h, TGGAME_BASE + 0x14b8033, &[0x35]);
                            let mut old2 = 0u32;
                            VirtualProtectEx(h, page, 0x1000, old, &mut old2);
                            if let Ok(mut f) = std::fs::OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&log_path)
                            {
                                use std::io::Write;
                                let _ = writeln!(
                                    f,
                                    "[host-rust] d3_patch_gi applied pid={}",
                                    pid
                                );
                            }
                        }
                        CloseHandle(h);
                        return;
                    }
                    CloseHandle(h);
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    });
}

fn spawn_host_process(
    cfg: &HostSupervisorConfig,
    uin: u32,
    token: &str,
    seed: &[u8],
    state: &mut SupervisorState,
) -> Result<u32, String> {
    let exe = cfg.tgame_exe();
    if !exe.is_file() {
        return Err(format!("TGame.exe not found: {}", exe.display()));
    }
    let dir = cfg.tgame_dir();
    let cmdline = format!(
        "\"{}\" -q {} -windowed -nosplash -nomovies -log -NZOnlineToken={}",
        exe.display(),
        uin,
        token
    );
    let app_w = wide_null(&exe.to_string_lossy());
    let mut cmd_w = wide_null(&cmdline);
    let cwd_w = wide_null(&dir.to_string_lossy());
    unsafe {
        std::env::set_var("NZ22_HOOK_ROLE", "host");
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = 1; // STARTF_USESHOWWINDOW
        si.wShowWindow = 1; // SW_SHOWNORMAL
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0x00000004, // CREATE_SUSPENDED
            std::ptr::null(),
            cwd_w.as_ptr(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err(format!("CreateProcessW failed err={}", GetLastError()));
        }
        let pid = pi.dwProcessId;
        if let Err(e) = create_shared_mapping(pid, seed, state) {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return Err(e);
        }
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Ok(pid)
    }
}

#[derive(Debug)]
struct LocalPinnedCertVerifier {
    expected: Vec<Vec<u8>>,
}

impl ServerCertVerifier for LocalPinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self
            .expected
            .iter()
            .any(|c| c.as_slice() == end_entity.as_ref())
        {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match local CA cert".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_config(ca_path: &Path) -> Result<Arc<ClientConfig>, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
        .map_err(|e| format!("open CA {}: {e}", ca_path.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse CA pem: {e}"))?;
    if certs.is_empty() {
        return Err("CA pem empty".into());
    }
    // 22 网关自签证书是 CA:TRUE 同时作为服务器证书，webpki 会报 CaUsedAsEndEntity；
    // 本地私服改为精确 pin：只接受与本机 server_cert.pem 完全一致的服务器证书。
    let expected: Vec<Vec<u8>> = certs.iter().map(|c| c.as_ref().to_vec()).collect();
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(LocalPinnedCertVerifier { expected }))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

async fn connect_gateway_tls(
    cfg: &HostSupervisorConfig,
    tls: &Arc<ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect((cfg.gateway_host.as_str(), cfg.gateway_port))
        .await
        .map_err(|e| format!("connect gateway failed: {e}"))?;
    let connector = TlsConnector::from(tls.clone());
    let name = ServerName::try_from(cfg.server_name.clone())
        .map_err(|e| format!("bad server name {}: {e}", cfg.server_name))?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS connect failed: {e}"))
}

async fn write_json_header<S: AsyncWrite + Unpin>(stream: &mut S, value: &Value) -> Result<(), String> {
    let wire = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if wire.is_empty() || wire.len() > 4096 {
        return Err("gateway header exceeds limit".into());
    }
    stream
        .write_all(&(wire.len() as u32).to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(&wire).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn read_json_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Value, String> {
    let mut lb = [0u8; 4];
    stream.read_exact(&mut lb).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(lb) as usize;
    if len == 0 || len > 4096 {
        return Err(format!("gateway header length invalid: {}", len));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

async fn account_request(
    cfg: &HostSupervisorConfig,
    tls: &Arc<ClientConfig>,
    req: Value,
) -> Result<Value, String> {
    let mut stream = connect_gateway_tls(cfg, tls).await?;
    write_json_header(&mut stream, &json!({"version": 1, "service": "account_api"})).await?;
    let ack = read_json_header(&mut stream).await?;
    if ack.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(format!("account_api admission rejected: {ack}"));
    }
    write_json_header(&mut stream, &req).await?;
    read_json_header(&mut stream).await
}

async fn ensure_host_credential(
    cfg: &HostSupervisorConfig,
    tls: &Arc<ClientConfig>,
) -> Result<HostCredential, String> {
    let login_req = json!({
        "action": "login",
        "username": cfg.user,
        "password": cfg.password,
    });
    let mut resp = account_request(cfg, tls, login_req.clone()).await?;
    if resp.get("ok").and_then(Value::as_bool) != Some(true) {
        let err = resp.get("error").and_then(Value::as_str).unwrap_or("");
        if err == "invalid_credentials" {
            let reg = json!({
                "action": "register",
                "username": cfg.user,
                "password": cfg.password,
                "activation_code": "LOCAL-DEV-HOST",
            });
            let reg_resp = account_request(cfg, tls, reg).await?;
            if reg_resp.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(format!("register HostPlayer failed: {reg_resp}"));
            }
            resp = account_request(cfg, tls, login_req).await?;
            if resp.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(format!("login HostPlayer after register failed: {resp}"));
            }
        } else {
            return Err(format!("login HostPlayer failed: {resp}"));
        }
    }
    let uin = resp
        .pointer("/account/uin")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing account uin in {resp}"))? as u32;
    let invite_id = resp
        .pointer("/credential/invite_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing credential invite_id".to_string())?
        .to_string();
    let secret = resp
        .pointer("/credential/secret")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing credential secret".to_string())?
        .to_string();
    Ok(HostCredential {
        uin,
        invite_id,
        secret,
    })
}

async fn run_proxy_loop(
    listener: TcpListener,
    service: &'static str,
    cfg: HostSupervisorConfig,
    tls: Arc<ClientConfig>,
    cred: Arc<RwLock<HostCredential>>,
    key_hex: String,
) {
    loop {
        match listener.accept().await {
            Ok((mut local, peer)) => {
                let cfg = cfg.clone();
                let tls = tls.clone();
                let cred_shared = cred.clone();
                let key_hex = key_hex.clone();
                tokio::spawn(async move {
                    let cred = match cred_shared.read() {
                        Ok(g) => g.clone(),
                        Err(_) => return,
                    };
                    let gateway = connect_gateway_tls(&cfg, &tls).await;
                    let mut gateway = match gateway {
                        Ok(v) => v,
                        Err(e) => {
                            cfg.log(&format!("proxy {service} peer={peer} gateway connect failed: {e}"));
                            return;
                        }
                    };
                    let header = json!({
                        "version": 1,
                        "service": service,
                        "invite_id": cred.invite_id,
                        "secret": cred.secret,
                        "initial_key": key_hex,
                    });
                    if let Err(e) = write_json_header(&mut gateway, &header).await {
                        cfg.log(&format!("proxy {service} header write failed: {e}"));
                        return;
                    }
                    match read_json_header(&mut gateway).await {
                        Ok(resp) if resp.get("ok").and_then(Value::as_bool) == Some(true) => {}
                        Ok(resp) => {
                            cfg.log(&format!("proxy {service} admission rejected: {resp}"));
                            return;
                        }
                        Err(e) => {
                            cfg.log(&format!("proxy {service} admission read failed: {e}"));
                            return;
                        }
                    }
                    cfg.log(&format!("proxy {service} admitted peer={peer}"));
                    match tokio::io::copy_bidirectional(&mut local, &mut gateway).await {
                        Ok((a, b)) => cfg.log(&format!("proxy {service} closed c2b={a} b2c={b}")),
                        Err(e) => cfg.log(&format!("proxy {service} relay error: {e}")),
                    }
                });
            }
            Err(e) => {
                cfg.log(&format!("proxy {service} accept error: {e}"));
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

fn read_decoded_ue_log(path: &Path) -> Option<(String, SystemTime)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let raw = std::fs::read(path).ok()?;
    let decoded: Vec<u8> = raw.iter().map(|b| b ^ 0x73).collect();
    Some((String::from_utf8_lossy(&decoded).to_string(), mtime))
}

async fn raw_scan_opening(
    cfg: &HostSupervisorConfig,
    stop: &mut watch::Receiver<bool>,
    launched_at: SystemTime,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if *stop.borrow() {
            return false;
        }
        if let Some((text, mtime)) = read_decoded_ue_log(Path::new(HOST_UE_LOG)) {
            if mtime + Duration::from_secs(2) >= launched_at
                && text.contains("InitGameReplicationInfo called")
            {
                return true;
            }
        }
        if wait_or_stop(stop, Duration::from_millis(300)).await {
            return false;
        }
    }
    false
}

/// Rust 版主机游戏线程 Exec：对齐 `analysis/launcher_build/leaf_exec_test22.py`。
/// 通过临时替换 GEngine vtable Tick 槽，在游戏线程调用 `UTGEngine::Exec` 执行控制台命令。
fn host_exec_console_command(pid: u32, cmd: &str) -> Result<i64, String> {
    const RVA_GENGINE: usize = 0x327b6f0;
    const RVA_GWORLD: usize = 0x327f810;
    const RVA_GLOG: usize = 0x3135028;
    const VT_RVA: usize = 0x2c17ab0;
    const VT_SIZE: usize = 984;
    const TICK_SLOT: usize = 648;
    const TICK_RVA: usize = 0x7d2030;
    const RET_RVA: usize = 0x14a5012;
    const EXEC_RVA: usize = 0x1d56a60;
    const TICK_PREFIX: [u8; 32] = [
        0x48, 0x8b, 0xc4, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81,
        0xec, 0x40, 0x03, 0x00, 0x00, 0x48, 0xc7, 0x84, 0x24, 0xc0, 0x02, 0x00, 0x00, 0xfe,
        0xff, 0xff, 0xff, 0x48,
    ];
    const CALLSITE: [u8; 6] = [0xff, 0x90, 0x88, 0x02, 0x00, 0x00];
    let base = TGGAME_BASE;
    let vt = base + VT_RVA;
    unsafe {
        let h = OpenProcess(0x001F0FFF, 0, pid);
        if h == 0 {
            return Err(format!("OpenProcess exited host pid={pid} err={}", GetLastError()));
        }
        let result = (|| -> Result<i64, String> {
            let mut ptr_buf = [0u8; 8];
            if !read_mem_raw(h, base + RVA_GENGINE, &mut ptr_buf) {
                return Err("read GEngine failed".into());
            }
            let eng = u64::from_le_bytes(ptr_buf);
            if !read_mem_raw(h, base + RVA_GWORLD, &mut ptr_buf) {
                return Err("read GWorld failed".into());
            }
            if !read_mem_raw(h, base + RVA_GLOG, &mut ptr_buf) {
                return Err("read GLog failed".into());
            }
            let glog = u64::from_le_bytes(ptr_buf);
            if eng == 0 || glog == 0 {
                return Err("GEngine/GLog null".into());
            }
            if !read_mem_raw(h, eng as usize, &mut ptr_buf) {
                return Err("read GEngine vptr failed".into());
            }
            let orig_vptr = u64::from_le_bytes(ptr_buf);
            if orig_vptr < 0x10000 {
                return Err(format!("bad GEngine vptr={orig_vptr:#x}"));
            }
            if !read_mem_raw(h, vt + TICK_SLOT, &mut ptr_buf) {
                return Err("read vtable tick slot failed".into());
            }
            let tick_ptr = u64::from_le_bytes(ptr_buf);
            if tick_ptr != (base + TICK_RVA) as u64 {
                return Err(format!(
                    "vtable tick mismatch got={tick_ptr:#x} expect={:#x}",
                    base + TICK_RVA
                ));
            }
            let mut prefix = [0u8; 32];
            if !read_mem_raw(h, base + TICK_RVA, &mut prefix) || prefix != TICK_PREFIX {
                return Err("Tick prefix mismatch".into());
            }
            let mut callsite = [0u8; 6];
            if !read_mem_raw(h, base + RET_RVA - 6, &mut callsite) || callsite != CALLSITE {
                return Err("Exec callsite mismatch".into());
            }
            let clone = VirtualAllocEx(
                h,
                std::ptr::null(),
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            if clone.is_null() {
                return Err(format!("VirtualAllocEx clone failed err={}", GetLastError()));
            }
            let leaf = VirtualAllocEx(
                h,
                std::ptr::null(),
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            );
            if leaf.is_null() {
                VirtualFreeEx(h, clone, 0, MEM_RELEASE);
                return Err(format!("VirtualAllocEx leaf failed err={}", GetLastError()));
            }
            let clone_addr = clone as usize;
            let leaf_addr = leaf as usize;
            let ctrl_addr = leaf_addr + 0x200;
            let cmd_addr = leaf_addr + 0x300;
            let cleanup = || {
                VirtualFreeEx(h, leaf, 0, MEM_RELEASE);
                VirtualFreeEx(h, clone, 0, MEM_RELEASE);
            };
            if !write_mem_raw(h, ctrl_addr, &[0u8; 32]) {
                cleanup();
                return Err("write ctrl failed".into());
            }
            let mut cmd_utf16: Vec<u16> = cmd.encode_utf16().collect();
            cmd_utf16.push(0);
            let mut cmd_bytes = Vec::with_capacity(cmd_utf16.len() * 2);
            for u in cmd_utf16 {
                cmd_bytes.extend_from_slice(&u.to_le_bytes());
            }
            if !write_mem_raw(h, cmd_addr, &cmd_bytes) {
                cleanup();
                return Err("write cmd failed".into());
            }
            let mut code: Vec<u8> = Vec::new();
            let mut labels: HashMap<&'static str, usize> = HashMap::new();
            let mut fixups: Vec<(usize, &'static str)> = Vec::new();
            let mut emit = |code: &mut Vec<u8>, b: &[u8]| code.extend_from_slice(b);
            let movabs = |code: &mut Vec<u8>, op: [u8; 2], v: usize| {
                code.extend_from_slice(&op);
                code.extend_from_slice(&(v as u64).to_le_bytes());
            };
            let mut jne = |code: &mut Vec<u8>, lbl: &'static str| {
                code.push(0x75);
                code.push(0);
                fixups.push((code.len() - 1, lbl));
            };
            movabs(&mut code, [0x48, 0xba], base + RET_RVA);
            emit(&mut code, &[0x48, 0x39, 0x14, 0x24]);
            jne(&mut code, "skip");
            movabs(&mut code, [0x48, 0xb8], clone_addr);
            emit(&mut code, &[0x48, 0x39, 0x01]);
            jne(&mut code, "skip");
            movabs(&mut code, [0x48, 0xb8], orig_vptr as usize);
            emit(&mut code, &[0x48, 0x89, 0x01]);
            movabs(&mut code, [0x48, 0xba], ctrl_addr);
            emit(&mut code, &[0x48, 0xc7, 0x02, 0x01, 0x00, 0x00, 0x00]);
            emit(&mut code, &[0x48, 0xff, 0x42, 0x08]);
            movabs(&mut code, [0x48, 0xb9], eng as usize + 0x60);
            movabs(&mut code, [0x48, 0xba], cmd_addr);
            emit(&mut code, &[0x48, 0xa1]);
            code.extend_from_slice(&((base + RVA_GLOG) as u64).to_le_bytes());
            emit(&mut code, &[0x49, 0x89, 0xc0]);
            emit(&mut code, &[0x48, 0x83, 0xec, 0x28]);
            movabs(&mut code, [0x48, 0xb8], base + EXEC_RVA);
            emit(&mut code, &[0xff, 0xd0]);
            emit(&mut code, &[0x48, 0x83, 0xc4, 0x28]);
            movabs(&mut code, [0x48, 0xba], ctrl_addr);
            emit(&mut code, &[0x48, 0x89, 0x42, 0x10]);
            emit(&mut code, &[0xc3]);
            labels.insert("skip", code.len());
            movabs(&mut code, [0x48, 0xb8], base + TICK_RVA);
            emit(&mut code, &[0xff, 0xe0]);
            for (pos, lbl) in &fixups {
                let target = labels[lbl] as isize;
                let rel = (target - (*pos as isize + 1)) as i8;
                code[*pos] = rel as u8;
            }
            if !write_mem_raw(h, leaf_addr, &code) {
                cleanup();
                return Err("write leaf code failed".into());
            }
            let mut vt_bytes = vec![0u8; VT_SIZE];
            if !read_mem_raw(h, orig_vptr as usize, &mut vt_bytes) {
                cleanup();
                return Err("read vtable failed".into());
            }
            vt_bytes[TICK_SLOT..TICK_SLOT + 8].copy_from_slice(&(leaf_addr as u64).to_le_bytes());
            if !write_mem_raw(h, clone_addr, &vt_bytes) {
                cleanup();
                return Err("write clone vtable failed".into());
            }
            if !write_mem_raw(h, eng as usize, &(clone_addr as u64).to_le_bytes()) {
                cleanup();
                return Err("activate vtable failed".into());
            }
            let mut entered = 0u64;
            let mut result: i64 = 0;
            let mut restored = false;
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(8) {
                let mut ctrl = [0u8; 32];
                if !read_mem_raw(h, ctrl_addr, &mut ctrl) {
                    break;
                }
                entered = u64::from_le_bytes(ctrl[0..8].try_into().unwrap());
                result = i64::from_le_bytes(ctrl[16..24].try_into().unwrap());
                if entered != 0 {
                    let cur = read_u64(h, eng as usize).unwrap_or(0);
                    if cur == orig_vptr {
                        restored = true;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let cur_vptr = read_u64(h, eng as usize).unwrap_or(0);
            if cur_vptr != orig_vptr {
                write_mem_raw(h, eng as usize, &(orig_vptr as u64).to_le_bytes());
            }
            cleanup();
            if entered == 0 {
                return Err(format!(
                    "host Exec timeout pid={pid} restored={restored} vptr={cur_vptr:#x}"
                ));
            }
            Ok(result)
        })();
        CloseHandle(h);
        result
    }
}

async fn open_host_map(cfg: &HostSupervisorConfig, host_pid: u32, cmd: &str) {
    let cmd = cmd.to_string();
    let cmd_for_task = cmd.clone();
    let result =
        tokio::task::spawn_blocking(move || host_exec_console_command(host_pid, &cmd_for_task))
            .await;
    match result {
        Ok(Ok(rc)) => {
            let line = format!("host Exec rc={rc} cmd={cmd}");
            cfg.log(&line);
            let _ = std::fs::create_dir_all(cfg.logs_dir());
            let _ = std::fs::write(cfg.logs_dir().join("host_leaf_open.log"), line);
        }
        Ok(Err(e)) => cfg.log(&format!("host Exec failed: {e}")),
        Err(e) => cfg.log(&format!("host Exec task failed: {e}")),
    }
}

#[derive(Clone, Debug)]
struct HostMapSpec {
    package: String,
    game_class: String,
    gri_class: String,
    display: String,
    open_cmd: String,
}

fn count_ue_log_marker(marker: &str) -> usize {
    read_decoded_ue_log(Path::new(HOST_UE_LOG))
        .map(|(text, _)| text.matches(marker).count())
        .unwrap_or(0)
}

fn resolve_host_map(cfg: &HostSupervisorConfig, settings: &Value) -> Result<HostMapSpec, String> {
    let map_id = settings.get("MapId").and_then(Value::as_i64).unwrap_or(0);
    let mode_id = settings.get("ModeId").and_then(Value::as_i64).unwrap_or(0);
    let map_string = settings.get("MapString").and_then(Value::as_str).unwrap_or("");
    let mut chosen: Option<(String, String, String, String)> = None;
    // 当前塔防 SteamPunk 地图（MapId=420）不在 audit json 中，显式映射。
    if map_id == 420 || map_string.eq_ignore_ascii_case("ATD18-SteamPunk_1_Main") {
        chosen = Some((
            "ATD18-SteamPunk_1_Main".into(),
            "TGATD18Game.TGATD18Game".into(),
            "TGame/CookedPC/Maps/SteamPunk_1/ATD18-SteamPunk_1_Main.udk".into(),
            "ATD18-SteamPunk_1_Main".into(),
        ));
    }
    if chosen.is_none() {
        if map_id == 0 {
            return Err(format!("room settings missing MapId: {settings}"));
        }
        let path = cfg.root.join("server/data/nz_local_maps.json");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        let data: Value = serde_json::from_str(&text)
            .map_err(|e| format!("parse {}: {e}", path.display()))?;
        if let Some(arr) = data.get("maps").and_then(Value::as_array) {
            for m in arr {
                if m.get("map_id").and_then(Value::as_i64) != Some(map_id) {
                    continue;
                }
                let pkg = m.get("package").and_then(Value::as_str).unwrap_or("");
                if !pkg.contains("ATD") {
                    continue;
                }
                if mode_id != 0 && m.get("mode_id").and_then(Value::as_i64) != Some(mode_id) {
                    continue;
                }
                if !map_string.is_empty() && !pkg.eq_ignore_ascii_case(map_string) {
                    continue;
                }
                let gc = m
                    .get("game_class")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if gc.is_empty() {
                    continue;
                }
                let rel = m
                    .get("relative_resource")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let disp = m
                    .get("display_name")
                    .and_then(Value::as_str)
                    .unwrap_or(pkg)
                    .to_string();
                chosen = Some((pkg.to_string(), gc, rel, disp));
                break;
            }
        }
    }
    let (package, game_class, relative, display) = chosen.ok_or_else(|| {
        format!("unsupported host map: ModeId={mode_id} MapId={map_id} MapString={map_string:?}")
    })?;
    let udk = cfg.root.join("client").join(&relative);
    if !udk.is_file() {
        return Err(format!("local map resource absent: {}", udk.display()));
    }
    let first = game_class.split('.').next().unwrap_or(&game_class);
    let gri_class = format!("{}ReplicationInfo", first);
    let open_cmd = format!("OPEN {}?Game={}?listen?MaxPlayers=4", package, game_class);
    Ok(HostMapSpec {
        package,
        game_class,
        gri_class,
        display,
        open_cmd,
    })
}

async fn handle_load_map(
    cfg: &HostSupervisorConfig,
    stop: &mut watch::Receiver<bool>,
    host_pid: u32,
    settings: &Value,
) -> Result<String, String> {
    let spec = resolve_host_map(cfg, settings)?;
    cfg.log(&format!(
        "LOAD_MAP requested settings={} -> {} Game={} GRI={}",
        settings, spec.package, spec.game_class, spec.gri_class
    ));
    let marker = "InitGameReplicationInfo called";
    let before = count_ue_log_marker(marker);
    open_host_map(cfg, host_pid, &spec.open_cmd).await;
    let marker_deadline = Instant::now() + Duration::from_secs(25);
    let mut marker_seen = false;
    while Instant::now() < marker_deadline {
        if *stop.borrow() {
            return Err("host supervisor stopped".into());
        }
        if !tgame_pid_alive(host_pid) {
            return Err("host TGame exited during map load".into());
        }
        if count_ue_log_marker(marker) > before {
            marker_seen = true;
            break;
        }
        if wait_or_stop(stop, Duration::from_millis(300)).await {
            return Err("host supervisor stopped".into());
        }
    }
    cfg.log(&format!("map marker seen={} (before={})", marker_seen, before));
    let rules_deadline = Instant::now() + Duration::from_secs(60);
    let mut applied = false;
    while Instant::now() < rules_deadline {
        if *stop.borrow() {
            return Err("host supervisor stopped".into());
        }
        if !tgame_pid_alive(host_pid) {
            return Err("host TGame exited while waiting map ready".into());
        }
        let pid = host_pid;
        let gri = spec.gri_class.clone();
        let ok = tokio::task::spawn_blocking(move || {
            apply_host_rules(pid, &gri, HOST_DIFFICULTY_HELL, HOST_START_MONEY_CASHCARD)
        })
        .await
        .unwrap_or(false);
        if ok {
            applied = true;
            break;
        }
        if wait_or_stop(stop, Duration::from_secs(1)).await {
            return Err("host supervisor stopped".into());
        }
    }
    if !applied {
        return Err(format!("host map rules timeout for {}", spec.package));
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    Ok(format!(
        "{} / {}",
        spec.display,
        spec.game_class
            .split('.')
            .next()
            .unwrap_or(&spec.game_class)
    ))
}

async fn run(
    cfg: HostSupervisorConfig,
    mut stop: watch::Receiver<bool>,
    mut rx: mpsc::UnboundedReceiver<HostRequest>,
) {
    let _ = std::fs::create_dir_all(cfg.logs_dir());
    let _ = std::fs::create_dir_all(cfg.pids_dir());
    let _ = std::fs::write(cfg.host_log_path(), b"");
    cfg.log(&format!(
        "supervisor starting root={} user={} open_cmd={} tokio_workers={}",
        cfg.root.display(),
        cfg.user,
        cfg.open_cmd,
        tokio::runtime::Handle::current().metrics().num_workers()
    ));
    cfg.write_status(cfg.status_snapshot("starting", None, None, "idle", None));
    let mut state = SupervisorState {
        map_label: "idle".into(),
        ..SupervisorState::default()
    };
    let result = run_inner(&cfg, &mut stop, &mut rx, &mut state).await;
    match result {
        Ok(()) => {}
        Err(e) => {
            cfg.log(&format!("supervisor failed: {e}"));
            cfg.write_status(cfg.status_snapshot(
                "failed",
                state.root_pid,
                state.host_pid,
                &state.map_label,
                Some(&e),
            ));
        }
    }
    // 停止代理任务
    for h in state.proxy_tasks.drain(..) {
        h.abort();
    }
    // 清理主机 TGame 进程树
    if let Some(root) = state.root_pid {
        let descendants = descendant_processes(root);
        for (pid, _) in descendants.iter().rev() {
            unsafe {
                let h = OpenProcess(0x0001, 0, *pid); // PROCESS_TERMINATE
                if h != 0 {
                    TerminateProcess(h, 1);
                    CloseHandle(h);
                }
            }
        }
        cfg.log(&format!("supervisor stopped host tree root={}", root));
    }
    // 关闭共享内存映射
    for (h, view) in state.mappings.drain(..) {
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: view as *mut c_void,
            });
            CloseHandle(h as HANDLE);
        }
    }
    let _ = std::fs::remove_file(cfg.host_pid_path());
    if *stop.borrow() || cfg.status_path().is_file() {
        let snapshot = cfg.status_snapshot("stopped", state.root_pid, state.host_pid, &state.map_label, None);
        // 仅在非 failed 状态时覆盖为 stopped
        let failed = std::fs::read_to_string(cfg.status_path())
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.get("state").and_then(Value::as_str).map(|s| s == "failed"))
            .unwrap_or(false);
        if !failed {
            cfg.write_status(snapshot);
        }
    }
    cfg.log("supervisor exited");
}

async fn run_inner(
    cfg: &HostSupervisorConfig,
    stop: &mut watch::Receiver<bool>,
    rx: &mut mpsc::UnboundedReceiver<HostRequest>,
    state: &mut SupervisorState,
) -> Result<(), String> {
    // 1) 等网关/CA 就绪并登录主机账号
    let mut tls: Option<Arc<ClientConfig>> = None;
    let mut cred: Option<HostCredential> = None;
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if *stop.borrow() {
            return Ok(());
        }
        if tls.is_none() {
            match build_tls_config(&cfg.ca_path) {
                Ok(t) => {
                    tls = Some(t);
                    cfg.log(&format!("loaded CA {}", cfg.ca_path.display()));
                }
                Err(e) => {
                    cfg.log(&format!("wait CA: {e}"));
                }
            }
        }
        if let Some(t) = &tls {
            match ensure_host_credential(cfg, t).await {
                Ok(c) => {
                    cfg.log(&format!(
                        "host account login ok uin={} invite={}",
                        c.uin,
                        &c.invite_id[..c.invite_id.len().min(8)]
                    ));
                    cred = Some(c);
                    break;
                }
                Err(e) => {
                    cfg.log(&format!("wait account login: {e}"));
                    // 网关启动时可能重新生成证书；失败后下一轮重新读取CA/证书。
                    tls = None;
                }
            }
        }
        if wait_or_stop(stop, Duration::from_secs(1)).await {
            return Ok(());
        }
    }
    let tls = tls.ok_or_else(|| "TLS CA never became available".to_string())?;
    let cred = cred.ok_or_else(|| "host account login timeout".to_string())?;

    // 2) 准备 IPC 密钥/种子
    let key_vec = random_bytes(16);
    let mut key = [0u8; 16];
    key.copy_from_slice(&key_vec);
    let key_hex = to_hex(&key);
    let token = to_hex(&random_bytes(16));
    let ticket = build_ticket();
    let seed = build_ipc(cred.uin, &key, &cfg.loopback_host, cfg.geo_proxy_port, &ticket)?;

    // 3) 启动回环代理（先绑定，避免 TGame 启动后连接被拒）
    let ip: std::net::IpAddr = cfg
        .loopback_host
        .parse()
        .map_err(|e| format!("bad host loopback {}: {e}", cfg.loopback_host))?;
    let geo_listener = TcpListener::bind(std::net::SocketAddr::new(ip, cfg.geo_proxy_port))
        .await
        .map_err(|e| format!("bind GEO proxy {}:{} failed: {e}", cfg.loopback_host, cfg.geo_proxy_port))?;
    let zone_listener = TcpListener::bind(std::net::SocketAddr::new(ip, cfg.zone_proxy_port))
        .await
        .map_err(|e| format!("bind ZONE proxy {}:{} failed: {e}", cfg.loopback_host, cfg.zone_proxy_port))?;
    cfg.log(&format!(
        "proxies bound {}:{} / {}",
        cfg.loopback_host, cfg.geo_proxy_port, cfg.zone_proxy_port
    ));
    let cred_shared = Arc::new(RwLock::new(cred.clone()));
    let geo_task = tokio::spawn(run_proxy_loop(
        geo_listener,
        "geo",
        cfg.clone(),
        tls.clone(),
        cred_shared.clone(),
        key_hex.clone(),
    ));
    let zone_task = tokio::spawn(run_proxy_loop(
        zone_listener,
        "zone",
        cfg.clone(),
        tls.clone(),
        cred_shared.clone(),
        key_hex.clone(),
    ));
    state.proxy_tasks.push(geo_task);
    state.proxy_tasks.push(zone_task);

    // 长时间运行时定期刷新 HostPlayer 网关凭证（默认 TTL 3600s；每 30 分钟重登一次）。
    {
        let refresh_cfg = cfg.clone();
        let refresh_tls = tls.clone();
        let refresh_cred = cred_shared.clone();
        let mut refresh_stop = stop.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1800));
            ticker.tick().await; // 跳过立即触发
            loop {
                tokio::select! {
                    _ = async {
                        let _ = refresh_stop.changed().await;
                    } => return,
                    _ = ticker.tick() => {
                        match ensure_host_credential(&refresh_cfg, &refresh_tls).await {
                            Ok(new_cred) => {
                                if let Ok(mut w) = refresh_cred.write() {
                                    *w = new_cred;
                                    refresh_cfg.log("host account credential refreshed");
                                }
                            }
                            Err(e) => refresh_cfg.log(&format!("host credential refresh failed: {e}")),
                        }
                    }
                }
            }
        });
    }

    // 4) 挂起启动 TGame
    let root_pid = spawn_host_process(cfg, cred.uin, &token, &seed, state)?;
    state.root_pid = Some(root_pid);
    cfg.log(&format!("host TGame spawned root_pid={}", root_pid));
    cfg.write_status(cfg.status_snapshot("engine_wait", Some(root_pid), None, "idle", None));
    // 给 root 启动 d3 patch
    if state.patched_pids.insert(root_pid) {
        spawn_d3_patch_thread(root_pid, cfg.host_log_path());
    }

    // 5) 等待真实游戏进程 & GEngine/GWorld 就绪
    let host_pid = loop {
        if *stop.borrow() {
            return Ok(());
        }
        let descendants = descendant_processes(root_pid);
        for (pid, name) in descendants {
            if !name.eq_ignore_ascii_case("TGame.exe") && pid != root_pid {
                continue;
            }
            if !state.mapped_pids.contains(&pid) {
                if let Err(e) = create_shared_mapping(pid, &seed, state) {
                    cfg.log(&format!("map child pid={} failed: {e}", pid));
                }
            }
            if state.patched_pids.insert(pid) {
                spawn_d3_patch_thread(pid, cfg.host_log_path());
            }
        }
        let mut real_pid: Option<u32> = None;
        for (pid, _) in descendant_processes(root_pid) {
            if engine_ready(pid) {
                real_pid = Some(pid);
                break;
            }
        }
        if let Some(pid) = real_pid {
            break pid;
        }
        if !tgame_pid_alive(root_pid) {
            let any_alive = descendant_processes(root_pid)
                .iter()
                .any(|(p, _)| tgame_pid_alive(*p));
            if !any_alive {
                return Err("host TGame exited before engine ready".into());
            }
        }
        if wait_or_stop(stop, Duration::from_millis(250)).await {
            return Ok(());
        }
    };
    state.host_pid = Some(host_pid);
    state.map_label = "idle".into();
    let _ = std::fs::write(cfg.host_pid_path(), host_pid.to_string());
    cfg.log(&format!(
        "host game pid={} engine ready; waiting StartMatch to load map",
        host_pid
    ));
    cfg.write_status(cfg.status_snapshot(
        "idle",
        Some(root_pid),
        Some(host_pid),
        "idle",
        None,
    ));

    // 6) 等待 nz-lobby 在 41235 StartMatch 时下发 LOAD_MAP 指令
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let mut stop_branch = stop.clone();
        tokio::select! {
            _ = async {
                let _ = stop_branch.changed().await;
            } => {
                return Ok(());
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                if !tgame_pid_alive(host_pid) {
                    cfg.log(&format!("host TGame pid={} exited", host_pid));
                    state.host_pid = None;
                    let _ = std::fs::remove_file(cfg.host_pid_path());
                    cfg.write_status(cfg.status_snapshot(
                        "stopped",
                        Some(root_pid),
                        None,
                        &state.map_label,
                        None,
                    ));
                    return Ok(());
                }
            }
            req = rx.recv() => {
                match req {
                    Some(req) => {
                        cfg.log("LOAD_MAP request received by supervisor");
                        state.map_label = "loading".into();
                        cfg.write_status(cfg.status_snapshot(
                            "loading",
                            Some(root_pid),
                            Some(host_pid),
                            "loading",
                            None,
                        ));
                        let res = handle_load_map(cfg, stop, host_pid, &req.settings).await;
                        match res {
                            Ok(label) => {
                                state.map_label = label.clone();
                                cfg.log(&format!(
                                    "host map ready: {} Difficulty={} StartMoneyWithCashCard={}",
                                    label, HOST_DIFFICULTY_HELL, HOST_START_MONEY_CASHCARD
                                ));
                                cfg.write_status(cfg.status_snapshot(
                                    "ready",
                                    Some(root_pid),
                                    Some(host_pid),
                                    &label,
                                    None,
                                ));
                                let _ = req.reply.send(Ok(()));
                            }
                            Err(e) => {
                                cfg.log(&format!("LOAD_MAP failed: {e}"));
                                cfg.write_status(cfg.status_snapshot(
                                    "idle",
                                    Some(root_pid),
                                    Some(host_pid),
                                    &state.map_label,
                                    Some(&e),
                                ));
                                let _ = req.reply.send(Err(e));
                            }
                        }
                    }
                    None => return Ok(()),
                }
            }
        }
    }
}

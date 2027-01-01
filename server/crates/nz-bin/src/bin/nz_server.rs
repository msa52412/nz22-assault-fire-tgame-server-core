//! `nz-server`：Rust 单二进制服务端。
//!
//! 模式：
//! - 默认：大厅（GEO/Zone 双端口）+ 可选本机账号 HTTP API + 证据目录；`--seconds`/`--stop-file`/Ctrl-C 退出。
//! - `--account-api`：登录器子进程模式（stdin 引导 `launcher_token` → stdout `NZ_ACCOUNT_API_READY`）与 `--db`。
//! - `--self-check`：离线自检（数据快照、DDL、目录、默认向量）。

mod host_supervisor;

use clap::Parser;
use nz_account::{ready_line, AccountApi, AccountHttp};
use nz_catalog::Catalog;
use nz_evidence::Evidence;
use nz_lobby::{server::LobbyStart, LobbyServer};
use nz_store::Store;
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Parser, Debug)]
#[command(name = "nz-server", version, about = "NZ2021 Rust 服务端（大厅 + 账号 API + 证据）")]
struct Args {
    /// 数据目录（默认自动定位 next_server_rs/data）
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// 账号数据库（SQLite）
    #[arg(long)]
    account_db: Option<PathBuf>,
    /// 已认证登录会话标识
    #[arg(long)]
    session_id: Option<String>,
    /// 从 stdin 读取私有会话认证 JSON 一行
    #[arg(long)]
    session_auth_stdin: bool,
    /// GEO 监听端口
    #[arg(long, default_value_t = 10170)]
    geo_port: u16,
    /// Zone 监听端口
    #[arg(long, default_value_t = 10171)]
    zone_port: u16,
    /// 大厅监听地址（默认回环；分离部署可设 0.0.0.0）
    #[arg(long, default_value = "127.0.0.1")]
    bind_host: String,
    /// GEO/频道响应中通告的服务器 IPv4 地址（默认回环）
    #[arg(long, default_value = "127.0.0.1")]
    advertise_host: String,
    /// 证据输出目录
    #[arg(long)]
    output_dir: Option<PathBuf>,
    /// 远端开局意图控制通道端口（0=关闭；默认关闭；建议 geo_port+2）
    #[arg(long, default_value_t = 0)]
    control_port: u16,
    /// 账号 HTTP 监听地址（默认回环；设 0.0.0.0/网卡地址可远程访问，仍校验 launcher token）
    #[arg(long, default_value = "127.0.0.1")]
    account_bind_host: String,
    /// JSON 配置文件（字段名同命令行，如 bind_host/advertise_host/control_port/account_port/...）
    #[arg(long)]
    config: Option<PathBuf>,
    /// 运行秒数
    #[arg(long, default_value_t = 180)]
    seconds: u64,
    /// 停止标记文件
    #[arg(long)]
    stop_file: Option<PathBuf>,
    /// 协议版本：21（默认）或 22（Win64 22 客户端：登录扩展字段 + MatchSettings.ClientVersion）
    #[arg(long, default_value_t = 21)]
    proto: u8,
    /// 登录后 10 秒推送诊断房间创建
    #[arg(long)]
    room_probe: bool,
    /// 登录后发送 A00D 角色类型通知
    #[arg(long)]
    emit_role_type: bool,
    /// 本地地图根目录（启用本地开局意图）
    #[arg(long)]
    local_match_root: Option<PathBuf>,
    /// 22 对局 DS 登记表路径（与 nz22-gateway 共享，按 uin 查每局随机 DSKey；`off`=关闭）
    #[arg(long, default_value = "logs/run22/match_registry.json")]
    match_registry: String,
    /// 第二实例（主机账号）uin：其 GEO 响应改通告 `--host-advertise-host`（0=关闭，D1 用）
    #[arg(long, default_value_t = 0)]
    host_uin: i64,
    /// 第二实例（主机账号）GEO 通告地址（空=关闭；需与 --host-uin 同时设置）
    #[arg(long, default_value = "")]
    host_advertise_host: String,
    /// 不启动本机账号 HTTP API（仅大厅）
    #[arg(long)]
    no_account_api: bool,
    /// 账号 API 端口（0=临时端口）
    #[arg(long, default_value_t = 0)]
    account_port: u16,
    /// 登录器能力令牌（64 位小写十六进制）；缺省用 --bootstrap-stdin 读取
    #[arg(long)]
    launcher_token: Option<String>,
    /// 从 stdin 一行读取 `{"launcher_token":...}` 引导
    #[arg(long)]
    bootstrap_stdin: bool,
    /// 账号 API 子进程模式：stdin 引导 + `--db`
    #[arg(long)]
    account_api: bool,
    /// 仅运行账号 HTTP API（独立进程/分离部署；配 --account-db/--account-port/--launcher-token）
    #[arg(long)]
    account_only: bool,
    /// 账号 API 子进程数据库路径
    #[arg(long)]
    db: Option<PathBuf>,
    /// 离线自检
    #[arg(long)]
    self_check: bool,
    /// 内置主机 TGame 监督器（替代 run_22_d3.py / own_game_bootstrap.py）
    #[arg(long)]
    host_supervisor: bool,
    /// 工作区根目录（默认自动探测含 client/TGame 的上级目录）
    #[arg(long)]
    host_root: Option<PathBuf>,
    /// 主机账号
    #[arg(long, default_value = "HostPlayer")]
    host_user: String,
    /// 主机账号密码
    #[arg(long, default_value = "pass1234")]
    host_password: String,
    /// 主机回环代理绑定地址（GEO/ZONE）
    #[arg(long, default_value = "127.0.0.4")]
    host_loopback: String,
    /// 网关地址
    #[arg(long, default_value = "127.0.0.1")]
    host_gateway_host: String,
    /// 网关 TLS 端口
    #[arg(long, default_value_t = 24443)]
    host_gateway_port: u16,
    /// 主机 GEO 回环代理端口
    #[arg(long, default_value_t = 10001)]
    host_geo_proxy_port: u16,
    /// 主机 ZONE 回环代理端口
    #[arg(long, default_value_t = 10000)]
    host_zone_proxy_port: u16,
    /// 网关 TLS 证书 server_name
    #[arg(long, default_value = "nz2022.private")]
    host_server_name: String,
    /// 信任 CA 证书路径（默认 <root>/logs/certs/server_cert.pem）
    #[arg(long)]
    host_ca: Option<PathBuf>,
    /// 主机进图 OPEN 命令（暂时保持当前硬编码）
    #[arg(long, default_value = "OPEN ATD18-SteamPunk_1_Main?Game=TGATD18Game.TGATD18Game?listen?MaxPlayers=4")]
    host_open_cmd: String,
    /// Rust 主机控制 HTTP 端口（127.0.0.1，0=关闭）
    #[arg(long, default_value_t = 0)]
    host_control_port: u16,
}

fn resolve_host_root(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("client").join("TGame").is_dir() {
            return cwd;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(8) {
            if anc.join("client").join("TGame").is_dir() {
                return anc.to_path_buf();
            }
        }
    }
    PathBuf::from(".")
}

fn find_data_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("data"));
        candidates.push(cwd.join("../data"));
        candidates.push(cwd.join("next_server_rs/data"));
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..6 {
            if let Some(dir) = cur {
                candidates.push(dir.join("data"));
                cur = dir.parent().map(|p| p.to_path_buf());
            }
        }
    }
    candidates.push(PathBuf::from("next_server_rs/data"));
    for cand in &candidates {
        if cand.join("equip_schema.json").is_file() && cand.join("events_config.json").is_file() {
            return cand.clone();
        }
    }
    PathBuf::from("data")
}

fn read_limited_line(mut reader: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' || buf.len() > 4096 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    buf
}

fn random_token() -> String {
    let mut buf = [0u8; 32];
    let _ = getrandom::fill(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

async fn run_account_api(db: PathBuf, data_dir: PathBuf) -> i32 {
    let raw = read_limited_line(std::io::stdin());
    let token = match nz_account::http::parse_bootstrap(&raw) {
        Ok(t) => t,
        Err(e) => {
            println!("LOCAL_ACCOUNT_API_BOOTSTRAP_FAILED: {e}");
            return 3;
        }
    };
    let catalog = Arc::new(Catalog::new(data_dir));
    let store = match Store::open(&db, catalog) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            println!("LOCAL_ACCOUNT_API_FAILED: {e}");
            return 3;
        }
    };
    let api = match AccountApi::new(store, &token) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            println!("LOCAL_ACCOUNT_API_FAILED: {e}");
            return 3;
        }
    };
    let http = match AccountHttp::bind(0, api.clone()).await {
        Ok(h) => h,
        Err(e) => {
            println!("LOCAL_ACCOUNT_API_FAILED: {e}");
            return 3;
        }
    };
    let port = http.port();
    println!("{}", ready_line(port));
    let _ = std::io::stdout().flush();
    let (stop_tx, stop_rx) = watch::channel(false);
    let stdin_stop = stop_tx.clone();
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(std::io::stdin());
        let mut line = String::new();
        loop {
            line.clear();
            match std::io::BufRead::read_line(&mut reader, &mut line) {
                Ok(0) | Err(_) => {
                    let _ = stdin_stop.send(true);
                    break;
                }
                Ok(_) => {
                    if line.trim() == "stop" {
                        let _ = stdin_stop.send(true);
                        break;
                    }
                }
            }
        }
    });
    let server = tokio::spawn(http.run(stop_rx));
    let _ = server.await;
    api.close();
    0
}

async fn run_account_only(args: Args, data_dir: PathBuf) -> i32 {
    let db = match args.account_db.clone() {
        Some(db) => db,
        None => {
            eprintln!("--account-only requires --account-db");
            return 2;
        }
    };
    let token = match args.launcher_token.clone() {
        Some(t) => t,
        None => {
            eprintln!("--account-only requires --launcher-token");
            return 2;
        }
    };
    if args.account_port == 0 {
        eprintln!("--account-only requires --account-port");
        return 2;
    }
    let catalog = Arc::new(Catalog::new(&data_dir));
    let store = match Store::open(&db, catalog) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("account api store failed: {e}");
            return 3;
        }
    };
    let api = match AccountApi::new(store, &token) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            eprintln!("account api init failed: {e}");
            return 3;
        }
    };
    let allow_remote = !is_loopback_host(&args.account_bind_host);
    let http = match AccountHttp::bind_on(&args.account_bind_host, args.account_port, allow_remote, api.clone()).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("account api bind failed: {e}");
            return 3;
        }
    };
    println!("{}", ready_line(http.port()));
    let _ = std::io::stdout().flush();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(http.run(stop_rx));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(args.seconds.max(1));
    loop {
        if let Some(path) = &args.stop_file {
            if path.exists() {
                let _ = stop_tx.send(true);
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = stop_tx.send(true);
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            _ = tokio::signal::ctrl_c() => { let _ = stop_tx.send(true); break; }
        }
    }
    let _ = server.await;
    api.close();
    0
}

fn run_self_check(data_dir: &Path) -> i32 {
    let mut report = serde_json::Map::new();
    let catalog = Catalog::new(data_dir);
    let items = match catalog.items() {
        Ok(i) => i,
        Err(e) => {
            println!("SELF_CHECK_FAILED: catalog items: {e}");
            return 1;
        }
    };
    let commodities = catalog.commodities().map(|c| c.len()).unwrap_or(0);
    let weapons = catalog.weapons().map(|w| w.rows.len()).unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("nz-self-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).ok();
    let db = tmp.join("self-check.sqlite");
    let store = match Store::open(&db, Arc::new(Catalog::new(data_dir))) {
        Ok(s) => s,
        Err(e) => {
            println!("SELF_CHECK_FAILED: store: {e}");
            return 1;
        }
    };
    let login_ok = store.login("123456789", "123456789", 3600.0).is_ok();
    let inventory_ok = store.load_inventory("123456789").map(|v| v.len()).unwrap_or(0);
    let bags_ok = store.enable_bags("123456789").is_ok();
    let _ = std::fs::remove_dir_all(&tmp);
    report.insert("items".into(), Value::from(items.len()));
    report.insert("commodities".into(), Value::from(commodities));
    report.insert("weapons".into(), Value::from(weapons));
    report.insert("default_login".into(), Value::from(login_ok));
    report.insert("default_inventory_items".into(), Value::from(inventory_ok));
    report.insert("enable_bags".into(), Value::from(bags_ok));
    let ok = login_ok && inventory_ok >= 7 && bags_ok && items.len() > 100 && commodities > 0;
    report.insert("ok".into(), Value::from(ok));
    println!("{}", serde_json::to_string(&Value::Object(report)).unwrap_or_default());
    if ok {
        0
    } else {
        1
    }
}

async fn run_serve(args: Args, data_dir: PathBuf) -> i32 {
    if args.seconds == 0 {
        eprintln!("--seconds must be positive");
        return 2;
    }
    if args.geo_port == 0 || args.zone_port == 0 || args.geo_port == args.zone_port {
        eprintln!("Ports must be different and in range 1..65535");
        return 2;
    }
    let has_auth = args.session_id.is_some() || args.session_auth_stdin;
    if args.account_db.is_none() && has_auth {
        eprintln!("--session-id/--session-auth-stdin requires --account-db");
        return 2;
    }
    let session_id = if args.session_auth_stdin {
        let line = read_limited_line(std::io::stdin());
        match nz_lobby::server::read_session_auth(String::from_utf8_lossy(&line).trim()) {
            Ok(sid) => Some(sid),
            Err(e) => {
                println!("LOCAL_SERVER_AUTH_FAILED: {e}");
                return 3;
            }
        }
    } else {
        args.session_id.clone()
    };
    let catalog = Arc::new(Catalog::new(&data_dir));
    let store = match &args.account_db {
        Some(db) => match Store::open(db, catalog) {
            Ok(s) => {
                let s = Arc::new(s);
                if let Some(sid) = &session_id {
                    if let Err(e) = s.session(sid) {
                        println!("LOCAL_SERVER_AUTH_FAILED: {e}");
                        return 3;
                    }
                }
                Some(s)
            }
            Err(e) => {
                eprintln!("open account db failed: {e}");
                return 3;
            }
        },
        None => None,
    };
    let output_dir = args.output_dir.clone().unwrap_or_else(|| {
        PathBuf::from("server_runs").join(chrono::Local::now().format("%Y%m%d-%H%M%S-%f").to_string())
    });
    if std::fs::create_dir_all(&output_dir).is_err() {
        eprintln!("create output dir failed");
        return 3;
    }
    let evidence = match Evidence::open(&output_dir) {
        Ok(e) => Arc::new(e),
        Err(e) => {
            eprintln!("open evidence failed: {e}");
            return 3;
        }
    };
    let mut stop_channels: Vec<watch::Sender<bool>> = Vec::new();
    let mut shutdowns: Vec<tokio::task::JoinHandle<Value>> = Vec::new();
    // 可选：本机账号 HTTP API
    let mut account_api: Option<Arc<AccountApi>> = None;
    if let Some(store) = store.clone() {
        if !args.no_account_api {
            let token = if args.bootstrap_stdin {
                let raw = read_limited_line(std::io::stdin());
                match nz_account::http::parse_bootstrap(&raw) {
                    Ok(t) => t,
                    Err(e) => {
                        println!("LOCAL_ACCOUNT_API_BOOTSTRAP_FAILED: {e}");
                        return 3;
                    }
                }
            } else if let Some(t) = args.launcher_token.clone() {
                t
            } else {
                random_token()
            };
            match AccountApi::new(store.clone(), &token) {
                Ok(api) => {
                    let api = Arc::new(api);
                    let allow_remote = !is_loopback_host(&args.account_bind_host);
                    match AccountHttp::bind_on(&args.account_bind_host, args.account_port, allow_remote, api.clone()).await {
                        Ok(http) => {
                            let port = http.port();
                            println!("{}", ready_line(port));
                            let _ = std::io::stdout().flush();
                            let (tx, rx) = watch::channel(false);
                            stop_channels.push(tx);
                            shutdowns.push(tokio::spawn(async move {
                                http.run(rx).await;
                                Value::Null
                            }));
                            account_api = Some(api);
                        }
                        Err(e) => {
                            eprintln!("account api bind failed: {e}");
                            return 3;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("account api init failed: {e}");
                    return 3;
                }
            }
        }
    }
    let room_codec: &'static nz_tdr::room::RoomCodec = match args.proto {
        21 => nz_tdr::room::RoomCodec::embedded_21(),
        22 => nz_tdr::room::RoomCodec::embedded_22(),
        other => {
            eprintln!("unsupported --proto {other} (expect 21 or 22)");
            return 2;
        }
    };
    let mut host_map_loader: Option<nz_lobby::HostMapLoader> = None;
    let mut host_manager: Option<host_supervisor::HostManager> = None;
    if args.host_supervisor {
        let root = resolve_host_root(args.host_root.clone());
        let ca_path = args
            .host_ca
            .clone()
            .unwrap_or_else(|| root.join("logs/certs/server_cert.pem"));
        let supervisor_cfg = host_supervisor::HostSupervisorConfig {
            root,
            user: args.host_user.clone(),
            password: args.host_password.clone(),
            gateway_host: args.host_gateway_host.clone(),
            gateway_port: args.host_gateway_port,
            server_name: args.host_server_name.clone(),
            ca_path,
            loopback_host: args.host_loopback.clone(),
            geo_proxy_port: args.host_geo_proxy_port,
            zone_proxy_port: args.host_zone_proxy_port,
            open_cmd: args.host_open_cmd.clone(),
        };
        let manager = host_supervisor::HostManager::new(supervisor_cfg);
        if let Err(e) = manager.start().await {
            eprintln!("host supervisor start failed: {e}");
        }
        let loader_manager = manager.clone();
        host_map_loader = Some(Arc::new(move |settings: &Value| {
            loader_manager.load_map(settings.clone())
        }));
        if args.host_control_port != 0 {
            match tokio::net::TcpListener::bind(("127.0.0.1", args.host_control_port)).await {
                Ok(listener) => {
                    let (ctrl_stop_tx, ctrl_stop_rx) = watch::channel(false);
                    stop_channels.push(ctrl_stop_tx);
                    let ctrl_manager = manager.clone();
                    shutdowns.push(tokio::spawn(async move {
                        ctrl_manager.serve_control(listener, ctrl_stop_rx).await;
                        Value::Null
                    }));
                    println!("host control listening http://127.0.0.1:{}", args.host_control_port);
                }
                Err(e) => eprintln!("host control bind failed: {e}"),
            }
        }
        host_manager = Some(manager);
    }
    let lobby: LobbyServer = match nz_lobby::start(LobbyStart {
        evidence: evidence.clone(),
        store: store.clone(),
        session_id: session_id.clone(),
        geo_port: args.geo_port,
        zone_port: args.zone_port,
        bind_host: args.bind_host.clone(),
        advertise_host: args.advertise_host.clone(),
        host_advertise: if args.host_uin != 0 && !args.host_advertise_host.is_empty() {
            Some((args.host_uin, args.host_advertise_host.clone()))
        } else {
            None
        },
        room_probe: args.room_probe,
        emit_role_type: args.emit_role_type,
        client_root: args.local_match_root.clone(),
        control_port: if args.control_port == 0 { None } else { Some(args.control_port) },
        room_codec,
        proto22: args.proto == 22,
        match_registry: if args.match_registry.is_empty() || args.match_registry == "off" {
            None
        } else {
            Some(PathBuf::from(&args.match_registry))
        },
        host_map_loader,
    })
    .await
    {
        Ok(server) => server,
        Err(e) => {
            eprintln!("lobby bind failed: {e}");
            return 3;
        }
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(args.seconds);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut stop_requested = false;
    let mut stdin_handle: Option<tokio::task::JoinHandle<()>> = None;
    if args.bootstrap_stdin {
        let tx = lobby.stop_handle();
        stdin_handle = Some(tokio::spawn(async move {
            let mut reader = tokio::io::BufReader::new(tokio::io::stdin());
            let mut line = String::new();
            loop {
                line.clear();
                match tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.trim() == "stop" {
                            let _ = tx.send(true);
                            break;
                        }
                    }
                }
            }
        }));
    }
    loop {
        tick.tick().await;
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        if let Some(path) = &args.stop_file {
            if path.exists() {
                evidence.emit("server_stop_requested", serde_json::Map::new());
                break;
            }
        }
        if *lobby.stop_handle().borrow() {
            stop_requested = true;
            break;
        }
    }
    let _ = stop_requested;
    let _ = stdin_handle.map(|h| h.abort());
    let _end = lobby.shutdown().await;
    for tx in stop_channels {
        let _ = tx.send(true);
    }
    if let Some(manager) = host_manager {
        let _ = manager.stop().await;
    }
    for handle in shutdowns {
        let _ = handle.await;
    }
    if let Some(api) = account_api {
        api.close();
    }
    drop(evidence);
    tokio::time::sleep(Duration::from_millis(80)).await;
    0
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host.trim(), "" | "127.0.0.1" | "localhost" | "::1")
}

/// 读取 `--config <json>` 并把未在命令行显式出现的键展开成对应参数。
/// 命令行始终优先于配置文件；未知键忽略。
fn parse_args() -> Args {
    let raw: Vec<String> = std::env::args().collect();
    let mut expanded = raw.clone();
    if let Some(pos) = raw.iter().position(|a| a == "--config" || a.starts_with("--config=")) {
        let text = if raw[pos] == "--config" {
            raw.get(pos + 1).and_then(|p| std::fs::read_to_string(p).ok())
        } else {
            raw[pos].split_once('=').and_then(|(_, p)| std::fs::read_to_string(p).ok())
        };
        if let Some(text) = text {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) {
                const KEYS: [&str; 34] = [
                    "data_dir", "account_db", "geo_port", "zone_port", "bind_host", "advertise_host",
                    "output_dir", "seconds", "stop_file", "local_match_root", "no_account_api",
                    "account_port", "account_bind_host", "launcher_token", "account_only",
                    "control_port", "room_probe", "emit_role_type", "session_id", "proto", "config",
                    "host_supervisor", "host_root", "host_user", "host_password", "host_loopback",
                    "host_gateway_host", "host_gateway_port", "host_geo_proxy_port",
                    "host_zone_proxy_port", "host_server_name", "host_ca", "host_open_cmd",
                    "host_control_port",
                ];
                for (key, value) in map {
                    if key == "config" || !KEYS.contains(&key.as_str()) {
                        continue;
                    }
                    let flag = format!("--{}", key.replace('_', "-"));
                    if raw.iter().any(|a| a == &flag || a.starts_with(&format!("{flag}="))) {
                        continue;
                    }
                    match value {
                        Value::Bool(true) => expanded.push(flag),
                        Value::Bool(false) | Value::Null => {}
                        Value::String(s) => {
                            expanded.push(flag);
                            expanded.push(s);
                        }
                        Value::Number(n) => {
                            expanded.push(flag);
                            expanded.push(n.to_string());
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Args::parse_from(expanded)
}

#[tokio::main]
async fn main() {
    let args = parse_args();
    let data_dir = find_data_dir(args.data_dir.clone());
    let code = if args.self_check {
        run_self_check(&data_dir)
    } else if args.account_api {
        let db = match args.db.clone().or(args.account_db.clone()) {
            Some(db) => db,
            None => {
                println!("LOCAL_ACCOUNT_API_FAILED: 缺少 --db");
                std::process::exit(2);
            }
        };
        run_account_api(db, data_dir).await
    } else if args.account_only {
        run_account_only(args, data_dir).await
    } else {
        run_serve(args, data_dir).await
    };
    std::process::exit(code);
}

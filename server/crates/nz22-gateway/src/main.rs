//! `nz22-gateway`：22 在线模式单端口 TLS 网关（24443）。

use clap::Parser;
use nz22_gateway::gateway::{handle_connection, GatewayConfig, GatewayState};
use nz22_gateway::tls;
use nz22_gateway::AccountDb;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(name = "nz22-gateway", version, about = "NZ2022 single-port TLS gateway (24443)")]
struct Args {
    /// 监听地址（TLS 24443）
    #[arg(long, default_value = "127.0.0.1:24443")]
    bind: String,
    /// 证书路径（PEM；缺省自签生成，CN/SAN = --server-name）
    #[arg(long)]
    cert: Option<PathBuf>,
    /// 私钥路径（PEM）
    #[arg(long)]
    key: Option<PathBuf>,
    /// 自签证书 CommonName / SAN
    #[arg(long, default_value = "nz2022.private")]
    server_name: String,
    /// 自动生成证书时的写出目录（server_cert.pem / server_key.pem）
    #[arg(long, default_value = "logs")]
    cert_out: PathBuf,
    /// 账号库 SQLite 路径
    #[arg(long, default_value = "nz22_accounts.sqlite")]
    db: PathBuf,
    /// 内部 TPDU 后端地址（21/22 lobby）
    #[arg(long, default_value = "127.0.0.1")]
    backend_host: String,
    /// GEO 后端端口
    #[arg(long, default_value_t = 10170)]
    geo_port: u16,
    /// Zone 后端端口
    #[arg(long, default_value_t = 10171)]
    zone_port: u16,
    /// City 后端端口（0=不配置，准入后直接关闭）
    #[arg(long, default_value_t = 0)]
    city_port: u16,
    /// battle ready 下发的 server_udp
    #[arg(long, default_value = "127.0.0.1")]
    server_udp_host: String,
    #[arg(long, default_value_t = 17779)]
    server_udp_port: u16,
    /// 凭据 TTL（秒）
    #[arg(long, default_value_t = 3600)]
    credential_ttl: u64,
    /// battle poll 在 ready 前返回 pending 的次数（旧模式/未开启 --battle-ready-on-match）
    #[arg(long, default_value_t = 2)]
    battle_ready_after_polls: u32,
    /// 官方近似：battle 未开局长期 pending，登记表出现该 uin 对局后推 entry_progress 三步再 ready
    #[arg(long)]
    battle_ready_on_match: bool,
    /// battle 凭据 TTL（秒）
    #[arg(long, default_value_t = 600)]
    battle_ttl: u64,
    /// 内部 UE3 DS/主机 UDP 端点（网关解 NZBT+DSKey 后转发；off=只记录）
    #[arg(long, default_value = "127.0.0.1:17780")]
    ds_udp: String,
    /// 与 nz-lobby 共享的对局 DS 登记表（按 uin 取每局随机 DSKey；off=固定占位 DSKey）
    #[arg(long, default_value = "logs/run22/match_registry.json")]
    match_registry: String,
    /// D4：DS 端用内置 DSKey（7467616d…）——网关做大厅随机 DSKey ↔ 内置密钥翻译
    #[arg(long)]
    ds_builtin_dskey: bool,
    /// battle UDP 日志每包打印的 UE3 hex 前缀字节数（默认 96）
    #[arg(long, default_value_t = 96)]
    battle_log_bytes: usize,
    /// battle UDP 客户端→DS（rx）方向全量打印（默认只打前 30 条或每 100 条）
    #[arg(long)]
    battle_rx_all: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    tls::install_provider();
    let material = match (&args.cert, &args.key) {
        (Some(cert), Some(key)) => match tls::load_material(cert, key) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("[nz22-gateway] load tls material failed: {e}");
                std::process::exit(2);
            }
        },
        _ => {
            let m = match tls::generate_self_signed(&args.server_name) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[nz22-gateway] generate self-signed cert failed: {e}");
                    std::process::exit(2);
                }
            };
            if let Err(e) = std::fs::create_dir_all(&args.cert_out) {
                eprintln!("[nz22-gateway] create cert_out dir failed: {e}");
            } else {
                let cert_path = args.cert_out.join("server_cert.pem");
                let key_path = args.cert_out.join("server_key.pem");
                let _ = std::fs::write(&cert_path, &m.cert_pem);
                let _ = std::fs::write(&key_path, &m.key_pem);
                eprintln!(
                    "[nz22-gateway] self-signed cert written: {} (trust anchor / server_ca.pem), key {}",
                    cert_path.display(),
                    key_path.display()
                );
            }
            m
        }
    };
    let acceptor = match tls::acceptor_from_pem(&material) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[nz22-gateway] build TLS acceptor failed: {e}");
            std::process::exit(2);
        }
    };
    let account_db = match AccountDb::open(&args.db) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[nz22-gateway] open account db failed: {}", e.code());
            std::process::exit(2);
        }
    };
    let cfg = GatewayConfig {
        geo_port: args.geo_port,
        zone_port: args.zone_port,
        city_port: if args.city_port == 0 { None } else { Some(args.city_port) },
        backend_host: args.backend_host.clone(),
        server_udp_host: args.server_udp_host.clone(),
        server_udp_port: args.server_udp_port,
        credential_ttl_secs: args.credential_ttl,
        battle_ready_after_polls: args.battle_ready_after_polls,
        battle_ready_on_match: args.battle_ready_on_match,
        battle_ttl_secs: args.battle_ttl,
        ds_udp: if args.ds_udp == "off" { None } else { args.ds_udp.parse().ok() },
        ds_builtin_dskey: args.ds_builtin_dskey,
        battle_log_bytes: args.battle_log_bytes,
        battle_rx_all: args.battle_rx_all,
        match_registry: if args.match_registry.is_empty() || args.match_registry == "off" {
            None
        } else {
            Some(PathBuf::from(&args.match_registry))
        },
    };
    let state = Arc::new(GatewayState::new(cfg, account_db));
    tokio::spawn(nz22_gateway::gateway::run_battle_udp(state.clone()));
    let listener = match TcpListener::bind(&args.bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[nz22-gateway] bind {} failed: {e}", args.bind);
            std::process::exit(2);
        }
    };
    let local = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| args.bind.clone());
    eprintln!("[nz22-gateway] listening tls://{local} (db={})", args.db.display());
    loop {
        match listener.accept().await {
            Ok((tcp, _peer)) => {
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    match acceptor.accept(tcp).await {
                        Ok(stream) => handle_connection(stream, state).await,
                        Err(e) => eprintln!("[nz22-gateway] tls handshake failed: {e}"),
                    }
                });
            }
            Err(e) => {
                eprintln!("[nz22-gateway] accept error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

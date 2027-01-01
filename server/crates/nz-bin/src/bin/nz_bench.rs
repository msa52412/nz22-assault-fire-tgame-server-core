//! `nz-bench`：并发登录与存储锁竞争的基准（输出 JSON）。

use clap::Parser;
use nz_catalog::Catalog;
use nz_store::Store;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(name = "nz-bench", version, about = "NZ2021 Rust 服务端基准")]
struct Args {
    #[arg(long)]
    data_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 100)]
    threads: usize,
    #[arg(long, default_value_t = 1)]
    rounds: usize,
    /// 使用低成本迭代测试锁竞争（默认 240000 真实 PBKDF2）
    #[arg(long, default_value_t = 240000)]
    iterations: u32,
    /// 复用已有数据库路径（默认临时目录）
    #[arg(long)]
    db: Option<PathBuf>,
}

fn find_data_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(d) = explicit {
        return d;
    }
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("data"));
        candidates.push(cwd.join("next_server_rs/data"));
    }
    for cand in candidates {
        if cand.join("equip_schema.json").is_file() {
            return cand;
        }
    }
    PathBuf::from("next_server_rs/data")
}

fn main() {
    let args = Args::parse();
    let data_dir = find_data_dir(args.data_dir);
    let tmp = args.db.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("nz-bench-{}.sqlite", std::process::id()))
    });
    if args.db.is_none() {
        let _ = std::fs::remove_file(&tmp);
    }
    let catalog = Arc::new(Catalog::new(data_dir));
    let store = match Store::open(&tmp, catalog) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("open failed: {e}");
            std::process::exit(1);
        }
    };
    // 调整默认账号迭代数（仅当指定 --iterations 与生产不同，便于纯锁/CPU 两种口径）。
    if args.iterations != 240000 {
        let salt = [7u8; 16];
        let digest = nz_store::accounts::pbkdf2(b"123456789", &salt, args.iterations);
        let conn = rusqlite::Connection::open(&tmp).ok();
        if let Some(conn) = conn {
            let _ = conn.execute(
                "UPDATE accounts SET salt=?,password_hash=?,iterations=? WHERE account='123456789'",
                rusqlite::params![salt.as_slice(), digest.as_slice(), args.iterations],
            );
        }
    }
    let total_calls = args.threads * args.rounds;
    let start = Instant::now();
    let mut handles = Vec::new();
    let failures = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..args.threads {
        let store = store.clone();
        let failures = failures.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..args.rounds {
                match store.login("123456789", "123456789", 3600.0) {
                    Ok(_) => {}
                    Err(_) => {
                        failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let out = serde_json::json!({
        "threads": args.threads,
        "rounds_per_thread": args.rounds,
        "total_logins": total_calls,
        "iterations": args.iterations,
        "failures": failures.load(std::sync::atomic::Ordering::Relaxed),
        "elapsed_seconds": elapsed,
        "logins_per_second": if elapsed > 0.0 { total_calls as f64 / elapsed } else { 0.0 },
    });
    println!("{out}");
    if args.db.is_none() {
        let _ = std::fs::remove_file(&tmp);
    }
}

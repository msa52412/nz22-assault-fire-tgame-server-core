//! `nz-gm`：可审计离线 GM 工具（复用 `nz-store::Store` 的全部事务与审计）。

use clap::{Parser, Subcommand};
use nz_catalog::Catalog;
use nz_store::Store;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(name = "nz-gm", version, about = "NZ2021 离线 GM（单写者事务 + gm_audit 审计）")]
struct Args {
    #[arg(long)]
    data_dir: Option<PathBuf>,
    #[arg(long)]
    db: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    ResetPassword { #[arg(long)] account: String, #[arg(long)] password: String },
    GrantWeapons { #[arg(long)] account: String, #[arg(long)] item_ids: Vec<i64> },
    EnableBags { #[arg(long)] account: String },
    SelectBag { #[arg(long)] account: String, #[arg(long)] number: i64 },
    EquipWeapon { #[arg(long)] account: String, #[arg(long)] item_id: i64, #[arg(long)] bag: Option<i64> },
    SetRole { #[arg(long)] account: String, #[arg(long)] item_id: i64 },
    RepairAll { #[arg(long)] account: String },
    ResetInventory { #[arg(long)] account: String },
    History { #[arg(long)] account: String, #[arg(long, default_value_t = 50)] limit: i64 },
    SetCurrency { #[arg(long)] account: String, #[arg(long)] nzx: Option<i64>, #[arg(long)] gp: Option<i64> },
    LoadInventory { #[arg(long)] account: String },
    LoadBags { #[arg(long)] account: String },
    AccountExists { #[arg(long)] account: String },
}

fn find_data_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(d) = explicit {
        return d;
    }
    let mut candidates = Vec::new();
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
        if cand.join("equip_schema.json").is_file() {
            return cand.clone();
        }
    }
    PathBuf::from("data")
}

fn main() {
    let args = Args::parse();
    let data_dir = find_data_dir(args.data_dir);
    let catalog = Arc::new(Catalog::new(data_dir));
    let store = match Store::open(&args.db, catalog) {
        Ok(s) => s,
        Err(e) => {
            println!("{{\"ok\":false,\"error\":{}}}", serde_json::json!(e.to_string()));
            std::process::exit(1);
        }
    };
    let result = match args.command {
        Commands::ResetPassword { account, password } => store.reset_password(&account, &password),
        Commands::GrantWeapons { account, item_ids } => {
            if item_ids.is_empty() {
                store.grant_weapons(&account, None)
            } else {
                store.grant_weapons(&account, Some(&item_ids))
            }
        }
        Commands::EnableBags { account } => store.enable_bags(&account),
        Commands::SelectBag { account, number } => store.select_bag(&account, number),
        Commands::EquipWeapon { account, item_id, bag } => store.equip_weapon(&account, item_id, bag),
        Commands::SetRole { account, item_id } => store.set_role(&account, item_id),
        Commands::RepairAll { account } => store.repair_all(&account),
        Commands::ResetInventory { account } => store.reset_inventory(&account),
        Commands::History { account, limit } => store
            .history(&account, limit)
            .map(|v| serde_json::Value::Array(v)),
        Commands::SetCurrency { account, nzx, gp } => store.set_currency(&account, nzx, gp).map(|(n, g)| {
            serde_json::json!({"account": account, "nzx": n, "gp": g})
        }),
        Commands::LoadInventory { account } => store.load_inventory(&account).map(|v| serde_json::Value::Array(v)),
        Commands::LoadBags { account } => store.load_bags(&account),
        Commands::AccountExists { account } => store.account_exists(&account).map(|b| serde_json::json!({"account": account, "exists": b})),
    };
    match result {
        Ok(value) => {
            println!("{}", serde_json::json!({"ok": true, "value": value}));
        }
        Err(e) => {
            let code = match &e {
                nz_store::StoreError::Login(m) => serde_json::json!({"type":"LoginError","message":m}),
                nz_store::StoreError::Equipment(eq) => serde_json::json!({"type":"EquipmentError","result":eq.result,"message":eq.message}),
                nz_store::StoreError::Shop(s) => serde_json::json!({"type":"ShopError","result":s.result,"message":s.message}),
                nz_store::StoreError::Events(ev) => serde_json::json!({"type":"EventsError","code":ev.code,"message":ev.message}),
                nz_store::StoreError::Warehouse(w) => serde_json::json!({"type":"WarehouseError","code":w.code,"message":w.message,"result":w.result}),
                other => serde_json::json!({"type":"Other","message":other.to_string()}),
            };
            println!("{}", serde_json::json!({"ok": false, "error": code}));
            std::process::exit(1);
        }
    }
}

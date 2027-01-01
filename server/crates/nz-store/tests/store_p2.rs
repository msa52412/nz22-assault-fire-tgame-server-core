//! P2 差分回放：按 `tests/vectors/store_p2.json` 的顺序执行账号/GM/背包/角色操作，
//! 逐步比对结果与最终数据库快照（脱敏随机令牌与时间戳）。

use nz_catalog::Catalog;
use nz_store::{Store, StoreError};
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::Arc;

fn data_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data")
}

fn err_value(e: &StoreError) -> Value {
    match e {
        StoreError::Login(msg) => json!({"ok": false, "type": "LoginError", "result": Value::Null, "message": msg}),
        StoreError::Equipment(eq) => {
            json!({"ok": false, "type": "EquipmentError", "result": eq.result, "message": eq.message})
        }
        other => json!({"ok": false, "type": "OtherError", "result": Value::Null, "message": other.to_string()}),
    }
}

fn push_result<T>(out: &mut Vec<Value>, label: &str, r: Result<T, StoreError>, norm: impl Fn(T) -> Value) {
    let v = match r {
        Ok(val) => json!({"ok": true, "value": norm(val), "result": Value::Null}),
        Err(e) => err_value(&e),
    };
    let mut m = v.as_object().cloned().unwrap_or_default();
    m.insert("label".into(), Value::from(label));
    out.push(Value::Object(m));
}

fn none_norm(_: ()) -> Value {
    Value::Null
}
fn id_norm(v: Value) -> Value {
    v
}
fn vec_norm(v: Vec<Value>) -> Value {
    Value::Array(v)
}
fn login_norm(v: Value) -> Value {
    json!({
        "id_len": v["id"].as_str().map(|s| s.chars().count()).unwrap_or(0),
        "account": v["account"],
        "uin": v["uin"],
        "login_key_len": v["login_key"].as_str().map(|s| s.chars().count()).unwrap_or(0),
    })
}
fn session_norm(v: nz_store::accounts::SessionInfo) -> Value {
    json!({"account": v.account, "uin": v.uin, "login_key_len": v.login_key.len()})
}
fn currency_norm(v: (i64, i64)) -> Value {
    json!([v.0, v.1])
}
fn history_norm(v: Vec<Value>) -> Value {
    Value::Array(
        v.into_iter()
            .map(|row| json!({"action": row["action"], "details": row["details"]}))
            .collect(),
    )
}

#[test]
fn replay_p2() {
    let vector_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/store_p2.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&vector_path).expect("read vector")).unwrap();
    let params = &doc["params"];
    let weapon_a = params["weapon_a"].as_i64().unwrap();
    let weapon_b = params["weapon_b"].as_i64().unwrap();
    let role_a = params["role_a"].as_i64().unwrap();
    let role_b = params["role_b"].as_i64().unwrap();

    let tmp = std::env::temp_dir().join(format!("nz-store-p2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("accounts.sqlite");

    let catalog = Arc::new(Catalog::new(data_root()));
    let store = Store::open(&db_path, catalog).expect("open store");

    let mut act: Vec<Value> = Vec::new();

    push_result(&mut act, "register_ok", store.register("100001", "password123"), id_norm);
    push_result(&mut act, "register_dup", store.register("100001", "password123"), id_norm);
    push_result(&mut act, "register_leading_zero", store.register("0123456", "password123"), id_norm);
    push_result(&mut act, "register_short_pass", store.register("100002", "short"), id_norm);
    push_result(&mut act, "register_uin_big", store.register("9999999999", "password123"), id_norm);
    push_result(&mut act, "login_wrong", store.login("123456789", "wrongpass", 3600.0), login_norm);
    let r = store.login("123456789", "123456789", 3600.0);
    let sid0 = r.as_ref().ok().and_then(|v| v["id"].as_str().map(String::from)).unwrap_or_default();
    push_result(&mut act, "login_default", r, login_norm);
    push_result(&mut act, "session_default", store.session(&sid0), session_norm);
    push_result(&mut act, "revoke_default", store.revoke(&sid0), none_norm);
    push_result(&mut act, "session_after_revoke", store.session(&sid0), session_norm);
    let r = store.login("100001", "password123", 3600.0);
    let sid_a = r.as_ref().ok().and_then(|v| v["id"].as_str().map(String::from)).unwrap_or_default();
    push_result(&mut act, "login_100001", r, login_norm);
    push_result(
        &mut act,
        "save_settings",
        store.save_settings("100001", b"\x01\x02settings"),
        none_norm,
    );
    push_result(
        &mut act,
        "load_settings",
        store.load_settings("100001").map(|b| nz_store::accounts::hex_lower(&b)),
        |s: String| Value::from(s),
    );
    push_result(&mut act, "save_settings_big", store.save_settings("100001", &vec![b'x'; 3201]), none_norm);
    push_result(&mut act, "set_currency_nzx", store.set_currency("100001", Some(500), None), currency_norm);
    push_result(&mut act, "set_currency_gp", store.set_currency("100001", None, Some(7)), currency_norm);
    push_result(&mut act, "set_currency_neg", store.set_currency("100001", Some(-1), None), currency_norm);
    push_result(&mut act, "set_currency_missing", store.set_currency("nobody", Some(1), None), currency_norm);
    push_result(&mut act, "load_currency_default", store.load_currency("nobody", 99999999, 0), currency_norm);
    push_result(&mut act, "load_currency_100001", store.load_currency("100001", 99999999, 0), currency_norm);
    push_result(&mut act, "ensure_admin", store.ensure_admin("123456789"), id_norm);
    push_result(&mut act, "ensure_admin_missing", store.ensure_admin("nobody"), id_norm);
    push_result(&mut act, "require_gm_denied", store.require_gm(&sid_a).map(|_| ()), none_norm);

    push_result(&mut act, "load_inventory_initial", store.load_inventory("123456789"), vec_norm);
    push_result(&mut act, "load_current_role_initial", store.load_current_role("123456789"), currency_norm);
    push_result(&mut act, "enable_bags", store.enable_bags("123456789"), id_norm);
    push_result(&mut act, "load_bags_after_enable", store.load_bags("123456789"), id_norm);
    push_result(&mut act, "select_bag_2", store.select_bag("123456789", 2), id_norm);
    push_result(&mut act, "load_bags_after_select", store.load_bags("123456789"), id_norm);
    push_result(&mut act, "select_bag_7", store.select_bag("123456789", 7), id_norm);
    push_result(&mut act, "grant_weapons", store.grant_weapons("123456789", Some(&[weapon_a])), id_norm);
    push_result(&mut act, "grant_weapons_missing", store.grant_weapons("123456789", Some(&[999999999])), id_norm);
    push_result(&mut act, "equip_weapon_default_bag", store.equip_weapon("123456789", weapon_a, None), id_norm);
    push_result(&mut act, "equip_weapon_bag1", store.equip_weapon("123456789", weapon_a, Some(1)), id_norm);
    push_result(&mut act, "load_bags_after_equip", store.load_bags("123456789"), id_norm);
    push_result(&mut act, "equip_weapon_bad_bag", store.equip_weapon("123456789", weapon_a, Some(7)), id_norm);
    push_result(&mut act, "equip_weapon_not_granted", store.equip_weapon("123456789", weapon_b, None), id_norm);
    push_result(&mut act, "set_role_a", store.set_role("123456789", role_a), id_norm);
    push_result(&mut act, "load_current_role_a", store.load_current_role("123456789"), currency_norm);
    push_result(&mut act, "set_role_b", store.set_role("123456789", role_b), id_norm);
    push_result(&mut act, "load_current_role_b", store.load_current_role("123456789"), currency_norm);
    push_result(&mut act, "set_role_bad", store.set_role("123456789", 100001), id_norm);
    push_result(&mut act, "repair_all", store.repair_all("123456789"), id_norm);
    push_result(&mut act, "reset_password", store.reset_password("100001", "newpassword123"), id_norm);
    push_result(&mut act, "login_100001_old", store.login("100001", "password123", 3600.0), login_norm);
    push_result(&mut act, "login_100001_new", store.login("100001", "newpassword123", 3600.0), login_norm);
    push_result(&mut act, "session_100001_revoked", store.session(&sid_a), session_norm);
    push_result(&mut act, "reset_inventory_100001", store.reset_inventory("100001"), id_norm);
    push_result(&mut act, "load_inventory_100001", store.load_inventory("100001"), vec_norm);
    push_result(&mut act, "history_default", store.history("123456789", 50), history_norm);
    push_result(&mut act, "history_100001", store.history("100001", 5), history_norm);

    let expected_steps = doc["steps"].as_array().unwrap();
    let mut failures = Vec::new();
    let n = expected_steps.len().max(act.len());
    for i in 0..n {
        let exp = expected_steps.get(i).cloned().unwrap_or(Value::Null);
        let got = act.get(i).cloned().unwrap_or(Value::Null);
        let label = exp["label"].as_str().unwrap_or("?");
        let mut exp_map = exp.as_object().cloned().unwrap_or_default();
        let mut got_map = got.as_object().cloned().unwrap_or_default();
        exp_map.remove("label");
        got_map.remove("label");
        if !exp_map.contains_key("result") {
            exp_map.insert("result".into(), Value::Null);
        }
        if exp_map != got_map {
            failures.push(format!(
                "#{i} {label}\n  exp={}\n  act={}",
                Value::Object(exp_map),
                Value::Object(got_map)
            ));
        }
    }
    let dump = dump_db(&db_path);
    let exp_dump = &doc["dump"];
    for key in [
        "accounts", "currency", "player_settings", "inventory", "inventory_state", "role_selection", "gm_audit",
        "extra_wallet", "account_roles", "sessions",
    ] {
        if dump[key] != exp_dump[key] {
            let e = exp_dump[key].to_string();
            let a = dump[key].to_string();
            failures.push(format!(
                "dump.{key}\n  exp={}\n  act={}",
                &e[..e.len().min(900)],
                &a[..a.len().min(900)]
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        panic!("{} mismatches:\n{}", failures.len(), failures.join("\n"));
    }
}

#[test]
fn restart_and_concurrent_logins() {
    let tmp = std::env::temp_dir().join(format!("nz-store-p2-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("accounts.sqlite");
    let catalog = Arc::new(Catalog::new(data_root()));

    // 1. 服务端重启后：未吊销会话仍有效，吊销/过期会话保持失效
    let sid_valid;
    let sid_revoked;
    {
        let store = Store::open(&db_path, catalog.clone()).unwrap();
        let s1 = store.login("123456789", "123456789", 3600.0).unwrap();
        let s2 = store.login("123456789", "123456789", 3600.0).unwrap();
        sid_valid = s1["id"].as_str().unwrap().to_string();
        sid_revoked = s2["id"].as_str().unwrap().to_string();
        store.revoke(&sid_revoked).unwrap();
        // 过期会话：lifetime 为负
        let s3 = store.login("123456789", "123456789", -1.0).unwrap();
        let sid_expired = s3["id"].as_str().unwrap().to_string();
        drop(store);
        let store2 = Store::open(&db_path, catalog.clone()).unwrap();
        assert!(store2.session(&sid_valid).is_ok(), "重启后有效会话应保留");
        assert!(store2.session(&sid_revoked).is_err(), "重启后吊销会话应失效");
        assert!(store2.session(&sid_expired).is_err(), "重启后过期会话应失效");
        assert_eq!(store2.session(&sid_valid).unwrap().account, "123456789");
    }

    // 2. 并发登录：跨账号不串号、无 SQLITE_BUSY
    let accounts = ["200001", "200002", "200003", "200004"];
    {
        let store = Store::open(&db_path, catalog.clone()).unwrap();
        for (i, acc) in accounts.iter().enumerate() {
            let password = format!("password{}", i + 100);
            store.register(acc, &password).unwrap();
            // 测试用低成本迭代（生产注册固定 240000；此处只为在 debug 下快速并发验证锁语义）
            let salt = vec![(i as u8) + 1; 16];
            let digest = nz_store::accounts::pbkdf2(password.as_bytes(), &salt, 1000);
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE accounts SET salt=?,password_hash=?,iterations=1000 WHERE account=?",
                rusqlite::params![salt, digest.as_slice(), acc],
            )
            .unwrap();
        }
    }
    let store = Arc::new(Store::open(&db_path, catalog.clone()).unwrap());
    let mut handles = Vec::new();
    for t in 0..100usize {
        let store = store.clone();
        handles.push(std::thread::spawn(move || {
            let idx = t % accounts.len();
            let acc = accounts[idx];
            let password = format!("password{}", idx + 100);
            let session = store.login(acc, &password, 3600.0).expect("login under contention");
            assert_eq!(session["account"], acc, "不串号");
            assert_eq!(session["uin"], acc.parse::<i64>().unwrap());
            let sid = session["id"].as_str().unwrap();
            let info = store.session(sid).expect("session");
            assert_eq!(info.account, acc);
            // 同时进行写操作（注册类）验证单写者串行
            store.set_currency(acc, Some((t % 7) as i64), None).expect("currency write");
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

fn dump_db(path: &std::path::Path) -> Value {
    let db = Connection::open(path).unwrap();
    let mut out = Map::new();
    let q = |sql: &str| -> Value {
        let mut stmt = db.prepare(sql).unwrap();
        let cols = stmt.column_count();
        let rows = stmt
            .query_map([], |r| {
                let mut arr = Vec::new();
                for i in 0..cols {
                    let v: rusqlite::types::Value = r.get(i)?;
                    arr.push(sql_value(v));
                }
                Ok(Value::Array(arr))
            })
            .unwrap();
        Value::Array(rows.map(|r| r.unwrap()).collect())
    };
    out.insert("accounts".into(), q("SELECT account,uin,iterations FROM accounts ORDER BY account"));
    out.insert("currency".into(), q("SELECT account,nzx,gp FROM currency ORDER BY account"));
    out.insert(
        "player_settings".into(),
        q("SELECT account,upper(hex(data)) FROM player_settings ORDER BY account"),
    );
    out.insert("inventory".into(), q("SELECT account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity,expire_time,availability_hours,obtained_at FROM inventory ORDER BY account,gid"));
    out.insert(
        "inventory_state".into(),
        q("SELECT account,seeded,next_gid FROM inventory_state ORDER BY account"),
    );
    out.insert(
        "role_selection".into(),
        q("SELECT account,camp,gid,active FROM role_selection ORDER BY account,camp"),
    );
    out.insert("gm_audit".into(), q("SELECT account,action,details FROM gm_audit ORDER BY id"));
    out.insert("extra_wallet".into(), q("SELECT account,mp FROM extra_wallet ORDER BY account"));
    out.insert("account_roles".into(), q("SELECT account,role FROM account_roles ORDER BY account,role"));
    out.insert("sessions".into(), q("SELECT account,revoked FROM sessions ORDER BY account,revoked"));
    Value::Object(out)
}

fn sql_value(v: rusqlite::types::Value) -> Value {
    match v {
        rusqlite::types::Value::Null => Value::Null,
        rusqlite::types::Value::Integer(i) => Value::from(i),
        rusqlite::types::Value::Real(f) => Value::from(f),
        rusqlite::types::Value::Text(s) => Value::from(s),
        rusqlite::types::Value::Blob(b) => Value::from(nz_store::accounts::hex_lower(&b)),
    }
}

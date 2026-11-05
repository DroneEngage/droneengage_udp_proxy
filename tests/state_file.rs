//! state_file: leases survive a relay restart. The relay runs as a real
//! process (the droneengage-udp-proxy binary with --config=<tmp>) that the
//! tests kill and start again.

mod common;

use common::*;
use droneengage_udp_proxy::relay_pairs::{EngineDeps, OpenParams, PairEvent, RelayPairs};
use droneengage_udp_proxy::state_store::StateStore;
use rand::Rng;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

const BIN: &str = env!("CARGO_BIN_EXE_droneengage-udp-proxy");

/// A child keeps copies of this process's sockets from fork until exec, so a
/// spawn must not overlap a test that closes a port and binds it again.
static SPAWN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind((HOST, 0)).unwrap().local_addr().unwrap().port()
}

struct TestConfig {
    cfg: Value,
    file: PathBuf,
    state_file: PathBuf,
}

fn make_config(p_dir: &Path) -> TestConfig {
    let [v_lo, v_hi] = port_block(20);
    let v_state = p_dir.join("data").join("leases.json");
    let v_cfg = json!({
        "server_id": "DE_UdpRelay_state",
        "server_ip": HOST,
        "server_port": free_tcp_port(),
        "enable_SSL": false,
        "s2s_cert_enabled": false,
        "s2s_trusted_server_keys": {},
        "udp_bind_ip": HOST,
        "public_host": HOST,
        "udp_port_range": [v_lo, v_hi],
        "allow_fixed_port": true,
        "udp_buffer_bytes": 0,
        "idle_timeout_s": 300,
        "reaper_interval_s": 60,
        "owner_grace_s": 120,
        "state_file": v_state.to_str().unwrap(),
        "gcs_peer_policy": "allowlist_then_tofu",
        "max_pps_per_socket": 0,
        "max_bps_per_socket": 0,
        "ignoreLog": false
    });
    let v_file = p_dir.join("relay.config");
    std::fs::write(&v_file, format!("// test relay\n{}", serde_json::to_string_pretty(&v_cfg).unwrap())).unwrap();
    TestConfig { cfg: v_cfg, file: v_file, state_file: v_state }
}

impl TestConfig {
    fn port(&self) -> u16 {
        self.cfg["server_port"].as_u64().unwrap() as u16
    }

    fn leases(&self) -> Vec<Value> {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&self.state_file).unwrap()).unwrap();
        v["leases"].as_array().unwrap().clone()
    }
}

struct Proc {
    child: Child,
    out: Arc<Mutex<String>>,
}

impl Proc {
    fn out(&self) -> String {
        self.out.lock().unwrap().clone()
    }

    fn kill(&mut self, p_signal: &str) {
        if self.child.try_wait().ok().flatten().is_some() {
            return;
        }
        let _ = Command::new("kill").arg(format!("-{}", p_signal)).arg(self.child.id().to_string()).status();
        let _ = self.child.wait();
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill("KILL");
    }
}

/// Starts the relay with --config=... and returns once the control API listens.
async fn spawn_relay(p_config: &TestConfig, p_cwd: &Path) -> Proc {
    let v_spawn = SPAWN_LOCK.lock().await;
    let mut v_child = Command::new(BIN)
        .arg(format!("--config={}", p_config.file.display()))
        .current_dir(p_cwd)
        .env("de_s2s_shared_secret", SECRET)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(v_spawn);
    let v_out = Arc::new(Mutex::new(String::new()));
    for v_pipe in [
        Box::new(v_child.stdout.take().unwrap()) as Box<dyn std::io::Read + Send>,
        Box::new(v_child.stderr.take().unwrap()),
    ] {
        let o = v_out.clone();
        std::thread::spawn(move || {
            for l in BufReader::new(v_pipe).lines().map_while(Result::ok) {
                let mut s = o.lock().unwrap();
                s.push_str(&l);
                s.push('\n');
            }
        });
    }
    let v_proc = Proc { child: v_child, out: v_out };
    let v_up = wait_for(|| async { v_proc.out().contains("control API") }, 10000).await;
    assert!(v_up, "relay process started:\n{}", v_proc.out());
    v_proc
}

async fn list(p_client: &Client) -> Vec<Value> {
    p_client.request("list", json!({})).await.unwrap()["ms"]["pairs"].as_array().unwrap().clone()
}

#[tokio::test]
async fn restart_leases_keep_their_ports_pins_and_token_the_owner_syncs_and_forwarding_works() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_config = make_config(v_dir.path());
    let mut v_relay = spawn_relay(&v_config, v_dir.path()).await;

    let v_x = connect_authed(v_config.port(), ClientOpts::id("X")).await;
    let v_u1 = v_x.request("open", json!({ "account": "A", "unit": "u1", "req": { "p1": 0, "p2": 0 } })).await.unwrap()
        ["ms"]
        .clone();
    let v_u2 = v_x
        .request("open", json!({ "account": "A", "unit": "u2", "req": { "p1": 0, "p2": 0 }, "cap": ["tk"] }))
        .await
        .unwrap()["ms"]
        .clone();
    assert!(v_u1["en"] == true && v_u2["en"] == true && v_u2["tk"].is_string());

    // u1: GCS pins socket2 (tofu) before the restart
    let v_gcs = Udp::local().await;
    let v_drone = Udp::local().await;
    v_gcs.send(port_of(&v_u1, "socket2"), "gcs-hello").await;
    assert!(
        wait_for(
            || async {
                v_config.state_file.exists()
                    && v_config.leases().iter().any(|l| l["unit"] == "u1" && !l["policy"]["gcs_pin"].is_null())
            },
            2000
        )
        .await,
        "pin persisted"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&v_config.state_file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    v_x.close().await;

    // restart
    v_relay.kill("TERM");
    let v_relay = spawn_relay(&v_config, v_dir.path()).await;
    assert!(v_relay.out().contains("restored 2 lease(s), 0 moved"), "{}", v_relay.out());

    let v_x = connect_authed(v_config.port(), ClientOpts::id("X")).await;
    let v_sync = v_x
        .request("sync", json!({ "units": [{ "account": "A", "unit": "u1" }, { "account": "A", "unit": "u2" }] }))
        .await
        .unwrap();
    assert_eq!(v_sync["ms"]["kept"].as_array().unwrap().len(), 2);
    assert_eq!(v_sync["ms"]["dropped"].as_array().unwrap().len(), 0);

    let v_rows = list(&v_x).await;
    let fn_row = |u: &str| v_rows.iter().find(|r| r["unit"] == u).unwrap().clone();
    assert_eq!(fn_row("u1")["socket1"]["port"], v_u1["socket1"]["port"]);
    assert_eq!(fn_row("u1")["socket2"]["port"], v_u1["socket2"]["port"]);
    assert_eq!(fn_row("u1")["pair_id"], v_u1["pair_id"]);
    assert_eq!(fn_row("u1")["owner"], "X");
    assert_eq!(fn_row("u2")["socket1"]["port"], v_u2["socket1"]["port"]);
    assert_eq!(fn_row("u1")["pinned"]["gcs"]["ip"], HOST, "tofu pin restored");

    // u1 forwards with the restored pin: drone -> gcs, gcs -> drone
    v_drone.send(port_of(&v_u1, "socket1"), "telemetry").await;
    assert!(v_gcs.got("telemetry", 2000).await, "drone -> gcs after restart");
    v_gcs.send(port_of(&v_u1, "socket2"), "command").await;
    assert!(v_drone.got("command", 2000).await, "gcs -> drone after restart");

    // u2's token survived: the old token's hello still pins
    let v_drone2 = Udp::local().await;
    let v_reopen = v_x
        .request("open", json!({ "account": "A", "unit": "u2", "req": { "p1": 0, "p2": 0 }, "cap": ["tk"] }))
        .await
        .unwrap();
    assert_eq!(v_reopen["ms"]["tk"], v_u2["tk"]);
    let mut v_hello = b"DEU1".to_vec();
    v_hello.extend(
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, v_u2["tk"].as_str().unwrap())
            .unwrap(),
    );
    v_drone2.send(port_of(&v_u2, "socket1"), &v_hello).await;
    let mut v_pinned = Value::Null;
    for _ in 0..50 {
        v_pinned = list(&v_x).await.into_iter().find(|r| r["unit"] == "u2").unwrap()["pinned"]["unit"]["port"].clone();
        if v_pinned == v_drone2.port() {
            break;
        }
        sleep_ms(20).await;
    }
    assert_eq!(v_pinned, v_drone2.port(), "hello with the pre-restart token pins");
    v_x.close().await;
}

#[tokio::test]
async fn restart_a_lease_whose_port_was_taken_gets_a_new_port_and_its_owner_receives_changed() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_config = make_config(v_dir.path());
    let mut v_relay = spawn_relay(&v_config, v_dir.path()).await;
    let v_x = connect_authed(v_config.port(), ClientOpts::id("X")).await;
    let v_u1 = v_x.request("open", json!({ "account": "A", "unit": "u1", "req": { "p1": 0, "p2": 0 } })).await.unwrap()
        ["ms"]
        .clone();
    v_x.close().await;
    v_relay.kill("KILL");

    // another process grabs socket2's port while the relay is down
    let _v_squatter = std::net::UdpSocket::bind((HOST, port_of(&v_u1, "socket2"))).unwrap();

    let v_relay = spawn_relay(&v_config, v_dir.path()).await;
    assert!(v_relay.out().contains("restored 1 lease(s), 1 moved"), "{}", v_relay.out());

    let v_x = connect_authed(v_config.port(), ClientOpts::id("X")).await;
    assert!(
        wait_for(|| async { v_x.pushes().iter().any(|m| m["mt"] == "changed") }, 2000).await,
        "changed pushed after re-auth"
    );
    let v_changed = v_x.pushes().into_iter().find(|m| m["mt"] == "changed").unwrap()["ms"].clone();
    assert_eq!(v_changed["account"], "A");
    assert_eq!(v_changed["unit"], "u1");
    assert_eq!(v_changed["owner"], "X");
    assert_eq!(v_changed["socket1"]["port"], v_u1["socket1"]["port"], "socket1 kept its port");
    assert_ne!(v_changed["socket2"]["port"], v_u1["socket2"]["port"]);
    let v_range = v_config.cfg["udp_port_range"].as_array().unwrap();
    let v_new = v_changed["socket2"]["port"].as_u64().unwrap();
    assert!(v_new >= v_range[0].as_u64().unwrap() && v_new <= v_range[1].as_u64().unwrap());

    let v_row = &list(&v_x).await[0];
    assert_eq!(v_row["socket2"]["port"], v_changed["socket2"]["port"]);
    // the new port was saved
    assert_eq!(v_config.leases()[0]["p2"], v_changed["socket2"]["port"]);
    v_x.close().await;
}

#[tokio::test]
async fn restart_a_lease_whose_owner_never_comes_back_closes_after_owner_grace_s() {
    let v_clock = FakeClock::new();
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    let v_cfg = engine_config(json!({ "udp_port_range": port_block(10), "owner_grace_s": 120 }));
    let v_spawn = SPAWN_LOCK.lock().await;
    let fn_deps = || EngineDeps {
        now: Some(v_clock.clock()),
        state_store: Some(StateStore::new(&v_file, None)),
        ..Default::default()
    };
    let v_first = RelayPairs::new(&v_cfg, fn_deps()).unwrap();
    v_first.open(OpenParams::new("A", "u1").owner("X")).await;
    v_first.shutdown().await;
    let fn_count = || {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&v_file).unwrap()).unwrap();
        v["leases"].as_array().unwrap().len()
    };
    assert_eq!(fn_count(), 1, "shutdown keeps the leases");

    let v_second = RelayPairs::new(&v_cfg, fn_deps()).unwrap();
    let v_closed = Arc::new(Mutex::new(Vec::new()));
    let v_c = v_closed.clone();
    v_second.on(move |e| {
        if let PairEvent::Closed { reason, .. } = e {
            v_c.lock().unwrap().push(reason.clone());
        }
    });
    let v_res = v_second.restore().await;
    assert_eq!((v_res.restored, v_res.moved, v_res.dropped), (1, 0, 0));
    drop(v_spawn);
    assert!(v_second.is_owner_lost("X").await, "awaiting its owner");
    v_clock.advance(60 * 1000);
    v_second.reap().await;
    v_clock.advance(61 * 1000);
    v_second.reap().await;
    assert_eq!(*v_closed.lock().unwrap(), ["owner_lost"]);
    assert_eq!(fn_count(), 0);
    v_second.shutdown().await;
}

#[test]
fn a_missing_or_broken_state_file_loads_as_empty() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    assert!(StateStore::new(&v_file, None).load().is_empty());
    std::fs::write(&v_file, "{ torn").unwrap();
    assert!(StateStore::new(&v_file, None).load().is_empty());
    std::fs::write(&v_file, "{\"v\":1}").unwrap();
    assert!(StateStore::new(&v_file, None).load().is_empty());
}

const STRESS_ENV: &str = "DE_UDP_STRESS_FILE";

/// Child side of the crash test: saves ~1 MB states as fast as it can,
/// numbering each one, until it is killed.
#[test]
#[ignore]
fn stress_writer_child() {
    let Ok(v_file) = std::env::var(STRESS_ENV) else { return };
    let v_store = StateStore::new(v_file, None);
    let v_pad = "x".repeat(1024);
    for n in 1..=u64::MAX {
        let v_leases: Vec<Value> =
            (0..1000).map(|i| json!({ "account": "A", "unit": format!("u{}", i), "n": n, "pad": v_pad })).collect();
        v_store.save(&v_leases).unwrap();
        use std::io::Write;
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "W{}", n);
        let _ = o.flush();
    }
}

#[test]
fn a_crash_in_the_middle_of_writes_leaves_a_complete_readable_previous_state_file() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    for _ in 0..6 {
        let v_spawn = SPAWN_LOCK.blocking_lock();
        let mut v_child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "stress_writer_child", "--ignored", "--nocapture", "--test-threads=1"])
            .env(STRESS_ENV, &v_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        drop(v_spawn);
        let v_out = Arc::new(Mutex::new(String::new()));
        let o = v_out.clone();
        let v_stdout = v_child.stdout.take().unwrap();
        let v_reader = std::thread::spawn(move || {
            for l in BufReader::new(v_stdout).lines().map_while(Result::ok) {
                o.lock().unwrap().push_str(&format!("{}\n", l));
            }
        });
        // let it complete at least one write, then kill it at a random
        // point mid-loop. The first 1 MB save is fast on an idle box but
        // a full cargo run can starve the child for >10s; fail loudly
        // instead of asserting on a file that has no write at all.
        let v_end = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !v_out.lock().unwrap().contains("W1\n") && std::time::Instant::now() < v_end {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(
            v_out.lock().unwrap().contains("W1\n"),
            "the stress child finished no write in 60s:\n{}",
            v_out.lock().unwrap()
        );
        std::thread::sleep(std::time::Duration::from_millis(5 + rand::thread_rng().gen_range(0..40)));
        v_child.kill().unwrap();
        v_child.wait().unwrap();
        v_reader.join().unwrap();

        let v_obj: Value = serde_json::from_str(&std::fs::read_to_string(&v_file).unwrap()).expect("never a torn file");
        let v_leases = v_obj["leases"].as_array().unwrap();
        assert_eq!(v_leases.len(), 1000);
        let v_n = v_leases[0]["n"].as_u64().unwrap();
        assert!(v_leases.iter().all(|l| l["n"] == v_n), "one consistent version");
        let v_last_done = v_out
            .lock()
            .unwrap()
            .lines()
            .filter_map(|l| l.strip_prefix('W').and_then(|n| n.parse::<u64>().ok()))
            .next_back()
            .unwrap_or(0);
        assert!(
            v_n >= v_last_done && v_n <= v_last_done + 1,
            "file holds write {}, last confirmed {}",
            v_n,
            v_last_done
        );
        assert_eq!(StateStore::new(&v_file, None).load().len(), 1000);
    }
}

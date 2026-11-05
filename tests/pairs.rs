//! Pair engine: allocation, forwarding, block/recreate, reaper, rate limits,
//! policy hooks, close/shutdown.

mod common;

use common::*;
use droneengage_udp_proxy::relay_pairs::{
    EngineDeps, HookFactory, HookInfo, OpenParams, PairEvent, PairPolicy, PolicyCtx, RelayPairs, Verdict,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

fn a(p: &str) -> Value {
    json!(p)
}

/// Collects engine events.
fn record(p_pairs: &RelayPairs) -> Arc<Mutex<Vec<PairEvent>>> {
    let v_events = Arc::new(Mutex::new(Vec::new()));
    let v = v_events.clone();
    p_pairs.on(move |e| v.lock().unwrap().push(e.clone()));
    v_events
}

fn closed_json(p_events: &Arc<Mutex<Vec<PairEvent>>>) -> Vec<Value> {
    p_events.lock().unwrap().iter().filter(|e| matches!(e, PairEvent::Closed { .. })).map(|e| e.to_json()).collect()
}

/// Wires drone <-> socket1 and gcs <-> socket2 so both peers are learned.
async fn learn_peers(p_pairs: &RelayPairs, p_reply: &Value, p_drone: &Udp, p_gcs: &Udp) {
    p_gcs.send(port_of(p_reply, "socket2"), "hello-from-gcs").await;
    let v_pair_id = p_reply["pair_id"].clone();
    wait_for(
        || async {
            p_pairs.list(None).await.iter().any(|r| r["pair_id"] == v_pair_id && !r["socket2"]["peer"].is_null())
        },
        2000,
    )
    .await;
    p_drone.send(port_of(p_reply, "socket1"), "hello-from-drone").await;
    assert!(p_gcs.got("hello-from-drone", 2000).await);
}

#[tokio::test]
async fn same_unit_name_under_two_accounts_gets_two_different_in_range_pairs() {
    let (v_engine, v_cfg) = make_engine(json!({}), EngineDeps::default());
    let (v_lo, v_hi) = range(&v_cfg);
    let v_a = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_b = v_engine.open(OpenParams::new("B", "u1").owner("S1")).await;
    assert_eq!(v_a["en"], true);
    assert_eq!(v_b["en"], true);
    assert_ne!(v_a["pair_id"], v_b["pair_id"]);
    let v_ports =
        [port_of(&v_a, "socket1"), port_of(&v_a, "socket2"), port_of(&v_b, "socket1"), port_of(&v_b, "socket2")];
    assert_eq!(v_ports.iter().collect::<HashSet<_>>().len(), 4);
    for p in v_ports {
        assert!(p >= v_lo && p <= v_hi, "port {} in range", p);
    }
    assert_eq!(v_a["socket1"]["address"], HOST);
    assert_eq!(v_engine.list(None).await.len(), 2);
    assert_eq!(v_engine.list(Some(&a("A"))).await.len(), 1);
    assert_eq!(v_engine.list(Some(&a("A"))).await[0]["owner"], "S1");
    v_engine.shutdown().await;
}

#[tokio::test]
async fn requested_ports_out_of_range_replaced_in_range_honoured_reuse_and_re_port() {
    let (v_engine, v_cfg) = make_engine(json!({}), EngineDeps::default());
    let (v_lo, v_hi) = range(&v_cfg);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1").ports(v_lo + 5, 14550)).await;
    assert_eq!(v_r["en"], true);
    assert_eq!(port_of(&v_r, "socket1"), v_lo + 5);
    let v_p2 = port_of(&v_r, "socket2");
    assert!(v_p2 >= v_lo && v_p2 <= v_hi);

    // same request again (out-of-range p2 counts as "any"): same pair
    let v_again = v_engine.open(OpenParams::new("A", "u1").owner("S2").ports(v_lo + 5, 14550)).await;
    assert_eq!(v_again["pair_id"], v_r["pair_id"]);
    assert_eq!(port_of(&v_again, "socket2"), v_p2);
    assert_eq!(v_engine.list(None).await[0]["owner"], "S2");

    // different in-range port: pair replaced
    let v_moved = v_engine.open(OpenParams::new("A", "u1").owner("S2").ports(v_lo + 7, 0)).await;
    assert_eq!(v_moved["en"], true);
    assert_eq!(port_of(&v_moved, "socket1"), v_lo + 7);
    assert_ne!(v_moved["pair_id"], v_r["pair_id"]);
    assert_eq!(v_engine.stats().await["pairs"], 1);
    assert!(can_bind(v_lo + 5), "old port released");
    v_engine.shutdown().await;
}

#[tokio::test]
async fn fixed_ports_are_ignored_when_allow_fixed_port_is_off() {
    let (v_engine, v_cfg) = make_engine(json!({ "allow_fixed_port": false }), EngineDeps::default());
    let (v_lo, _) = range(&v_cfg);
    // the request is ignored, so socket1 is the random pick — it may still
    // land on the requested port by chance. Close and reopen: an honoured
    // request would take that port every single time.
    let mut v_hits = 0;
    for _ in 0..6 {
        let v_r = v_engine.open(OpenParams::new("A", "u1").ports(v_lo + 9, 0)).await;
        assert_eq!(v_r["en"], true);
        if port_of(&v_r, "socket1") == v_lo + 9 {
            v_hits += 1;
        }
        v_engine.close(&a("A"), &a("u1"), None).await;
    }
    assert!(v_hits < 6, "the requested port was taken every time — allow_fixed_port is off");
    v_engine.shutdown().await;
}

#[tokio::test]
async fn a_port_held_by_another_process_is_skipped() {
    let (v_engine, v_cfg) = make_engine(json!({ "udp_port_range": port_block(3) }), EngineDeps::default());
    let (v_lo, v_hi) = range(&v_cfg);
    let _v_squatter = std::net::UdpSocket::bind((HOST, v_lo)).unwrap();
    let v_r = v_engine.open(OpenParams::new("A", "u1").ports(v_lo, 0)).await;
    assert_eq!(v_r["en"], true);
    let (v_p1, v_p2) = (port_of(&v_r, "socket1"), port_of(&v_r, "socket2"));
    assert_ne!(v_p1, v_p2);
    for v_port in [v_p1, v_p2] {
        assert_ne!(v_port, v_lo, "bound the squatted port");
        assert!(v_port > v_lo && v_port <= v_hi, "port {} in range", v_port);
    }
    v_engine.shutdown().await;
}

#[tokio::test]
async fn forwards_socket1_to_socket2_peer_and_back() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    let v_drone = Udp::local().await;
    let v_gcs = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;

    v_gcs.send(port_of(&v_r, "socket2"), "cmd-from-gcs").await;
    assert!(v_drone.got("cmd-from-gcs", 2000).await);

    let v_row = &v_engine.list(None).await[0];
    assert!(v_row["rx"]["pkts"].as_u64().unwrap() >= 3);
    assert!(v_row["tx"]["pkts"].as_u64().unwrap() >= 2);
    assert_eq!(v_row["socket1"]["peer"]["port"], v_drone.port());
    assert_eq!(v_row["socket2"]["peer"]["port"], v_gcs.port());
    // the first GCS datagram had no drone peer yet: dropped silently
    assert_eq!(rejected(&v_engine, "no_peer").await, 1);
    v_engine.shutdown().await;
}

#[tokio::test]
async fn exhausted_range_returns_no_ports_and_leaks_no_socket() {
    let (v_engine, v_cfg) = make_engine(json!({ "udp_port_range": port_block(3) }), EngineDeps::default());
    let (v_lo, v_hi) = range(&v_cfg);
    let v_a = v_engine.open(OpenParams::new("A", "u1")).await;
    assert_eq!(v_a["en"], true);
    let v_b = v_engine.open(OpenParams::new("B", "u1")).await;
    assert_eq!(v_b, json!({ "en": false, "error": "no_ports" }));
    assert_eq!(v_engine.stats().await["pairs"], 1);
    assert_eq!(v_engine.stats().await["ports_free"], 1);
    // the one port socket1 of B grabbed must have been released
    let v_free = [v_lo, v_lo + 1, v_hi]
        .into_iter()
        .find(|p| *p != port_of(&v_a, "socket1") && *p != port_of(&v_a, "socket2"))
        .unwrap();
    assert!(can_bind(v_free), "port {} not leaked", v_free);
    v_engine.shutdown().await;
}

#[tokio::test]
async fn blocked_pair_drops_both_ways_recreate_keeps_ports_and_block() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    let v_drone = Udp::local().await;
    let v_gcs = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    let (v_s1, v_s2) = (port_of(&v_r, "socket1"), port_of(&v_r, "socket2"));
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;
    assert_eq!(v_engine.block(&a("A"), &a("u1"), true).await, json!({ "applied": true }));
    assert_eq!(v_engine.block(&a("A"), &a("nope"), true).await, json!({ "applied": false }));

    v_drone.send(v_s1, "blocked-up").await;
    v_gcs.send(v_s2, "blocked-down").await;
    assert!(wait_for(|| async { rejected(&v_engine, "blocked").await == 2 }, 2000).await);
    sleep_ms(50).await;
    assert!(!v_gcs.has("blocked-up"));
    assert!(!v_drone.has("blocked-down"));

    let v_rec = v_engine.recreate(&a("A"), &a("u1")).await;
    assert_eq!(v_rec, json!({ "en": true, "ready": true }));
    let v_row = &v_engine.list(None).await[0];
    assert_eq!(v_row["socket1"]["port"], v_s1);
    assert_eq!(v_row["socket2"]["port"], v_s2);
    assert_eq!(v_row["blocked"], true);
    assert_eq!(v_row["ready"], true);

    v_gcs.send(v_s2, "blocked-down-2").await;
    v_drone.send(v_s1, "blocked-up-2").await;
    assert!(wait_for(|| async { rejected(&v_engine, "blocked").await == 4 }, 2000).await);
    sleep_ms(50).await;
    assert!(!v_gcs.has("blocked-up-2"));
    assert!(!v_drone.has("blocked-down-2"));

    // unblock: traffic flows again
    v_engine.block(&a("A"), &a("u1"), false).await;
    v_drone.send(v_s1, "free-up").await;
    assert!(v_gcs.got("free-up", 2000).await);
    v_engine.shutdown().await;
}

#[tokio::test]
async fn idle_pair_of_an_offline_unit_closes_with_reason_idle_online_one_is_kept() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(json!({}), EngineDeps { now: Some(v_clock.clock()), ..Default::default() });
    let v_events = record(&v_engine);
    v_engine.open(OpenParams::new("A", "off").owner("S1")).await;
    v_engine.open(OpenParams::new("A", "on").owner("S1")).await;
    v_engine.mark_offline(&a("A"), &a("off")).await;

    // tick the reaper every interval up to just past idle_timeout_s
    for _ in 0..5 {
        v_clock.advance(60 * 1000);
        v_engine.reap().await;
    }
    assert!(closed_json(&v_events).is_empty(), "not yet past idle_timeout_s");
    v_clock.advance(60 * 1000);
    v_engine.reap().await;

    assert_eq!(closed_json(&v_events), [json!({ "account": "A", "unit": "off", "owner": "S1", "reason": "idle" })]);
    let v_units: Vec<Value> = v_engine.list(None).await.iter().map(|r| r["unit"].clone()).collect();
    assert_eq!(v_units, [json!("on")]);
    v_engine.shutdown().await;
}

#[tokio::test]
async fn reaper_gap_above_3x_interval_recreates_every_pair() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(json!({}), EngineDeps { now: Some(v_clock.clock()), ..Default::default() });
    let v_events = record(&v_engine);
    let v_a = v_engine.open(OpenParams::new("A", "u1")).await;
    v_engine.open(OpenParams::new("B", "u2")).await;

    // a normal tick does nothing
    v_clock.advance(60 * 1000);
    v_engine.reap().await;
    assert!(v_events.lock().unwrap().is_empty());

    // host suspended for 4 intervals
    v_clock.advance(4 * 60 * 1000);
    v_engine.reap().await;
    let v_recreated: Vec<PairEvent> = v_events.lock().unwrap().clone();
    assert_eq!(v_recreated.len(), 2);
    for e in &v_recreated {
        assert!(matches!(e, PairEvent::Recreated { reason, ready: true, .. } if reason == "suspend"), "{:?}", e);
    }
    let v_row = &v_engine.list(Some(&a("A"))).await[0];
    assert_eq!(v_row["socket1"]["port"], v_a["socket1"]["port"]);
    assert_eq!(v_row["ready"], true);
    v_engine.shutdown().await;
}

#[tokio::test]
async fn not_ready_pair_whose_port_was_taken_closes_with_recreate_failed() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(json!({}), EngineDeps { now: Some(v_clock.clock()), ..Default::default() });
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    // simulate a socket dying underneath us and its port being stolen
    assert!(v_engine.break_socket(&a("A"), &a("u1"), 1).await);
    let _v_squatter = std::net::UdpSocket::bind((HOST, port_of(&v_r, "socket1"))).unwrap();

    v_clock.advance(60 * 1000);
    v_engine.reap().await;
    assert_eq!(
        closed_json(&v_events),
        [json!({ "account": "A", "unit": "u1", "owner": "S1", "reason": "recreate_failed" })]
    );
    assert_eq!(v_engine.stats().await["pairs"], 0);
    assert!(can_bind(port_of(&v_r, "socket2")), "socket2 port released");
    v_engine.shutdown().await;
}

#[tokio::test]
async fn rate_limit_drops_above_max_pps_per_socket_and_counts_it() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "max_pps_per_socket": 5 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_drone = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    for i in 0..20 {
        v_drone.send(port_of(&v_r, "socket1"), format!("pkt{}", i)).await;
    }
    let fn_rx = || async { v_engine.list(None).await[0]["socket1"]["rx"]["pkts"].as_u64().unwrap() };
    assert!(
        wait_for(|| async { fn_rx().await + rejected(&v_engine, "rate_limit").await == 20 }, 2000).await,
        "all 20 datagrams seen"
    );
    assert_eq!(fn_rx().await, 5);
    assert_eq!(rejected(&v_engine, "rate_limit").await, 15);
    assert_eq!(v_engine.list(None).await[0]["socket1"]["dropped"]["rate_limit"], 15);

    // next 1 s window lets traffic through again
    v_clock.advance(1000);
    v_drone.send(port_of(&v_r, "socket1"), "later").await;
    assert!(wait_for(|| async { fn_rx().await == 6 }, 2000).await);
    v_engine.shutdown().await;
}

#[tokio::test]
async fn rate_limit_on_bytes_per_second() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "max_bps_per_socket": 100 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_drone = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    for _ in 0..5 {
        v_drone.send(port_of(&v_r, "socket1"), "x".repeat(40)).await;
    }
    let fn_rx = || async { v_engine.list(None).await[0]["socket1"]["rx"]["pkts"].as_u64().unwrap() };
    assert!(wait_for(|| async { fn_rx().await + rejected(&v_engine, "rate_limit").await == 5 }, 2000).await);
    assert_eq!(fn_rx().await, 2);
    assert_eq!(rejected(&v_engine, "rate_limit").await, 3);
    v_engine.shutdown().await;
}

struct TestPolicy {
    m_seen: Arc<Mutex<Vec<(u8, String)>>>,
    m_cap: Value,
}

impl PairPolicy for TestPolicy {
    fn hook(&mut self, p_side: u8, p_from: SocketAddr, p_buf: &[u8], p_ctx: &mut PolicyCtx) -> Verdict {
        let v_text = String::from_utf8_lossy(p_buf).into_owned();
        self.m_seen.lock().unwrap().push((p_side, v_text.clone()));
        if v_text == "evil" {
            return Verdict::drop("drop");
        }
        p_ctx.set_peer(p_side, Some(p_from));
        Verdict::Forward
    }

    fn reply(&self) -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        m.insert("cap".into(), self.m_cap.clone());
        m.insert("policy".into(), json!("test"));
        m
    }
}

#[tokio::test]
async fn policy_hook_can_drop_and_add_fields_to_the_open_reply() {
    let v_seen = Arc::new(Mutex::new(Vec::new()));
    let v_seen2 = v_seen.clone();
    let v_factory: HookFactory = Arc::new(move |_info: &HookInfo, p_opts: &Value| {
        Box::new(TestPolicy { m_seen: v_seen2.clone(), m_cap: p_opts["cap"].clone() }) as Box<dyn PairPolicy>
    });
    let (v_engine, _) = make_engine(json!({}), EngineDeps { hook_factory: Some(v_factory), ..Default::default() });
    let v_drone = Udp::local().await;
    let v_gcs = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1").opts(json!({ "cap": 7 }))).await;
    assert_eq!(v_r["en"], true);
    assert_eq!(v_r["cap"], 7);
    assert_eq!(v_r["policy"], "test");
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;
    v_drone.send(port_of(&v_r, "socket1"), "evil").await;
    assert!(wait_for(|| async { rejected(&v_engine, "policy").await == 1 }, 2000).await);
    assert!(!v_gcs.has("evil"));
    assert_eq!(v_seen.lock().unwrap()[0], (2, "hello-from-gcs".to_string()));
    v_engine.shutdown().await;
}

#[tokio::test]
async fn close_emits_admin_close_and_frees_the_ports_shutdown_closes_everything() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_r2 = v_engine.open(OpenParams::new("A", "u2").owner("S1")).await;
    assert_eq!(v_engine.close(&a("A"), &a("u1"), None).await, json!({ "en": false }));
    assert_eq!(
        closed_json(&v_events),
        [json!({ "account": "A", "unit": "u1", "owner": "S1", "reason": "admin_close" })]
    );
    assert!(can_bind(port_of(&v_r, "socket1")));
    assert!(can_bind(port_of(&v_r, "socket2")));
    assert!(v_engine.reaper_running().await);

    v_engine.shutdown().await;
    assert_eq!(v_engine.stats().await["pairs"], 0);
    assert!(can_bind(port_of(&v_r2, "socket1")));
    assert!(!v_engine.reaper_running().await);
    assert_eq!(v_engine.open(OpenParams::new("A", "u3")).await, json!({ "en": false, "error": "shutdown" }));
}

#[tokio::test]
async fn reaper_stops_when_no_pairs_are_left_and_restarts_on_open() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    v_engine.open(OpenParams::new("A", "u1")).await;
    assert!(v_engine.reaper_running().await);
    v_engine.close(&a("A"), &a("u1"), None).await;
    v_engine.reap().await;
    assert!(!v_engine.reaper_running().await);
    v_engine.open(OpenParams::new("A", "u1")).await;
    assert!(v_engine.reaper_running().await);
    v_engine.shutdown().await;
}

#[tokio::test]
async fn open_validates_account_and_unit_and_numeric_names_work() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    assert_eq!(v_engine.open(OpenParams::new("", "u1")).await, json!({ "en": false, "error": "bad_request" }));
    assert_eq!(v_engine.open(OpenParams::new("A", Value::Null)).await, json!({ "en": false, "error": "bad_request" }));
    let v_r = v_engine.open(OpenParams::new(7, 12)).await;
    assert_eq!(v_r["en"], true);
    // 12 and 12.0 are the same unit, like in JavaScript
    let v_again = v_engine.open(OpenParams::new(7, 12.0)).await;
    assert_eq!(v_again["pair_id"], v_r["pair_id"]);
    assert_eq!(v_engine.list(Some(&json!(7))).await.len(), 1);
    v_engine.shutdown().await;
}

#[test]
fn invalid_port_range_is_refused() {
    let v_cfg = engine_config(json!({ "udp_port_range": [5, 2] }));
    let e = RelayPairs::new(&v_cfg, EngineDeps::default()).err().unwrap();
    assert!(e.contains("invalid udp_port_range"), "{}", e);
}

#[tokio::test]
async fn datagrams_racing_recreate_never_forward_through_a_stale_peer() {
    let (v_engine, _) = make_engine(json!({ "gcs_peer_policy": "tofu" }), EngineDeps::default());
    let v_drone = Udp::local().await;
    let v_gcs = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    let (v_s1, v_s2) = (port_of(&v_r, "socket1"), port_of(&v_r, "socket2"));
    v_gcs.send(v_s2, "pin-me").await;
    v_drone.send(v_s1, "up").await;
    assert!(v_gcs.got("up", 2000).await);

    // recreate forgets the forwarding peers (but keeps the ports and the
    // policy's tofu pin): a drone datagram that arrives right after has no
    // GCS peer to go to — it must not reach the old gcs socket
    let v_rec = v_engine.recreate(&a("A"), &a("u1")).await;
    assert_eq!(v_rec, json!({ "en": true, "ready": true }));
    assert_eq!(v_engine.list(None).await[0]["socket1"]["port"], v_s1);
    v_drone.send(v_s1, "post-recreate").await;
    assert!(wait_for(|| async { rejected(&v_engine, "no_peer").await >= 1 }, 2000).await);
    sleep_ms(50).await;
    assert!(!v_gcs.has("post-recreate"), "forwarded through a stale peer");

    // the pinned source still owns the pin (unchanged security behaviour):
    // its datagram re-learns the peer and reaches the drone, while another
    // source is gcs_unpinned
    v_gcs.send(v_s2, "gcs-again").await;
    assert!(v_drone.got("gcs-again", 2000).await);
    // a different IP is unpinned (a source on the pinned IP's other port
    // would legitimately take the lock instead)
    let v_gcs2 = Udp::bind("127.0.0.2").await;
    v_gcs2.send(v_s2, "not-the-pin").await;
    assert!(wait_for(|| async { rejected(&v_engine, "gcs_unpinned").await >= 1 }, 2000).await);
    assert!(!v_drone.has("not-the-pin"), "unpinned source forwarded to the drone");
    v_engine.shutdown().await;
}

#[tokio::test]
async fn datagrams_after_close_are_never_forwarded() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    let v_drone = Udp::local().await;
    let v_gcs = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    let (v_s1, _) = (port_of(&v_r, "socket1"), port_of(&v_r, "socket2"));
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;
    v_engine.close(&a("A"), &a("u1"), None).await;
    v_drone.send(v_s1, "post-close").await;
    sleep_ms(100).await;
    assert!(!v_gcs.has("post-close"));
    v_engine.shutdown().await;
}

#[tokio::test]
async fn a_datagram_pin_change_reaches_the_state_file_off_the_data_path() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu" }),
        EngineDeps { state_store: Some(droneengage_udp_proxy::state_store::StateStore::new(&v_file, None)), ..Default::default() },
    );
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    // a socket2 datagram makes the TOFU pin — a change made on the data path
    let v_gcs = Udp::local().await;
    v_gcs.send(port_of(&v_r, "socket2"), "pin-me").await;
    assert!(
        wait_for(
            || async {
                droneengage_udp_proxy::state_store::StateStore::new(&v_file, None)
                    .load()
                    .iter()
                    .any(|l| !l["policy"]["gcs_pin"].is_null())
            },
            3000,
        )
        .await,
        "pin flushed to the state file"
    );
    v_engine.shutdown().await;
}

#[tokio::test]
async fn rejected_counters_survive_closing_the_pair() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    let v_drone = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    v_drone.send(port_of(&v_r, "socket1"), "nobody-listens").await;
    assert!(wait_for(|| async { rejected(&v_engine, "no_peer").await == 1 }, 2000).await);
    v_engine.close(&a("A"), &a("u1"), None).await;
    assert_eq!(rejected(&v_engine, "no_peer").await, 1, "stats went backwards when the pair closed");
    v_engine.shutdown().await;
}

#[tokio::test]
async fn a_flush_pending_at_shutdown_does_not_wipe_the_state_file() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu" }),
        EngineDeps { state_store: Some(droneengage_udp_proxy::state_store::StateStore::new(&v_file, None)), ..Default::default() },
    );
    let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
    // the pin raises the debounced flush; shutdown runs before its delay ends
    let v_gcs = Udp::local().await;
    v_gcs.send(port_of(&v_r, "socket2"), "pin-me").await;
    assert!(wait_for(|| async { !v_engine.list(None).await[0]["socket2"]["peer"].is_null() }, 2000).await);
    v_engine.shutdown().await;
    sleep_ms(150).await;
    let v_leases = droneengage_udp_proxy::state_store::StateStore::new(&v_file, None).load();
    assert_eq!(v_leases.len(), 1, "the lease must still be there for the next start");
    assert!(!v_leases[0]["policy"]["gcs_pin"].is_null(), "the pin must have reached the file");
}

#[tokio::test]
async fn a_second_shutdown_keeps_the_saved_leases() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    let (v_engine, _) = make_engine(
        json!({}),
        EngineDeps { state_store: Some(droneengage_udp_proxy::state_store::StateStore::new(&v_file, None)), ..Default::default() },
    );
    v_engine.open(OpenParams::new("A", "u1")).await;
    v_engine.shutdown().await;
    v_engine.shutdown().await;
    assert_eq!(droneengage_udp_proxy::state_store::StateStore::new(&v_file, None).load().len(), 1);
}

#[tokio::test]
async fn a_restore_after_shutdown_restores_nothing() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    let fn_deps = || EngineDeps {
        state_store: Some(droneengage_udp_proxy::state_store::StateStore::new(&v_file, None)),
        ..Default::default()
    };
    let (v_first, _) = make_engine(json!({}), fn_deps());
    v_first.open(OpenParams::new("A", "u1")).await;
    v_first.shutdown().await;
    assert_eq!(droneengage_udp_proxy::state_store::StateStore::new(&v_file, None).load().len(), 1);

    // shutdown ran before restore: a restored pair would never be saved or closed
    let (v_second, _) = make_engine(json!({}), fn_deps());
    v_second.shutdown().await;
    let v_res = v_second.restore().await;
    assert_eq!((v_res.restored, v_res.moved, v_res.dropped), (0, 0, 0));
    assert!(v_second.list(None).await.is_empty());
}

/// Not a race: the spawned open only runs once shutdown has started (or
/// finished), so the first shutdown check in open() refuses it. The queued
/// open against a live shutdown is the unit test in src/relay_pairs.rs.
#[tokio::test]
async fn an_open_started_after_shutdown_began_is_refused() {
    let (v_engine, _) = make_engine(json!({}), EngineDeps::default());
    let v_open = tokio::spawn({
        let v_engine = v_engine.clone();
        async move { v_engine.open(OpenParams::new("A", "u1")).await }
    });
    v_engine.shutdown().await;
    let v_reply = v_open.await.unwrap();
    assert_eq!(v_reply, json!({ "en": false, "error": "shutdown" }));
    assert!(v_engine.list(None).await.is_empty(), "no pair may survive shutdown");
}

// ----------------------------------------------------------------------
// GL-0105: TOFU idle release — 127.0.0.1 is the pin, 127.0.0.2 the stranger
// ----------------------------------------------------------------------

/// Collects gcs_switched events as json.
fn switched_json(p_events: &Arc<Mutex<Vec<PairEvent>>>) -> Vec<Value> {
    p_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, PairEvent::GcsSwitched { .. }))
        .map(|e| e.to_json())
        .collect()
}

/// A different IP inside gcs_idle_release_s of the last GCS datagram is
/// still gcs_unpinned and moves nothing.
#[tokio::test]
async fn tofu_a_stranger_is_dropped_while_the_pinned_gcs_was_heard_inside_gcs_idle_release_s() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu", "gcs_idle_release_s": 30, "gcs_request_timeout_s": 60 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(v_s2, "pin").await;
    assert!(wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await);

    v_clock.advance(29_000);
    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(v_s2, "stranger").await;
    assert!(wait_for(|| async { rejected(&v_engine, "gcs_unpinned").await == 1 }, 2000).await);
    assert_eq!(row(&v_engine, "u1").await["pinned"]["gcs"]["port"], v_gcs.port(), "pin kept inside the window");
    // the pin's own first_come push (SL-0187) is the only switch event -
    // the stranger moved nothing
    let v_sw = switched_json(&v_events);
    assert_eq!(v_sw.len(), 1, "no switch inside the window");
    assert_eq!(v_sw[0]["reason"], "first_come");

    // a datagram from the pin itself refreshes the window
    v_gcs.send(v_s2, "still-here").await;
    assert!(wait_for(|| async { row(&v_engine, "u1").await["socket2"]["rx"]["pkts"] == 2 }, 2000).await);
    v_clock.advance(29_000);
    v_stranger.send(v_s2, "stranger-again").await;
    assert!(wait_for(|| async { rejected(&v_engine, "gcs_unpinned").await == 2 }, 2000).await);
    assert_eq!(row(&v_engine, "u1").await["pinned"]["gcs"]["port"], v_gcs.port(), "the refresh held the lock");
    v_engine.shutdown().await;
}

/// After gcs_idle_release_s of GCS silence the next source takes the lock
/// (reason idle); drone-side traffic meanwhile does not count as GCS
/// activity and cannot keep the pin fresh.
#[tokio::test]
async fn tofu_after_gcs_idle_release_s_a_new_source_takes_the_lock_while_the_drone_keeps_sending() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu", "gcs_idle_release_s": 30 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let (v_s1, v_s2) = (port_of(&v_r, "socket1"), port_of(&v_r, "socket2"));
    let v_gcs = Udp::bind("127.0.0.1").await;
    let v_drone = Udp::local().await;
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;

    // the drone keeps talking the whole time; only the GCS is silent
    v_clock.advance(15_000);
    v_drone.send(v_s1, "telemetry-1").await;
    v_clock.advance(16_000);
    v_drone.send(v_s1, "telemetry-2").await;
    assert!(v_gcs.got("telemetry-2", 2000).await);

    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(v_s2, "takeover").await;
    assert!(v_drone.got("takeover", 2000).await, "the new source forwards to the drone");
    assert_eq!(
        switched_json(&v_events),
        [json!({
            "account": "A",
            "unit": "u1",
            "owner": "S1",
            "from_ip": "127.0.0.1",
            "from_port": v_gcs.port(),
            "reason": "first_come"
        }),
        json!({
            "account": "A",
            "unit": "u1",
            "owner": "S1",
            "from_ip": "127.0.0.2",
            "from_port": v_stranger.port(),
            "reason": "idle"
        })]
    );
    // telemetry now goes to the new source only
    v_drone.send(v_s1, "telemetry-3").await;
    assert!(v_stranger.got("telemetry-3", 2000).await);
    sleep_ms(50).await;
    assert!(!v_gcs.has("telemetry-3"), "the old pin lost the telemetry");
    v_engine.shutdown().await;
}

/// The same-IP return does not wait for the idle window: a fresh source on
/// the pinned IP moves the lock at once, even right after the pin was heard.
#[tokio::test]
async fn tofu_a_same_ip_return_moves_the_lock_immediately_with_reason_same_ip() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu", "gcs_idle_release_s": 30 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(v_s2, "pin").await;
    assert!(wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await);

    v_clock.advance(1_000); // far inside the idle window
    let v_returned = Udp::bind("127.0.0.1").await;
    v_returned.send(v_s2, "qgc-restarted").await;
    assert!(
        wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["port"] == v_returned.port() }, 2000).await,
        "same IP on a new port takes the lock at once"
    );
    assert_eq!(
        switched_json(&v_events),
        [json!({
            "account": "A",
            "unit": "u1",
            "owner": "S1",
            "from_ip": "127.0.0.1",
            "from_port": v_gcs.port(),
            "reason": "first_come"
        }),
        json!({
            "account": "A",
            "unit": "u1",
            "owner": "S1",
            "from_ip": "127.0.0.1",
            "from_port": v_returned.port(),
            "reason": "same_ip"
        })]
    );
    v_engine.shutdown().await;
}

/// A restart keeps the pin but starts the idle clock fresh: a stranger that
/// arrives right after the restore is still gcs_unpinned, and can take the
/// lock only once gcs_idle_release_s of silence has passed.
#[tokio::test]
async fn tofu_a_restored_pin_drops_a_stranger_until_gcs_idle_release_s_has_passed() {
    let v_clock = FakeClock::new();
    let v_dir = tempfile::tempdir().unwrap();
    let v_file = v_dir.path().join("leases.json");
    let v_cfg = engine_config(json!({ "gcs_peer_policy": "tofu", "gcs_idle_release_s": 30 }));
    let fn_deps = || EngineDeps {
        now: Some(v_clock.clock()),
        state_store: Some(droneengage_udp_proxy::state_store::StateStore::new(&v_file, None)),
        ..Default::default()
    };
    let v_first = RelayPairs::new(&v_cfg, fn_deps()).unwrap();
    let v_r = v_first.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(v_s2, "pin").await;
    assert!(wait_for(|| async { row(&v_first, "u1").await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await);
    v_clock.advance(60_000); // well past the idle window before the restart
    v_first.shutdown().await;

    let v_second = RelayPairs::new(&v_cfg, fn_deps()).unwrap();
    let v_events = record(&v_second);
    let v_res = v_second.restore().await;
    assert_eq!(v_res.restored, 1);
    assert_eq!(row(&v_second, "u1").await["pinned"]["gcs"]["port"], v_gcs.port(), "pin restored");

    // straight after the restart the lock does not count as idle
    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(v_s2, "too-early").await;
    assert!(wait_for(|| async { rejected(&v_second, "gcs_unpinned").await == 1 }, 2000).await);
    assert_eq!(row(&v_second, "u1").await["pinned"]["gcs"]["port"], v_gcs.port());
    assert!(switched_json(&v_events).is_empty());

    v_clock.advance(30_000);
    v_stranger.send(v_s2, "late-enough").await;
    assert!(wait_for(|| async { row(&v_second, "u1").await["pinned"]["gcs"]["ip"] == "127.0.0.2" }, 2000).await);
    assert_eq!(switched_json(&v_events).len(), 1);
    assert_eq!(switched_json(&v_events)[0]["reason"], "idle");
    v_second.shutdown().await;
}

// ----------------------------------------------------------------------
// GL-0108: peer_change_port and random port allocation
// ----------------------------------------------------------------------

/// peer_change_port rebinds socket2 on a new in-range port and emits
/// 'changed'; socket1 stays put so the drone needs no new address. The old
/// port is dead and the new port has no lock: the first source there pins,
/// whatever its IP, and the previous GCS is now the stranger.
#[tokio::test]
async fn peer_change_port_moves_socket2_to_a_new_unlocked_port_and_emits_changed() {
    let (v_engine, v_cfg) = make_engine(json!({ "gcs_peer_policy": "tofu" }), EngineDeps::default());
    let (v_lo, v_hi) = range(&v_cfg);
    let v_events = record(&v_engine);
    let v_drone = Udp::local().await;
    let v_gcs = Udp::local().await;
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let (v_s1, v_s2) = (port_of(&v_r, "socket1"), port_of(&v_r, "socket2"));
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;

    assert_eq!(v_engine.peer_change_port(&a("A"), &a("u1")).await, json!({ "applied": true }));
    let v_row = row(&v_engine, "u1").await;
    let v_new = v_row["socket2"]["port"].as_u64().unwrap() as u16;
    assert_ne!(v_new, v_s2);
    assert!(v_new >= v_lo && v_new <= v_hi, "new port {} inside the range", v_new);
    assert_eq!(v_row["socket1"]["port"], v_s1, "socket1 stays put");

    let v_changed: Vec<Value> = v_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, PairEvent::Changed { .. }))
        .map(|e| e.to_json())
        .collect();
    assert_eq!(
        v_changed,
        [json!({
            "account": "A",
            "unit": "u1",
            "owner": "S1",
            "socket1": { "address": HOST, "port": v_s1 },
            "socket2": { "address": HOST, "port": v_new }
        })]
    );

    // the old port no longer delivers to the drone
    v_gcs.send(v_s2, "old-port").await;
    sleep_ms(100).await;
    assert!(!v_drone.has("old-port"));

    // the new port has no lock: the first source pins, whatever its IP —
    // a stranger on 127.0.0.2 gets in before the previous GCS
    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(v_new, "first-come").await;
    assert!(v_drone.got("first-come", 2000).await);
    assert_eq!(row(&v_engine, "u1").await["pinned"]["gcs"]["ip"], "127.0.0.2");

    // drone traffic still flows — to the new source only
    v_drone.send(v_s1, "telemetry").await;
    assert!(v_stranger.got("telemetry", 2000).await);
    sleep_ms(50).await;
    assert!(!v_gcs.has("telemetry"));

    // and the previous GCS is now the stranger
    v_gcs.send(v_new, "old-gcs").await;
    assert!(wait_for(|| async { rejected(&v_engine, "gcs_unpinned").await == 1 }, 2000).await);
    sleep_ms(50).await;
    assert!(!v_drone.has("old-gcs"));
    v_engine.shutdown().await;
}

/// Unrequested ports come from a random pick, not a moving cursor — a stray
/// source shaken off a port can't guess the next one.
#[tokio::test]
async fn unrequested_ports_are_not_handed_out_in_ascending_order() {
    let (v_engine, _) = make_engine(json!({ "udp_port_range": port_block(20) }), EngineDeps::default());
    let mut v_ports = Vec::new();
    for i in 0..6 {
        let v_r = v_engine.open(OpenParams::new("A", format!("u{}", i))).await;
        assert_eq!(v_r["en"], true);
        v_ports.push(port_of(&v_r, "socket1"));
        v_ports.push(port_of(&v_r, "socket2"));
    }
    assert!(
        !v_ports.windows(2).all(|w| w[1] > w[0]),
        "12 ports dealt strictly ascending — that is a cursor, not a random pick"
    );
    v_engine.shutdown().await;
}

// ----------------------------------------------------------------------

/// Collects gcs_attempt events as json.
fn attempt_json(p_events: &Arc<Mutex<Vec<PairEvent>>>) -> Vec<Value> {
    p_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, PairEvent::GcsAttempt { .. }))
        .map(|e| e.to_json())
        .collect()
}

/// A stranger's first packet pushes gcs_attempt with its IP and port and
/// is not forwarded; repeats while it waits push nothing new.
#[tokio::test]
async fn tofu_a_stranger_pushes_gcs_attempt_once_and_is_not_forwarded() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu" }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_drone = Udp::bind("127.0.0.1").await;
    let v_gcs = Udp::bind("127.0.0.1").await;
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;

    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(port_of(&v_r, "socket2"), "inject1").await;
    assert!(
        wait_for(|| async { attempt_json(&v_events).len() == 1 }, 2000).await,
        "gcs_attempt pushed"
    );
    let v_ev = attempt_json(&v_events)[0].clone();
    assert_eq!(v_ev["account"], "A");
    assert_eq!(v_ev["unit"], "u1");
    assert_eq!(v_ev["owner"], "S1");
    assert_eq!(v_ev["from_ip"], "127.0.0.2");
    assert_eq!(v_ev["from_port"], v_stranger.port() as i64);
    assert_eq!(v_ev["others"], 0);
    assert!(!v_drone.got("inject1", 300).await, "stranger packet not forwarded");

    v_stranger.send(port_of(&v_r, "socket2"), "inject2").await;
    sleep_ms(300).await;
    assert_eq!(attempt_json(&v_events).len(), 1, "no second push while it waits");
    let v_row = row(&v_engine, "u1").await;
    assert_eq!(v_row["pinned"]["gcs"]["attempt"]["ip"], "127.0.0.2");
    assert_eq!(v_row["pinned"]["gcs"]["attempt"]["port"], v_stranger.port() as i64);
    v_engine.shutdown().await;
}

/// Many distinct sources leave one waiting request: 'others' counts them
/// and pushes stay within the rate limit (GL-0106).
#[tokio::test]
async fn tofu_many_strangers_leave_one_waiting_attempt_and_count_others() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu" }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_drone = Udp::bind("127.0.0.1").await;
    let v_gcs = Udp::bind("127.0.0.1").await;
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;

    let v_n = 40;
    let mut v_strangers = Vec::new();
    for _ in 0..v_n {
        let s = Udp::bind("127.0.0.2").await;
        s.send(port_of(&v_r, "socket2"), "knock").await;
        v_strangers.push(s);
    }
    assert!(wait_for(|| async { attempt_json(&v_events).len() == 1 }, 2000).await);
    sleep_ms(300).await;
    assert_eq!(attempt_json(&v_events).len(), 1, "one push for the flood");
    assert!(
        wait_for(|| async {
            row(&v_engine, "u1").await["pinned"]["gcs"]["attempt"]["others"] == json!(v_n - 1)
        }, 2000)
        .await,
        "others counts the distinct sources"
    );
    // the waiters are all dropped, none reach the drone
    assert!(!v_drone.got("knock", 300).await);
    drop(v_strangers);
    v_engine.shutdown().await;
}

/// An unanswered request expires after gcs_request_timeout_s and counts
/// as a reject for gcs_reject_default_s; after that reject expires a new
/// attempt can be raised.
#[tokio::test]
async fn tofu_an_unanswered_attempt_expires_into_a_reject_then_a_new_attempt_can_form() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu", "gcs_request_timeout_s": 15, "gcs_reject_default_s": 10 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(v_s2, "pin").await;
    assert!(wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await);

    let v_stranger1 = Udp::bind("127.0.0.2").await;
    v_stranger1.send(v_s2, "knock").await;
    assert!(wait_for(|| async { attempt_json(&v_events).len() == 1 }, 2000).await);

    // 16s of silence: the attempt expired; the next datagram (from a new
    // source) makes it a reject and starts the new attempt
    v_clock.advance(16_000);
    let v_stranger2 = Udp::bind("127.0.0.3").await;
    v_stranger2.send(v_s2, "knock").await;
    assert!(wait_for(|| async { attempt_json(&v_events).len() == 2 }, 2000).await, "new attempt pushed");
    assert!(
        wait_for(|| async {
            let g = &row(&v_engine, "u1").await["pinned"]["gcs"];
            g["attempt"]["ip"] == "127.0.0.3"
                && g["rejected"].as_array().map(|r| r.iter().any(|e| e["ip"] == "127.0.0.2")).unwrap_or(false)
        }, 2000)
        .await,
        "expired attempt became a reject, new attempt waits"
    );

    // the rejected IP keeps dropping as gcs_rejected even from a new port
    let v_stranger1b = Udp::bind("127.0.0.2").await;
    v_stranger1b.send(v_s2, "knock").await;
    sleep_ms(300).await;
    assert_eq!(attempt_json(&v_events).len(), 2, "rejected sources raise no attempt");
    let v_stats = v_engine.stats().await;
    assert!(v_stats["rejected"]["gcs_rejected"].as_i64().unwrap_or(0) >= 1, "gcs_rejected counted");

    // past the default the same source can attempt again
    v_clock.advance(11_000);
    let v_stranger2b = Udp::bind("127.0.0.3").await;
    v_stranger2b.send(v_s2, "knock").await;
    sleep_ms(300).await;
    assert_eq!(attempt_json(&v_events).len(), 2, "still waiting on attempt2");
    v_stranger1b.send(v_s2, "knock").await;
    sleep_ms(300).await;
    assert_eq!(attempt_json(&v_events).len(), 2, "reject expired but attempt2 still waits -> just an other");
    v_engine.shutdown().await;
}

/// peer_reject holds a source for the requested secs - matched by IP so a
/// new port cannot escape - and the reject list never exceeds its maximum.
#[tokio::test]
async fn peer_reject_holds_a_source_across_ports_and_the_list_stays_capped() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu", "gcs_max_rejects": 4, "gcs_reject_default_s": 10 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(v_s2, "pin").await;
    assert!(wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await);

    let v_rep = v_engine.peer_reject(&a("A"), &a("u1"), "127.0.0.2", Some(&json!(600))).await;
    assert_eq!(v_rep["applied"], true);
    for _ in 0..2 {
        let s = Udp::bind("127.0.0.2").await;
        s.send(v_s2, "knock").await;
        sleep_ms(150).await;
        drop(s);
    }
    assert_eq!(attempt_json(&v_events).len(), 0, "rejected sources raise no attempt");
    let v_stats = v_engine.stats().await;
    assert!(v_stats["rejected"]["gcs_rejected"].as_i64().unwrap_or(0) >= 2);

    // still rejected at 599s, free to attempt again past 600s
    v_clock.advance(599_000);
    let s = Udp::bind("127.0.0.2").await;
    s.send(v_s2, "knock").await;
    sleep_ms(200).await;
    assert_eq!(attempt_json(&v_events).len(), 0);
    // the pin must be alive or the stranger's packet switches it instead
    v_gcs.send(v_s2, "still-here").await;
    v_clock.advance(2_000);
    s.send(v_s2, "knock").await;
    assert!(wait_for(|| async { attempt_json(&v_events).len() == 1 }, 2000).await, "past the reject a new attempt forms");
    drop(s);

    // the list stays under gcs_max_rejects: oldest evicted
    for i in 10..20 {
        let v_rep = v_engine.peer_reject(&a("A"), &a("u1"), &format!("10.0.0.{}", i), Some(&json!(60))).await;
        assert_eq!(v_rep["applied"], true);
    }
    let v_g = &row(&v_engine, "u1").await["pinned"]["gcs"];
    let v_rejected = v_g["rejected"].as_array().unwrap();
    assert_eq!(v_rejected.len(), 4, "reject list capped at gcs_max_rejects");
    assert!(!v_rejected.iter().any(|e| e["ip"] == "127.0.0.2"), "oldest evicted");

    // peer_reject on a missing pair or a bad IP is not applied
    assert_eq!(v_engine.peer_reject(&a("A"), &a("nope"), "127.0.0.2", Some(&json!(60))).await["applied"], false);
    assert_eq!(v_engine.peer_reject(&a("A"), &a("u1"), "not-an-ip", Some(&json!(60))).await["applied"], false);
    v_engine.shutdown().await;
}

// ----------------------------------------------------------------------

/// peer_switch approves the waiting request: the lock moves to it in one
/// step, telemetry follows at once, and the replaced GCS becomes an
/// ordinary stranger that raises its own attempt - approving that moves
/// the lock back (GL-0107).
#[tokio::test]
async fn peer_switch_moves_the_lock_to_the_waiting_attempt_and_back() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu" }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_drone = Udp::bind("127.0.0.1").await;
    let v_gcs1 = Udp::bind("127.0.0.1").await;
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs1).await;

    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(v_s2, "knock").await;
    assert!(wait_for(|| async { attempt_json(&v_events).len() == 1 }, 2000).await);

    // a stale/wrong approval is refused and changes nothing
    assert_eq!(v_engine.peer_switch(&a("A"), &a("u1"), "127.0.0.2", Some(&json!(1))).await["applied"], false);
    assert_eq!(row(&v_engine, "u1").await["pinned"]["gcs"]["port"], v_gcs1.port() as i64);

    // approve the waiting request: pin and socket2 peer move at once
    let v_rep = v_engine.peer_switch(&a("A"), &a("u1"), "127.0.0.2", Some(&json!(v_stranger.port()))).await;
    assert_eq!(v_rep["applied"], true);
    let v_row = row(&v_engine, "u1").await;
    assert_eq!(v_row["pinned"]["gcs"]["ip"], "127.0.0.2");
    assert_eq!(v_row["pinned"]["gcs"]["port"], v_stranger.port() as i64);
    assert!(v_row["pinned"]["gcs"].get("attempt").is_none(), "waiting request cleared");
    assert_eq!(v_row["socket2"]["peer"]["port"], v_stranger.port() as i64);
    let v_sw = switched_json(&v_events);
    // the initial pin's first_come push (SL-0187) precedes the approved one
    assert_eq!(v_sw.len(), 2);
    assert_eq!(v_sw[0]["reason"], "first_come");
    assert_eq!(v_sw[1]["reason"], "approved");
    assert_eq!(v_sw[1]["from_ip"], "127.0.0.2");

    // telemetry now goes to the new pin only; the old GCS is a stranger
    v_drone.send(port_of(&v_r, "socket1"), "tlm-1").await;
    assert!(v_stranger.got("tlm-1", 2000).await);
    assert!(!v_gcs1.got("tlm-1", 300).await);
    v_gcs1.send(v_s2, "me-again").await;
    assert!(!v_drone.got("me-again", 300).await, "old gcs dropped");

    // the old GCS's knocking raises its own attempt; its push was
    // rate-limited at creation and retries on its next datagram
    v_clock.advance(4_000);          // past the 3s push rate limit
    v_gcs1.send(v_s2, "me-again-2").await;
    assert!(wait_for(|| async { attempt_json(&v_events).len() == 2 }, 2000).await, "old gcs raised its attempt");
    assert!(
        wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["attempt"]["ip"] == "127.0.0.1" }, 2000).await
    );
    let v_rep = v_engine.peer_switch(&a("A"), &a("u1"), "127.0.0.1", Some(&json!(v_gcs1.port()))).await;
    assert_eq!(v_rep["applied"], true);
    v_drone.send(port_of(&v_r, "socket1"), "tlm-2").await;
    assert!(v_gcs1.got("tlm-2", 2000).await);
    assert_eq!(switched_json(&v_events).len(), 3);
    v_engine.shutdown().await;
}

/// A third source can never take the lock during peer_switch: only the
/// recorded waiting address applies, anything else is refused.
#[tokio::test]
async fn peer_switch_refuses_anything_but_the_waiting_request() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu" }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_events = record(&v_engine);
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(v_s2, "pin").await;
    assert!(wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await);

    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(v_s2, "knock").await;
    let v_third = Udp::bind("127.0.0.3").await;
    v_third.send(v_s2, "knock").await;
    assert!(wait_for(|| async { attempt_json(&v_events).len() == 1 }, 2000).await);

    // the third source is only an "other" - approving it is refused
    assert_eq!(v_engine.peer_switch(&a("A"), &a("u1"), "127.0.0.3", Some(&json!(v_third.port()))).await["applied"], false);
    // the right IP with the wrong port is refused too
    assert_eq!(v_engine.peer_switch(&a("A"), &a("u1"), "127.0.0.2", Some(&json!(v_third.port()))).await["applied"], false);
    let v_row = row(&v_engine, "u1").await;
    assert_eq!(v_row["pinned"]["gcs"]["port"], v_gcs.port() as i64, "lock unchanged");
    assert_eq!(v_row["pinned"]["gcs"]["attempt"]["ip"], "127.0.0.2", "request still waiting");
    assert_eq!(v_row["pinned"]["gcs"]["attempt"]["others"], json!(1), "third source counted");

    // no waiting request at all -> refused as well
    let v_r2 = v_engine.open(OpenParams::new("A", "u2").owner("S1")).await;
    let v_gcs2 = Udp::bind("127.0.0.1").await;
    v_gcs2.send(port_of(&v_r2, "socket2"), "pin").await;
    sleep_ms(100).await;
    assert_eq!(v_engine.peer_switch(&a("A"), &a("u2"), "127.0.0.2", Some(&json!(v_stranger.port()))).await["applied"], false);
    // bad addresses
    assert_eq!(v_engine.peer_switch(&a("A"), &a("u1"), "bogus", Some(&json!(1))).await["applied"], false);
    assert_eq!(v_engine.peer_switch(&a("A"), &a("nope"), "127.0.0.2", Some(&json!(1))).await["applied"], false);
    v_engine.shutdown().await;
}

/// peer_kick rejects the current GCS's IP and frees the lock: the next
/// other source takes it, and the kicked IP drops under gcs_rejected
/// until its reject expires (GL-0107).
#[tokio::test]
async fn peer_kick_rejects_the_current_gcs_and_frees_the_lock_for_the_next_source() {
    let v_clock = FakeClock::new();
    let (v_engine, _) = make_engine(
        json!({ "gcs_peer_policy": "tofu", "gcs_reject_default_s": 10 }),
        EngineDeps { now: Some(v_clock.clock()), ..Default::default() },
    );
    let v_events = record(&v_engine);
    let v_r = v_engine.open(OpenParams::new("A", "u1").owner("S1")).await;
    let v_s2 = port_of(&v_r, "socket2");
    let v_drone = Udp::bind("127.0.0.1").await;
    let v_gcs = Udp::bind("127.0.0.1").await;
    learn_peers(&v_engine, &v_r, &v_drone, &v_gcs).await;

    let v_rep = v_engine.peer_kick(&a("A"), &a("u1"), Some(&json!(60))).await;
    assert_eq!(v_rep["applied"], true);
    let v_sw = switched_json(&v_events);
    // the initial pin's first_come push (SL-0187) precedes the kicked one
    assert_eq!(v_sw.len(), 2);
    assert_eq!(v_sw[0]["reason"], "first_come");
    assert_eq!(v_sw[1]["reason"], "kicked");
    assert_eq!(v_sw[1]["from_ip"], "127.0.0.1");
    assert_eq!(v_sw[1]["from_port"], v_gcs.port() as i64);
    let v_row = row(&v_engine, "u1").await;
    assert!(v_row["pinned"]["gcs"].get("ip").is_none(), "lock freed");
    assert_eq!(v_row["socket2"]["peer"], Value::Null, "peer cleared");

    // the kicked IP drops as gcs_rejected - a new port cannot escape
    let v_kicked = Udp::bind("127.0.0.1").await;
    v_gcs.send(v_s2, "knock").await;
    v_kicked.send(v_s2, "knock").await;
    sleep_ms(300).await;
    assert_eq!(attempt_json(&v_events).len(), 0, "rejected sources raise no attempt");
    let v_stats = v_engine.stats().await;
    assert!(v_stats["rejected"]["gcs_rejected"].as_i64().unwrap_or(0) >= 2);

    // the next other source takes the freed lock
    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(v_s2, "hello-new").await;
    assert!(wait_for(|| async { row(&v_engine, "u1").await["pinned"]["gcs"]["ip"] == "127.0.0.2" }, 2000).await);
    assert!(v_drone.got("hello-new", 2000).await);
    v_drone.send(port_of(&v_r, "socket1"), "tlm").await;
    assert!(v_stranger.got("tlm", 2000).await);

    // kick with no waiting pin reports applied:false; a pair that is not
    // kicked keeps its lock
    let v_rep = v_engine.peer_kick(&a("A"), &a("nope"), Some(&json!(60))).await;
    assert_eq!(v_rep["applied"], false);
    v_engine.shutdown().await;
}

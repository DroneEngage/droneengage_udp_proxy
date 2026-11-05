//! wss control API: requests, ownership and lifecycle, pushes, the S2S
//! handshake over the wire, GCS-side pinning and the unit token.

mod common;

use common::*;
use droneengage_udp_proxy::relay_pairs::{HookFactory, HookInfo, PairEvent, PairPolicy, PolicyCtx, Verdict};
use ed25519_dalek::pkcs8::EncodePublicKey;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

/// drone <-> socket1, gcs <-> socket2; both peers learned, one round trip done.
async fn wire_udp(p_relay: &Relay, p_ms: &Value) -> (Udp, Udp) {
    let v_drone = Udp::local().await;
    let v_gcs = Udp::local().await;
    v_gcs.send(port_of(p_ms, "socket2"), "gcs-hello").await;
    let v_pair_id = p_ms["pair_id"].clone();
    wait_for(
        || async {
            p_relay.pairs.list(None).await.iter().any(|r| r["pair_id"] == v_pair_id && !r["socket2"]["peer"].is_null())
        },
        2000,
    )
    .await;
    v_drone.send(port_of(p_ms, "socket1"), "drone-hello").await;
    assert!(v_gcs.got("drone-hello", 2000).await);
    (v_drone, v_gcs)
}

async fn assert_forwards(p_udp: &(Udp, Udp), p_ms: &Value, p_tag: &str) {
    let (v_drone, v_gcs) = p_udp;
    let (v_up, v_down) = (format!("up-{}", p_tag), format!("down-{}", p_tag));
    v_drone.send(port_of(p_ms, "socket1"), &v_up).await;
    v_gcs.send(port_of(p_ms, "socket2"), &v_down).await;
    assert!(
        wait_for(|| async { v_gcs.has(&v_up) && v_drone.has(&v_down) }, 2000).await,
        "pair forwards both ways ({})",
        p_tag
    );
}

fn open_ms(p_unit: &str) -> Value {
    json!({ "account": "A", "unit": p_unit, "req": { "p1": 0, "p2": 0 } })
}

// ----------------------------------------------------------------------
// requests, ownership, lifecycle
// ----------------------------------------------------------------------

#[tokio::test]
async fn open_reply_carries_relay_sockets_relay_id_and_pair_id() {
    let v_relay = start_relay(json!({}), RelayDeps::default()).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_rep = v_x
        .request("open", json!({ "account": "A", "group": "g", "unit": "u1", "req": { "p1": 0, "p2": 0 } }))
        .await
        .unwrap();
    assert_eq!(v_rep["success"], true);
    assert_eq!(v_rep["mt"], "open");
    assert_eq!(v_rep["ms"]["en"], true);
    assert_eq!(v_rep["ms"]["relay_id"], "DE_UdpRelay_test");
    assert_eq!(v_rep["ms"]["socket1"]["address"], HOST);
    assert!(v_rep["ms"]["pair_id"].as_str().is_some_and(|s| s.len() == 16));
    assert!(v_rep["timestamp"].is_number());
    let v_row = &v_relay.pairs.list(None).await[0];
    assert_eq!(v_row["owner"], "X");
    assert_eq!(v_row["group"], "g");

    let v_bad = v_x.request("open", json!({ "unit": "u1" })).await.unwrap();
    assert_eq!(v_bad["success"], false);
    assert_eq!(v_bad["error"], "bad_request");

    let v_unknown = v_x.request("frobnicate", json!({})).await.unwrap();
    assert_eq!(v_unknown["error"], "unknown_mt");

    // malformed JSON is answered with an error but keeps the link
    v_x.send_text("{not json");
    assert!(wait_for(|| async { v_x.errors().contains(&"Invalid message format".to_string()) }, 2000).await);
    assert_eq!(v_x.request("stats", json!({})).await.unwrap()["success"], true);
    v_x.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn only_the_owner_may_close_offline_online_list_and_block_work_for_any_peer() {
    let v_relay = start_relay(json!({}), RelayDeps::default()).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_y = connect_authed(v_relay.port, ClientOpts::id("Y")).await;
    let v_open = v_x.request("open", open_ms("u1")).await.unwrap();
    assert_eq!(v_open["success"], true);

    for v_mt in ["close", "unit_offline", "unit_online"] {
        let v_rep = v_y.request(v_mt, json!({ "account": "A", "unit": "u1" })).await.unwrap();
        assert_eq!(v_rep["success"], false, "{}", v_mt);
        assert_eq!(v_rep["error"], "not_owner", "{}", v_mt);
    }
    // Y can't take over a unit X still holds online
    let v_steal = v_y.request("open", open_ms("u1")).await.unwrap();
    assert_eq!(v_steal["error"], "not_owner");
    assert_eq!(v_relay.pairs.stats().await["pairs"], 1);

    let v_list = v_y.request("list", json!({})).await.unwrap();
    assert_eq!(v_list["success"], true);
    assert_eq!(v_list["ms"]["pairs"].as_array().unwrap().len(), 1);
    assert_eq!(v_list["ms"]["pairs"][0]["owner"], "X");
    assert_eq!(v_list["ms"]["pairs"][0]["socket1"]["port"], v_open["ms"]["socket1"]["port"]);

    let v_block = v_y.request("block", json!({ "account": "A", "unit": "u1", "blocked": true })).await.unwrap();
    assert_eq!(v_block["ms"], json!({ "applied": true }));
    assert_eq!(v_relay.pairs.list(None).await[0]["blocked"], true);

    let v_stats = v_y.request("stats", json!({})).await.unwrap();
    assert_eq!(v_stats["ms"]["pairs"], 1);
    assert_eq!(v_stats["ms"]["relay_id"], "DE_UdpRelay_test");

    assert_eq!(v_x.request("unit_offline", json!({ "account": "A", "unit": "u1" })).await.unwrap()["success"], true);
    assert_eq!(v_relay.pairs.list(None).await[0]["online"], false);
    assert_eq!(v_x.request("unit_online", json!({ "account": "A", "unit": "u1" })).await.unwrap()["success"], true);
    assert_eq!(v_relay.pairs.list(None).await[0]["online"], true);

    let v_close = v_x.request("close", json!({ "account": "A", "unit": "u1" })).await.unwrap();
    assert_eq!(v_close["success"], true);
    assert_eq!(v_close["ms"], json!({ "en": false }));
    assert_eq!(v_relay.pairs.stats().await["pairs"], 0);
    // the admin close is pushed to every peer with its owner
    assert!(wait_for(|| async { v_y.pushes().len() == 1 }, 2000).await);
    assert_eq!(v_y.pushes()[0]["ms"], json!({ "account": "A", "unit": "u1", "owner": "X", "reason": "admin_close" }));
    assert!(v_y.pushes()[0].get("rid").is_none());

    // closing an unknown pair is idempotent; offline of an unknown pair is an error
    assert_eq!(v_x.request("close", json!({ "account": "A", "unit": "u1" })).await.unwrap()["success"], true);
    assert_eq!(
        v_x.request("unit_offline", json!({ "account": "A", "unit": "u1" })).await.unwrap()["error"],
        "not_found"
    );
    v_x.close().await;
    v_y.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn owner_lost_pair_keeps_forwarding_for_owner_grace_s_then_closes_with_owner_lost() {
    let v_clock = FakeClock::new();
    let v_relay = start_relay(json!({}), RelayDeps { now: Some(v_clock.clock()), ..Default::default() }).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_y = connect_authed(v_relay.port, ClientOpts::id("Y")).await;
    let v_open = v_x.request("open", open_ms("u1")).await.unwrap();
    let v_udp = wire_udp(&v_relay, &v_open["ms"]).await;

    v_x.close().await;
    assert!(wait_for(|| async { v_relay.pairs.is_owner_lost("X").await }, 2000).await);

    // 60 s and 120 s after the loss: still inside the grace, still forwarding
    v_clock.advance(60 * 1000);
    v_relay.pairs.reap().await;
    v_clock.advance(60 * 1000);
    v_relay.pairs.reap().await;
    assert_eq!(v_relay.pairs.stats().await["pairs"], 1);
    assert_forwards(&v_udp, &v_open["ms"], "grace").await;
    // the first pin pushes gcs_switched first_come (SL-0187) - what
    // matters here is that no `closed` arrived yet
    assert!(!v_y.pushes().iter().any(|m| m["mt"] == "closed"));

    // past the grace: closed, pushed with reason owner_lost
    v_clock.advance(1000);
    v_relay.pairs.reap().await;
    assert_eq!(v_relay.pairs.stats().await["pairs"], 0);
    assert!(wait_for(|| async { v_y.pushes().iter().any(|m| m["mt"] == "closed") }, 2000).await);
    let v_pushes = v_y.pushes();
    let v_closed = v_pushes.iter().find(|m| m["mt"] == "closed").unwrap();
    assert_eq!(v_closed["ms"], json!({ "account": "A", "unit": "u1", "owner": "X", "reason": "owner_lost" }));
    v_y.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn owner_reconnects_inside_the_grace_and_syncs_listed_kept_unlisted_offline() {
    let v_clock = FakeClock::new();
    let v_relay = start_relay(json!({}), RelayDeps { now: Some(v_clock.clock()), ..Default::default() }).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_closed = Arc::new(Mutex::new(Vec::new()));
    let v_c = v_closed.clone();
    v_relay.pairs.on(move |e| {
        if let PairEvent::Closed { unit, reason, .. } = e {
            v_c.lock().unwrap().push(format!("{}:{}", unit.as_str().unwrap(), reason));
        }
    });
    let v_u1 = v_x.request("open", open_ms("u1")).await.unwrap();
    let v_u2 = v_x.request("open", open_ms("u2")).await.unwrap();
    let v_udp = wire_udp(&v_relay, &v_u1["ms"]).await;

    v_x.close().await;
    assert!(wait_for(|| async { v_relay.pairs.is_owner_lost("X").await }, 2000).await);
    v_clock.advance(60 * 1000);
    v_relay.pairs.reap().await;

    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    assert!(!v_relay.pairs.is_owner_lost("X").await);
    let v_sync = v_x.request("sync", json!({ "units": ["u1"] })).await.unwrap();
    assert_eq!(v_sync["success"], true);
    assert_eq!(
        v_sync["ms"],
        json!({ "kept": [{ "account": "A", "unit": "u1" }], "dropped": [{ "account": "A", "unit": "u2" }] })
    );

    let v_r1 = row(&v_relay.pairs, "u1").await;
    let v_r2 = row(&v_relay.pairs, "u2").await;
    assert_eq!(v_r1["socket1"]["port"], v_u1["ms"]["socket1"]["port"]);
    assert_eq!(v_r1["socket2"]["port"], v_u1["ms"]["socket2"]["port"]);
    assert_eq!(v_r1["online"], true);
    assert_eq!(v_r2["online"], false);
    assert_eq!(v_r2["socket1"]["port"], v_u2["ms"]["socket1"]["port"]);

    // well past the old grace: nothing closes for owner_lost; u2 idles out, u1 stays
    for _ in 0..6 {
        v_clock.advance(60 * 1000);
        v_relay.pairs.reap().await;
    }
    assert_eq!(*v_closed.lock().unwrap(), ["u2:idle"]);
    assert_forwards(&v_udp, &v_u1["ms"], "after-sync").await;

    // the object form of sync works too
    let v_sync2 = v_x.request("sync", json!({ "units": [{ "account": "A", "unit": "u1" }] })).await.unwrap();
    assert_eq!(v_sync2["ms"]["kept"], json!([{ "account": "A", "unit": "u1" }]));
    assert_eq!(v_x.request("sync", json!({})).await.unwrap()["error"], "bad_request");
    v_x.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn a_new_owner_may_take_over_a_unit_whose_owner_link_is_lost() {
    let v_relay = start_relay(json!({}), RelayDeps::default()).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_y = connect_authed(v_relay.port, ClientOpts::id("Y")).await;
    let v_open = v_x.request("open", open_ms("u1")).await.unwrap();
    v_x.close().await;
    assert!(wait_for(|| async { v_relay.pairs.is_owner_lost("X").await }, 2000).await);
    let v_take = v_y.request("open", open_ms("u1")).await.unwrap();
    assert_eq!(v_take["success"], true);
    assert_eq!(v_take["ms"]["pair_id"], v_open["ms"]["pair_id"]);
    assert_eq!(v_relay.pairs.list(None).await[0]["owner"], "Y");
    v_y.close().await;
    v_relay.stop().await;
}

struct CapPolicy {
    m_tk: bool,
}

impl PairPolicy for CapPolicy {
    fn hook(&mut self, p_side: u8, p_from: SocketAddr, _p_buf: &[u8], p_ctx: &mut PolicyCtx) -> Verdict {
        p_ctx.set_peer(p_side, Some(p_from));
        Verdict::Forward
    }
    fn reply(&self) -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        if self.m_tk {
            m.insert("tk".into(), json!("hook-token"));
        }
        m
    }
}

#[tokio::test]
async fn open_passes_ms_fields_to_the_policy_hook_and_returns_hook_reply_fields() {
    let v_seen = Arc::new(Mutex::new(Vec::new()));
    let v_s = v_seen.clone();
    let v_factory: HookFactory = Arc::new(move |p_info: &HookInfo, p_opts: &Value| {
        v_s.lock()
            .unwrap()
            .push(json!({ "unit": p_info.unit, "cap": p_opts.get("cap"), "gcs_ips": p_opts.get("gcs_ips") }));
        let v_tk = p_opts["cap"].as_array().is_some_and(|c| c.contains(&json!("x")));
        Box::new(CapPolicy { m_tk: v_tk }) as Box<dyn PairPolicy>
    });
    let v_relay = start_relay(json!({}), RelayDeps { hook_factory: Some(v_factory), ..Default::default() }).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_rep = v_x
        .request(
            "open",
            json!({ "account": "A", "unit": "u1", "req": { "p1": 0, "p2": 0 }, "cap": ["x"], "gcs_ips": ["10.0.0.1"] }),
        )
        .await
        .unwrap();
    assert_eq!(v_rep["success"], true);
    assert_eq!(*v_seen.lock().unwrap(), [json!({ "unit": "u1", "cap": ["x"], "gcs_ips": ["10.0.0.1"] })]);
    assert_eq!(v_rep["ms"]["tk"], "hook-token");

    let v_plain = v_x.request("open", open_ms("u2")).await.unwrap();
    assert!(v_plain["ms"].get("tk").is_none());
    v_x.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn engine_changed_events_are_pushed_to_peers() {
    let v_relay = start_relay(json!({}), RelayDeps::default()).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_ev = PairEvent::Changed {
        account: json!("A"),
        unit: json!("u1"),
        owner: Some("X".into()),
        socket1: json!({ "address": HOST, "port": 1 }),
        socket2: json!({ "address": HOST, "port": 2 }),
    };
    v_relay.pairs.emit(&v_ev);
    assert!(wait_for(|| async { v_x.pushes().len() == 1 }, 2000).await);
    assert_eq!(v_x.pushes()[0]["mt"], "changed");
    assert_eq!(v_x.pushes()[0]["ms"], v_ev.to_json());
    v_x.close().await;
    v_relay.stop().await;
}

// ----------------------------------------------------------------------
// S2S handshake over the wire (fail closed)
// ----------------------------------------------------------------------

#[tokio::test]
async fn secret_mode_wrong_hmac_is_closed_and_cannot_open() {
    let v_relay = start_relay(json!({}), RelayDeps::default()).await;
    let mut v_opts = ClientOpts::id("X");
    v_opts.secret = "not-the-shared-secret-123456".into();
    let v_bad = connect(v_relay.port, v_opts).await;
    assert!(!v_bad.authed().await);
    assert_eq!(v_bad.closed().await, Some(1008));
    assert!(v_bad.errors().contains(&"Invalid signature".to_string()));
    assert!(v_bad.request("open", json!({ "account": "A", "unit": "u1" })).await.is_none());

    let v_good = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_rep = v_good.request("open", open_ms("u1")).await.unwrap();
    assert_eq!(v_rep["success"], true);
    v_good.close().await;
    assert_eq!(v_relay.pairs.stats().await["pairs"], 1);
    v_relay.stop().await;
}

#[tokio::test]
async fn a_request_sent_before_the_handshake_closes_the_connection_and_creates_nothing() {
    let v_relay = start_relay(json!({}), RelayDeps::default()).await;
    let mut v_opts = ClientOpts::id("X");
    v_opts.answer = Answer::None;
    let v_c = connect(v_relay.port, v_opts).await;
    v_c.send_text(&json!({ "mt": "open", "ms": { "account": "A", "unit": "u1" }, "rid": 1 }).to_string());
    assert_eq!(v_c.closed().await, Some(1008));
    assert!(v_c.errors().contains(&"Not authenticated".to_string()));
    assert_eq!(v_relay.pairs.stats().await["pairs"], 0);
    v_relay.stop().await;
}

#[tokio::test]
async fn a_peer_that_never_answers_the_challenge_is_closed() {
    let v_relay = start_relay(json!({}), RelayDeps { handshake_timeout_ms: Some(150), ..Default::default() }).await;
    let mut v_opts = ClientOpts::id("X");
    v_opts.answer = Answer::None;
    let v_c = connect(v_relay.port, v_opts).await;
    assert_eq!(v_c.closed().await, Some(1008));
    assert!(!v_c.authed().await);
    v_relay.stop().await;
}

#[tokio::test]
async fn cert_mode_invalid_signature_or_unknown_id_is_closed_valid_key_opens() {
    let v_dir = tempfile::tempdir().unwrap();
    let v_x = SigningKey::generate(&mut rand::rngs::OsRng);
    let v_rogue = SigningKey::generate(&mut rand::rngs::OsRng);
    let v_pub = v_dir.path().join("X_public.pem");
    std::fs::write(&v_pub, v_x.verifying_key().to_public_key_pem(Default::default()).unwrap()).unwrap();
    let v_relay = start_relay(
        json!({ "s2s_cert_enabled": true, "s2s_trusted_server_keys": { "X": v_pub.to_str().unwrap() } }),
        RelayDeps { no_secret_env: true, ..Default::default() },
    )
    .await;

    let fn_opts = |id: &str, key: &SigningKey| {
        let mut o = ClientOpts::id(id);
        o.private_key = Some(key.clone());
        o
    };
    // signed with a key that isn't X's
    let v_forged = connect(v_relay.port, fn_opts("X", &v_rogue)).await;
    assert!(!v_forged.authed().await);
    assert_eq!(v_forged.closed().await, Some(1008));

    // an id the relay doesn't trust
    let v_unknown = connect(v_relay.port, fn_opts("Z", &v_rogue)).await;
    assert!(!v_unknown.authed().await);
    assert_eq!(v_unknown.closed().await, Some(1008));

    // garbage signature
    let mut v_opts = ClientOpts::id("X");
    v_opts.answer = Answer::Garbage;
    let v_garbage = connect(v_relay.port, v_opts).await;
    assert!(!v_garbage.authed().await);

    assert_eq!(v_relay.pairs.stats().await["pairs"], 0);

    let v_good = connect_authed(v_relay.port, fn_opts("X", &v_x)).await;
    let v_rep = v_good.request("open", open_ms("u1")).await.unwrap();
    assert_eq!(v_rep["success"], true);
    assert_eq!(v_relay.pairs.list(None).await[0]["owner"], "X");
    v_good.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn ssl_enabled_with_a_missing_certificate_refuses_to_start() {
    let v_config =
        relay_config(json!({ "enable_SSL": true, "ssl_cert_file": "./no/such.crt", "ssl_key_file": "./no/such.key" }));
    let v_pairs = droneengage_udp_proxy::RelayPairs::new(&v_config, Default::default()).unwrap();
    let v_control = droneengage_udp_proxy::ControlServer::new(
        &v_config,
        v_pairs,
        droneengage_udp_proxy::ControlDeps { env_secret: Some(SECRET.into()), ..Default::default() },
    );
    let e = v_control.start().await.err().unwrap();
    assert!(e.contains("SSL certificate file not found"), "{}", e);
}

// ----------------------------------------------------------------------
// GCS-side (socket2) pinning; 127.0.0.2 is the "other" source
// ----------------------------------------------------------------------

struct Env {
    relay: Relay,
    x: Client,
    ms: Value,
    drone: Udp,
}

impl Env {
    /// Relay + owner X + one pair; the drone on 127.0.0.1 has sent once so
    /// socket1's peer is known.
    async fn setup(p_policy: &str, p_open_extra: Value) -> Env {
        let v_relay = start_relay(json!({ "gcs_peer_policy": p_policy }), RelayDeps::default()).await;
        let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
        let v_open = v_x
            .request("open", droneengage_udp_proxy::config::deep_merge(&open_ms("u1"), &p_open_extra))
            .await
            .unwrap();
        assert_eq!(v_open["success"], true);
        let v_drone = Udp::local().await;
        v_drone.send(port_of(&v_open["ms"], "socket1"), "drone-hello").await;
        assert!(wait_for(|| async { !v_relay.pairs.list(None).await[0]["socket1"]["peer"].is_null() }, 2000).await);
        Env { relay: v_relay, x: v_x, ms: v_open["ms"].clone(), drone: v_drone }
    }

    async fn rejected(&self, p_reason: &str) -> u64 {
        rejected(&self.relay.pairs, p_reason).await
    }

    async fn row(&self) -> Value {
        self.relay.pairs.list(None).await[0].clone()
    }

    /// GCS -> drone: true if p_text reached the drone.
    async fn reaches_drone(&self, p_gcs: &Udp, p_text: &str) -> bool {
        p_gcs.send(port_of(&self.ms, "socket2"), p_text).await;
        self.drone.got(p_text, 300).await
    }

    /// drone -> GCS: which of p_gcs received p_text.
    async fn telemetry_to(&self, p_gcs: &[&Udp], p_text: &str) -> Vec<bool> {
        self.drone.send(port_of(&self.ms, "socket1"), p_text).await;
        wait_for(|| async { p_gcs.iter().any(|g| g.has(p_text)) }, 300).await;
        sleep_ms(30).await;
        p_gcs.iter().map(|g| g.has(p_text)).collect()
    }

    async fn stop(self) {
        self.x.close().await;
        self.relay.stop().await;
    }
}

#[tokio::test]
async fn allowlist_a_non_allowlisted_source_never_reaches_the_drone_and_cannot_steal_telemetry() {
    let v_env = Env::setup("allowlist", json!({ "gcs_ips": ["127.0.0.1"] })).await;
    let v_good = Udp::bind("127.0.0.1").await;
    let v_evil = Udp::bind("127.0.0.2").await;

    assert!(v_env.reaches_drone(&v_good, "good-1").await);
    assert!(!v_env.reaches_drone(&v_evil, "ARM").await);
    assert!(!v_env.reaches_drone(&v_evil, "SET_MODE").await);
    assert_eq!(v_env.rejected("gcs_not_allowed").await, 2);
    // the attacker did not become socket2's peer
    assert_eq!(v_env.telemetry_to(&[&v_good, &v_evil], "hb-1").await, [true, false]);

    assert_eq!(
        v_env.row().await["pinned"],
        json!({
            "gcs": { "policy": "allowlist", "mode": "allowlist", "allowlist": ["127.0.0.1"], "ip": "127.0.0.1" },
            "unit": { "mode": "open" }
        })
    );
    v_env.stop().await;
}

#[tokio::test]
async fn allowlist_peer_allow_owner_only_admits_a_new_ip() {
    let v_env = Env::setup("allowlist", json!({ "gcs_ips": ["127.0.0.1"] })).await;
    let v_y = connect_authed(v_env.relay.port, ClientOpts::id("Y")).await;
    let v_second = Udp::bind("127.0.0.2").await;
    assert!(!v_env.reaches_drone(&v_second, "before-allow").await);

    let v_denied =
        v_y.request("peer_allow", json!({ "account": "A", "unit": "u1", "ips": ["127.0.0.2"] })).await.unwrap();
    assert_eq!(v_denied["success"], false);
    assert_eq!(v_denied["error"], "not_owner");
    assert!(!v_env.reaches_drone(&v_second, "after-denied").await);

    let v_ok = v_env
        .x
        .request("peer_allow", json!({ "account": "A", "unit": "u1", "ips": ["127.0.0.2", "not-an-ip"] }))
        .await
        .unwrap();
    assert_eq!(v_ok["ms"], json!({ "applied": true }));
    assert!(v_env.reaches_drone(&v_second, "after-allow").await);
    assert_eq!(v_env.row().await["pinned"]["gcs"]["allowlist"], json!(["127.0.0.1", "127.0.0.2"]));

    assert_eq!(
        v_env.x.request("peer_allow", json!({ "account": "A", "unit": "u1" })).await.unwrap()["error"],
        "bad_request"
    );
    assert_eq!(
        v_y.request("peer_reset", json!({ "account": "A", "unit": "u1", "side": "gcs" })).await.unwrap()["error"],
        "not_owner"
    );
    v_y.close().await;
    v_env.stop().await;
}

#[tokio::test]
async fn tofu_first_sender_pins_others_dropped_until_peer_reset_then_the_next_source_pins() {
    let v_env = Env::setup("tofu", json!({})).await;
    let v_first = Udp::bind("127.0.0.1").await;
    let v_second = Udp::bind("127.0.0.2").await;
    let v_samehost = Udp::bind("127.0.0.1").await; // same IP, other port

    assert!(v_env.reaches_drone(&v_first, "first").await);
    assert!(!v_env.reaches_drone(&v_second, "second").await);
    assert_eq!(v_env.rejected("gcs_unpinned").await, 1);
    // a source with the pinned IP on a new port takes the lock at once
    // (QGC restarted), while a different IP is dropped until peer_reset
    assert!(v_env.reaches_drone(&v_samehost, "samehost").await);
    assert!(!v_env.reaches_drone(&v_second, "second-again").await);
    assert_eq!(v_env.rejected("gcs_unpinned").await, 2);
    assert_eq!(v_env.telemetry_to(&[&v_first, &v_samehost], "hb-1").await, [false, true]);
    {
        // the stranger keeps knocking, so a waiting 'attempt' row is allowed
        let g = &v_env.row().await["pinned"]["gcs"];
        assert_eq!(g["policy"], "tofu");
        assert_eq!(g["mode"], "tofu");
        assert_eq!(g["ip"], "127.0.0.1");
        assert_eq!(g["port"], v_samehost.port() as i64);
    }

    let v_reset = v_env.x.request("peer_reset", json!({ "account": "A", "unit": "u1", "side": "gcs" })).await.unwrap();
    assert_eq!(v_reset["ms"], json!({ "applied": true }));
    assert!(v_env.row().await["pinned"]["gcs"].get("ip").is_none());

    assert!(v_env.reaches_drone(&v_second, "second-after-reset").await);
    assert!(!v_env.reaches_drone(&v_samehost, "samehost-after-reset").await);
    assert_eq!(v_env.telemetry_to(&[&v_samehost, &v_second], "hb-2").await, [false, true]);
    assert_eq!(v_env.row().await["pinned"]["gcs"]["ip"], "127.0.0.2");

    assert_eq!(
        v_env.x.request("peer_reset", json!({ "account": "A", "unit": "u1", "side": "x" })).await.unwrap()["error"],
        "bad_request"
    );
    v_env.stop().await;
}

/// GL-0105: the same-IP return pushes gcs_switched to every peer with the
/// new source and reason same_ip.
#[tokio::test]
async fn tofu_a_same_ip_source_on_a_new_port_takes_the_lock_and_pushes_gcs_switched() {
    let v_env = Env::setup("tofu", json!({})).await;
    let v_first = Udp::bind("127.0.0.1").await;
    let v_returned = Udp::bind("127.0.0.1").await;

    assert!(v_env.reaches_drone(&v_first, "first").await);
    assert!(v_env.reaches_drone(&v_returned, "returned").await);
    assert_eq!(v_env.telemetry_to(&[&v_first, &v_returned], "hb-1").await, [false, true]);
    assert_eq!(v_env.row().await["pinned"]["gcs"]["port"], v_returned.port());

    assert!(
        wait_for(|| async { v_env.x.pushes().iter().any(|m| m["mt"] == "gcs_switched") }, 2000).await,
        "gcs_switched pushed"
    );
    let v_pushes = v_env.x.pushes();
    // the first pin now also pushes gcs_switched (reason first_come,
    // SL-0187) - pick the same_ip one
    let v_ms = v_pushes
        .iter()
        .find(|m| m["mt"] == "gcs_switched" && m["ms"]["reason"] == "same_ip")
        .unwrap()["ms"]
        .clone();
    assert_eq!(
        v_ms,
        json!({
            "account": "A",
            "unit": "u1",
            "owner": "X",
            "from_ip": "127.0.0.1",
            "from_port": v_returned.port(),
            "reason": "same_ip"
        })
    );
    v_env.stop().await;
}

/// GL-0105: only the tofu mode moves the pin by itself — open and allowlist
/// behave exactly as before and never emit gcs_switched.
#[tokio::test]
async fn open_and_allowlist_modes_never_push_gcs_switched() {
    let v_env = Env::setup("open", json!({})).await;
    let v_a = Udp::bind("127.0.0.1").await;
    let v_b = Udp::bind("127.0.0.1").await;
    assert!(v_env.reaches_drone(&v_a, "a").await);
    // open keeps its last-sender behaviour, silently
    assert!(v_env.reaches_drone(&v_b, "b").await);
    assert_eq!(v_env.telemetry_to(&[&v_a, &v_b], "hb").await, [false, true]);
    sleep_ms(100).await;
    assert!(!v_env.x.pushes().iter().any(|m| m["mt"] == "gcs_switched"), "open pushed gcs_switched");
    v_env.stop().await;

    let v_env = Env::setup("allowlist", json!({ "gcs_ips": ["127.0.0.1"] })).await;
    assert!(v_env.reaches_drone(&v_a, "a").await);
    assert!(v_env.reaches_drone(&v_b, "b").await);
    assert_eq!(v_env.telemetry_to(&[&v_a, &v_b], "hb").await, [false, true]);
    sleep_ms(100).await;
    assert!(!v_env.x.pushes().iter().any(|m| m["mt"] == "gcs_switched"), "allowlist pushed gcs_switched");
    v_env.stop().await;
}

/// GL-0108: peer_change_port is an owner op; it rebinds socket2 on a new
/// in-range port and pushes 'changed' so the owner learns the port.
#[tokio::test]
async fn peer_change_port_is_owner_only_rebinds_socket2_and_pushes_changed() {
    let v_env = Env::setup("tofu", json!({})).await;
    let v_y = connect_authed(v_env.relay.port, ClientOpts::id("Y")).await;

    let v_denied =
        v_y.request("peer_change_port", json!({ "account": "A", "unit": "u1" })).await.unwrap();
    assert_eq!(v_denied["success"], false);
    assert_eq!(v_denied["error"], "not_owner");
    assert_eq!(
        v_env.x.request("peer_change_port", json!({ "account": "A", "unit": "nope" })).await.unwrap()["error"],
        "not_found"
    );

    let v_old = port_of(&v_env.ms, "socket2");
    let v_ok = v_env.x.request("peer_change_port", json!({ "account": "A", "unit": "u1" })).await.unwrap();
    assert_eq!(v_ok["ms"], json!({ "applied": true }));
    assert!(
        wait_for(|| async { v_env.x.pushes().iter().any(|m| m["mt"] == "changed") }, 2000).await,
        "changed pushed"
    );
    let v_pushes = v_env.x.pushes();
    let v_ms = v_pushes.iter().find(|m| m["mt"] == "changed").unwrap()["ms"].clone();
    let v_new = v_ms["socket2"]["port"].as_u64().unwrap() as u16;
    assert_eq!(v_ms["account"], "A");
    assert_eq!(v_ms["unit"], "u1");
    assert_eq!(v_ms["owner"], "X");
    assert_ne!(v_new, v_old);
    let (v_lo, v_hi) = range(&v_env.relay.config);
    assert!(v_new >= v_lo && v_new <= v_hi, "new port {} inside the range", v_new);
    assert_eq!(v_ms["socket1"]["port"], port_of(&v_env.ms, "socket1"), "socket1 keeps its port");

    // the first GCS on the new port pins it and telemetry flows
    let v_gcs = Udp::bind("127.0.0.2").await;
    v_gcs.send(v_new, "first-come").await;
    assert!(v_env.drone.got("first-come", 2000).await);
    v_env.drone.send(port_of(&v_env.ms, "socket1"), "tlm").await;
    assert!(v_gcs.got("tlm", 2000).await);
    v_y.close().await;
    v_env.stop().await;
}

#[tokio::test]
async fn allowlist_then_tofu_tofu_while_the_allowlist_is_empty_allowlist_once_ips_are_added() {
    let v_env = Env::setup("allowlist_then_tofu", json!({})).await;
    let v_first = Udp::bind("127.0.0.1").await;
    let v_second = Udp::bind("127.0.0.2").await;
    assert_eq!(v_env.row().await["pinned"]["gcs"]["mode"], "tofu");
    assert!(v_env.reaches_drone(&v_first, "first").await);
    assert!(!v_env.reaches_drone(&v_second, "second").await);
    assert_eq!(v_env.rejected("gcs_unpinned").await, 1);

    v_env.x.request("peer_allow", json!({ "account": "A", "unit": "u1", "ips": ["127.0.0.2"] })).await.unwrap();
    assert_eq!(v_env.row().await["pinned"]["gcs"]["mode"], "allowlist");
    assert!(v_env.reaches_drone(&v_second, "second-allowed").await);
    assert!(!v_env.reaches_drone(&v_first, "first-now-blocked").await);
    assert_eq!(v_env.rejected("gcs_not_allowed").await, 1);
    v_env.stop().await;
}

#[tokio::test]
async fn a_re_open_with_gcs_ips_adds_them_to_the_existing_pairs_allowlist() {
    let v_env = Env::setup("allowlist", json!({ "gcs_ips": ["127.0.0.1"] })).await;
    let v_again = v_env
        .x
        .request("open", json!({ "account": "A", "unit": "u1", "req": { "p1": 0, "p2": 0 }, "gcs_ips": ["127.0.0.2"] }))
        .await
        .unwrap();
    assert_eq!(v_again["ms"]["pair_id"], v_env.ms["pair_id"]);
    assert_eq!(v_env.row().await["pinned"]["gcs"]["allowlist"], json!(["127.0.0.1", "127.0.0.2"]));
    v_env.stop().await;
}

#[tokio::test]
async fn open_last_sender_behaviour_identical_to_the_built_in_proxy() {
    let v_env = Env::setup("open", json!({})).await;
    let v_a = Udp::bind("127.0.0.1").await;
    let v_b = Udp::bind("127.0.0.2").await;

    // every source reaches the drone ...
    assert!(v_env.reaches_drone(&v_a, "from-a").await);
    assert!(v_env.reaches_drone(&v_b, "from-b").await);
    // ... and the last one to send receives the telemetry
    assert_eq!(v_env.telemetry_to(&[&v_a, &v_b], "hb-b").await, [false, true]);
    assert!(v_env.reaches_drone(&v_a, "from-a-again").await);
    assert_eq!(v_env.telemetry_to(&[&v_a, &v_b], "hb-a").await, [true, false]);

    // socket1 is last-sender too: a new drone source takes over the uplink
    let v_drone2 = Udp::bind("127.0.0.2").await;
    v_drone2.send(port_of(&v_env.ms, "socket1"), "drone2-hello").await;
    v_a.got("drone2-hello", 2000).await;
    assert!(!v_env.reaches_drone(&v_a, "cmd-x").await, "old drone no longer receives");
    assert!(v_drone2.got("cmd-x", 2000).await);

    assert_eq!(
        v_env.row().await["pinned"],
        json!({ "gcs": { "policy": "open", "mode": "open" }, "unit": { "mode": "open" } })
    );
    assert_eq!(v_env.rejected("gcs_not_allowed").await + v_env.rejected("gcs_unpinned").await, 0);
    v_env.stop().await;
}

// ----------------------------------------------------------------------
// unit-side (socket1) token
// ----------------------------------------------------------------------

fn hello(p_tk: &str) -> Vec<u8> {
    use base64::Engine as _;
    let mut v = b"DEU1".to_vec();
    v.extend(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p_tk).unwrap());
    v
}

fn is_token(p_value: &Value) -> bool {
    p_value
        .as_str()
        .is_some_and(|s| s.len() == 22 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
}

struct TokenEnv {
    relay: Relay,
    x: Client,
    ms: Value,
    gcs: Udp,
}

impl TokenEnv {
    /// Relay + owner X + a tk pair; the GCS (127.0.0.1) has pinned socket2 first.
    async fn setup(p_overrides: Value) -> TokenEnv {
        let v_relay = start_relay(
            droneengage_udp_proxy::config::deep_merge(&json!({ "gcs_peer_policy": "tofu" }), &p_overrides),
            RelayDeps::default(),
        )
        .await;
        let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
        let v_open = v_x
            .request("open", json!({ "account": "A", "unit": "u1", "req": { "p1": 0, "p2": 0 }, "cap": ["tk"] }))
            .await
            .unwrap();
        assert_eq!(v_open["success"], true);
        let v_gcs = Udp::bind("127.0.0.1").await;
        v_gcs.send(port_of(&v_open["ms"], "socket2"), "gcs-hello").await;
        assert!(wait_for(|| async { !v_relay.pairs.list(None).await[0]["socket2"]["peer"].is_null() }, 2000).await);
        TokenEnv { relay: v_relay, x: v_x, ms: v_open["ms"].clone(), gcs: v_gcs }
    }

    fn tk(&self) -> &str {
        self.ms["tk"].as_str().unwrap()
    }

    fn s1(&self) -> u16 {
        port_of(&self.ms, "socket1")
    }

    async fn unit_pin(&self) -> Value {
        self.relay.pairs.list(None).await[0]["pinned"]["unit"].clone()
    }

    /// unit -> GCS: true if p_text reached the GCS.
    async fn reaches_gcs(&self, p_unit: &Udp, p_text: &str) -> bool {
        p_unit.send(self.s1(), p_text).await;
        self.gcs.got(p_text, 300).await
    }

    async fn stop(self) {
        self.x.close().await;
        self.relay.stop().await;
    }
}

#[tokio::test]
async fn open_with_cap_tk_returns_a_22_char_base64url_token_without_cap_there_is_none() {
    let v_relay = start_relay(json!({}), RelayDeps::default()).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_tk = v_x.request("open", json!({ "account": "A", "unit": "u1", "req": {}, "cap": ["tk"] })).await.unwrap();
    assert!(is_token(&v_tk["ms"]["tk"]), "{}", v_tk);
    assert_eq!(hello(v_tk["ms"]["tk"].as_str().unwrap()).len(), 4 + 16);

    // the same pair keeps its token on a re-open
    let v_again = v_x.request("open", json!({ "account": "A", "unit": "u1", "req": {}, "cap": ["tk"] })).await.unwrap();
    assert_eq!(v_again["ms"]["tk"], v_tk["ms"]["tk"]);

    let v_plain = v_x.request("open", open_ms("u2")).await.unwrap();
    assert_eq!(v_plain["success"], true);
    assert!(v_plain["ms"].get("tk").is_none());
    assert_eq!(row(&v_relay.pairs, "u2").await["pinned"]["unit"], json!({ "mode": "open" }));

    // a tokenless pair gets a token once its unit advertises cap tk
    let v_upgraded =
        v_x.request("open", json!({ "account": "A", "unit": "u2", "req": {}, "cap": ["tk"] })).await.unwrap();
    assert!(is_token(&v_upgraded["ms"]["tk"]));
    assert_eq!(v_upgraded["ms"]["pair_id"], v_plain["ms"]["pair_id"]);
    v_x.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn nothing_from_socket1_is_forwarded_before_a_hello_afterwards_only_the_pinned_source_is() {
    let v_env = TokenEnv::setup(json!({})).await;
    let v_drone = Udp::bind("127.0.0.1").await;
    let v_evil = Udp::bind("127.0.0.2").await;

    assert!(!v_env.reaches_gcs(&v_drone, "early-telemetry").await);
    assert_eq!(rejected(&v_env.relay.pairs, "unit_unpinned").await, 1);

    v_drone.send(v_env.s1(), hello(v_env.tk())).await;
    assert!(wait_for(|| async { v_env.unit_pin().await["ip"] == "127.0.0.1" }, 2000).await);
    assert_eq!(v_env.unit_pin().await, json!({ "mode": "token", "ip": "127.0.0.1", "port": v_drone.port() }));
    sleep_ms(50).await;
    assert!(!v_env.gcs.any(|m| m.starts_with(b"DEU1")), "hello is never forwarded");

    assert!(v_env.reaches_gcs(&v_drone, "telemetry").await);
    assert!(!v_env.reaches_gcs(&v_evil, "forged").await);
    assert_eq!(rejected(&v_env.relay.pairs, "unit_unpinned").await, 2);

    // GCS -> drone goes to the pinned source; the forger did not hijack it
    v_env.gcs.send(port_of(&v_env.ms, "socket2"), "command").await;
    assert!(v_drone.got("command", 2000).await);
    assert!(!v_evil.has("command"));
    v_env.stop().await;
}

#[tokio::test]
async fn a_hello_with_a_wrong_token_is_dropped_and_does_not_re_pin_a_valid_hello_from_a_new_port_re_pins() {
    let v_env = TokenEnv::setup(json!({})).await;
    let v_drone = Udp::bind("127.0.0.1").await;
    v_drone.send(v_env.s1(), hello(v_env.tk())).await;
    assert!(wait_for(|| async { v_env.unit_pin().await.get("ip").is_some() }, 2000).await);

    let v_evil = Udp::bind("127.0.0.2").await;
    let mut v_wrong = hello(v_env.tk());
    v_wrong[4] ^= 0xff;
    v_evil.send(v_env.s1(), &v_wrong).await;
    v_evil.send(v_env.s1(), b"DEU1short").await;
    assert!(wait_for(|| async { rejected(&v_env.relay.pairs, "unit_bad_hello").await == 2 }, 2000).await);
    assert_eq!(v_env.unit_pin().await["ip"], "127.0.0.1");
    assert!(!v_env.reaches_gcs(&v_evil, "after-bad-hello").await);
    assert!(v_env.reaches_gcs(&v_drone, "still-pinned").await);

    // NAT rebinding: same drone, new source port
    let v_rebound = Udp::bind("127.0.0.1").await;
    v_rebound.send(v_env.s1(), hello(v_env.tk())).await;
    assert!(wait_for(|| async { v_env.unit_pin().await["port"] == v_rebound.port() }, 2000).await);
    assert!(v_env.reaches_gcs(&v_rebound, "from-new-port").await);
    assert!(!v_env.reaches_gcs(&v_drone, "from-old-port").await);
    v_env.gcs.send(port_of(&v_env.ms, "socket2"), "cmd-after-rebind").await;
    assert!(v_rebound.got("cmd-after-rebind", 2000).await);
    v_env.stop().await;
}

#[tokio::test]
async fn peer_reset_side_unit_owner_only_unpins_socket1_until_the_next_valid_hello() {
    let v_env = TokenEnv::setup(json!({})).await;
    let v_y = connect_authed(v_env.relay.port, ClientOpts::id("Y")).await;
    let v_drone = Udp::bind("127.0.0.1").await;
    v_drone.send(v_env.s1(), hello(v_env.tk())).await;
    assert!(wait_for(|| async { v_env.unit_pin().await.get("ip").is_some() }, 2000).await);

    let v_reset_ms = json!({ "account": "A", "unit": "u1", "side": "unit" });
    assert_eq!(v_y.request("peer_reset", v_reset_ms.clone()).await.unwrap()["error"], "not_owner");
    let v_reset = v_env.x.request("peer_reset", v_reset_ms).await.unwrap();
    assert_eq!(v_reset["ms"], json!({ "applied": true }));
    assert_eq!(v_env.unit_pin().await, json!({ "mode": "token" }));
    assert!(!v_env.reaches_gcs(&v_drone, "after-reset").await);

    v_drone.send(v_env.s1(), hello(v_env.tk())).await;
    assert!(wait_for(|| async { v_env.unit_pin().await.get("ip").is_some() }, 2000).await);
    assert!(v_env.reaches_gcs(&v_drone, "after-hello").await);
    v_y.close().await;
    v_env.stop().await;
}

#[tokio::test]
async fn require_unit_token_a_request_without_cap_tk_is_refused_with_token_required() {
    let v_relay = start_relay(json!({ "require_unit_token": true }), RelayDeps::default()).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_old = v_x.request("open", open_ms("old_drone")).await.unwrap();
    assert_eq!(v_old["success"], false);
    assert_eq!(v_old["error"], "token_required");
    assert_eq!(v_old["ms"]["en"], false);
    assert_eq!(v_relay.pairs.stats().await["pairs"], 0);
    assert_eq!(rejected(&v_relay.pairs, "token_required").await, 1);

    let v_new =
        v_x.request("open", json!({ "account": "A", "unit": "new_drone", "req": {}, "cap": ["tk"] })).await.unwrap();
    assert_eq!(v_new["success"], true);
    assert!(is_token(&v_new["ms"]["tk"]));
    v_x.close().await;
    v_relay.stop().await;
}

#[tokio::test]
async fn without_a_token_socket1_keeps_last_sender_behaviour() {
    let v_relay = start_relay(json!({ "gcs_peer_policy": "open" }), RelayDeps::default()).await;
    let v_x = connect_authed(v_relay.port, ClientOpts::id("X")).await;
    let v_open = v_x.request("open", open_ms("u1")).await.unwrap();
    let v_gcs = Udp::bind("127.0.0.1").await;
    let v_a = Udp::bind("127.0.0.1").await;
    let v_b = Udp::bind("127.0.0.2").await;
    v_gcs.send(port_of(&v_open["ms"], "socket2"), "gcs-hello").await;
    wait_for(|| async { !v_relay.pairs.list(None).await[0]["socket2"]["peer"].is_null() }, 2000).await;
    v_a.send(port_of(&v_open["ms"], "socket1"), "from-a").await;
    v_b.send(port_of(&v_open["ms"], "socket1"), "from-b").await;
    assert!(wait_for(|| async { v_gcs.has("from-a") && v_gcs.has("from-b") }, 2000).await);
    assert_eq!(rejected(&v_relay.pairs, "unit_unpinned").await, 0);
    v_x.close().await;
    v_relay.stop().await;
}

/// GL-0106: peer_reject is an owner op taking {ip, secs?}; a stranger's
/// dropped packet pushes gcs_attempt to the owner, rejected sources
/// raise no new attempt.
#[tokio::test]
async fn peer_reject_is_owner_only_rejects_by_ip_and_pushes_gcs_attempt() {
    let v_env = Env::setup("tofu", json!({})).await;
    let v_y = connect_authed(v_env.relay.port, ClientOpts::id("Y")).await;

    let v_denied =
        v_y.request("peer_reject", json!({ "account": "A", "unit": "u1", "ip": "127.0.0.2" })).await.unwrap();
    assert_eq!(v_denied["success"], false);
    assert_eq!(v_denied["error"], "not_owner");
    assert_eq!(
        v_env.x.request("peer_reject", json!({ "account": "A", "unit": "u1" })).await.unwrap()["error"],
        "bad_request"
    );

    // a GCS must hold the pin first - with no pin the stranger would take it
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(port_of(&v_env.ms, "socket2"), "hello").await;
    assert!(
        wait_for(|| async { v_env.row().await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await,
        "gcs pinned"
    );

    // a stranger's dropped datagram pushes gcs_attempt to the owner
    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(port_of(&v_env.ms, "socket2"), "knock").await;
    assert!(
        wait_for(|| async { v_env.x.pushes().iter().any(|m| m["mt"] == "gcs_attempt") }, 2000).await,
        "gcs_attempt pushed"
    );
    let v_ev = v_env.x.pushes().iter().find(|m| m["mt"] == "gcs_attempt").unwrap()["ms"].clone();
    assert_eq!(v_ev["account"], "A");
    assert_eq!(v_ev["unit"], "u1");
    assert_eq!(v_ev["owner"], "X");
    assert_eq!(v_ev["from_ip"], "127.0.0.2");
    assert_eq!(v_ev["from_port"], v_stranger.port() as i64);
    assert_eq!(v_ev["others"], 0);

    let v_ok = v_env.x
        .request("peer_reject", json!({ "account": "A", "unit": "u1", "ip": "127.0.0.2", "secs": 60 }))
        .await
        .unwrap();
    assert_eq!(v_ok["ms"], json!({ "applied": true, "secs": 60.0 }));

    // rejected by IP: the same source and a new port both drop silently
    let v_stranger2 = Udp::bind("127.0.0.2").await;
    v_stranger.send(port_of(&v_env.ms, "socket2"), "knock2").await;
    v_stranger2.send(port_of(&v_env.ms, "socket2"), "knock3").await;
    sleep_ms(300).await;
    let v_pushes = v_env.x.pushes();
    assert_eq!(
        v_pushes.iter().filter(|m| m["mt"] == "gcs_attempt").count(),
        1,
        "rejected sources raise no new attempt"
    );
    v_y.close().await;
    v_env.stop().await;
}

/// GL-0107: peer_switch/peer_kick are owner ops; the approval moves the
/// lock to the waiting request and pushes gcs_switched 'approved', the
/// kick frees it and pushes 'kicked'.
#[tokio::test]
async fn peer_switch_and_peer_kick_are_owner_only_and_push_gcs_switched() {
    let v_env = Env::setup("tofu", json!({})).await;
    let v_y = connect_authed(v_env.relay.port, ClientOpts::id("Y")).await;

    for v_mt in ["peer_switch", "peer_kick"] {
        let v_denied = v_y
            .request(v_mt, json!({ "account": "A", "unit": "u1", "ip": "127.0.0.2", "port": 1 }))
            .await
            .unwrap();
        assert_eq!(v_denied["success"], false);
        assert_eq!(v_denied["error"], "not_owner");
    }
    assert_eq!(
        v_env.x.request("peer_switch", json!({ "account": "A", "unit": "u1" })).await.unwrap()["error"],
        "bad_request"
    );

    // pin a GCS, then a stranger knocks -> its attempt can be approved
    let v_gcs = Udp::bind("127.0.0.1").await;
    v_gcs.send(port_of(&v_env.ms, "socket2"), "hello").await;
    assert!(wait_for(|| async { v_env.row().await["pinned"]["gcs"]["port"] == v_gcs.port() }, 2000).await);
    let v_stranger = Udp::bind("127.0.0.2").await;
    v_stranger.send(port_of(&v_env.ms, "socket2"), "knock").await;
    assert!(wait_for(|| async { v_env.x.pushes().iter().any(|m| m["mt"] == "gcs_attempt") }, 2000).await);

    let v_rep = v_env.x
        .request("peer_switch", json!({ "account": "A", "unit": "u1", "ip": "127.0.0.2", "port": v_stranger.port() }))
        .await
        .unwrap();
    assert_eq!(v_rep["ms"], json!({ "applied": true }));
    assert!(
        wait_for(|| async {
            v_env.x.pushes().iter().any(|m| m["mt"] == "gcs_switched" && m["ms"]["reason"] == "approved")
        }, 2000)
        .await,
        "gcs_switched approved pushed"
    );
    // the request was answered - approving it again is refused
    let v_again = v_env.x
        .request("peer_switch", json!({ "account": "A", "unit": "u1", "ip": "127.0.0.2", "port": v_stranger.port() }))
        .await
        .unwrap();
    assert_eq!(v_again["ms"], json!({ "applied": false }));

    let v_kick = v_env.x.request("peer_kick", json!({ "account": "A", "unit": "u1", "secs": 60 })).await.unwrap();
    assert_eq!(v_kick["ms"], json!({ "applied": true, "secs": 60.0 }));
    assert!(
        wait_for(|| async {
            v_env.x.pushes().iter().any(|m| m["mt"] == "gcs_switched" && m["ms"]["reason"] == "kicked"
                && m["ms"]["from_ip"] == "127.0.0.2")
        }, 2000)
        .await,
        "gcs_switched kicked pushed"
    );
    assert!(v_env.row().await["pinned"]["gcs"].get("ip").is_none(), "lock freed");
    // kicking a freed lock reports applied:false; a missing pair is not_found
    assert_eq!(v_env.x.request("peer_kick", json!({ "account": "A", "unit": "u1" })).await.unwrap()["ms"], json!({ "applied": false }));
    assert_eq!(v_env.x.request("peer_kick", json!({ "account": "A", "unit": "nope" })).await.unwrap()["error"], "not_found");
    v_y.close().await;
    v_env.stop().await;
}

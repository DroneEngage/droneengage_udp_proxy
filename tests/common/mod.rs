//! Helpers shared by the integration tests: an engine/relay on 127.0.0.1, an
//! S2S control client like the comm server's, UDP clients and a fake clock.

#![allow(dead_code)]

use droneengage_udp_proxy::config::{deep_merge, Config};
use droneengage_udp_proxy::relay_pairs::{EngineDeps, HookFactory, RelayPairs};
use droneengage_udp_proxy::s2s_auth;
use droneengage_udp_proxy::{ControlDeps, ControlServer};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

pub const HOST: &str = "127.0.0.1";
pub const SECRET: &str = "test-shared-secret-0123456789abcdef";

/// Each call gets its own block of ports so tests never collide. Blocks stay
/// below the kernel's ephemeral range (32768+), where clients bound to port 0 land.
pub fn port_block(p_size: u16) -> [u16; 2] {
    static NEXT: OnceLock<AtomicU16> = OnceLock::new();
    let v_next = NEXT.get_or_init(|| AtomicU16::new(20000 + rand::thread_rng().gen_range(0..100) * 50));
    let v_lo = v_next.fetch_add(50, Ordering::SeqCst);
    [v_lo, v_lo + p_size - 1]
}

#[derive(Clone)]
pub struct FakeClock(Arc<AtomicI64>);

impl FakeClock {
    pub fn new() -> FakeClock {
        FakeClock(Arc::new(AtomicI64::new(1_000_000)))
    }
    pub fn clock(&self) -> droneengage_udp_proxy::Clock {
        let t = self.0.clone();
        Arc::new(move || t.load(Ordering::SeqCst))
    }
    pub fn advance(&self, p_ms: i64) {
        self.0.fetch_add(p_ms, Ordering::SeqCst);
    }
}

pub async fn sleep_ms(p_ms: u64) {
    tokio::time::sleep(Duration::from_millis(p_ms)).await;
}

/// Polls p_cond every 10 ms until it holds or p_timeout_ms passes.
pub async fn wait_for<F, Fut>(mut p_cond: F, p_timeout_ms: u64) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let v_end = Instant::now() + Duration::from_millis(p_timeout_ms);
    while Instant::now() < v_end {
        if p_cond().await {
            return true;
        }
        sleep_ms(10).await;
    }
    p_cond().await
}

pub fn can_bind(p_port: u16) -> bool {
    std::net::UdpSocket::bind((HOST, p_port)).is_ok()
}

// ----------------------------------------------------------------------
// engine
// ----------------------------------------------------------------------

pub fn engine_config(p_overrides: Value) -> Config {
    let v_base = json!({
        "udp_bind_ip": HOST,
        "public_host": HOST,
        "udp_port_range": port_block(20),
        "allow_fixed_port": true,
        "udp_buffer_bytes": 0,
        "idle_timeout_s": 300,
        "reaper_interval_s": 60,
        "max_pps_per_socket": 0,
        "max_bps_per_socket": 0
    });
    Config::from_value(deep_merge(&v_base, &p_overrides), ".")
}

pub fn make_engine(p_overrides: Value, p_deps: EngineDeps) -> (RelayPairs, Config) {
    let v_cfg = engine_config(p_overrides);
    (RelayPairs::new(&v_cfg, p_deps).unwrap(), v_cfg)
}

pub fn range(p_cfg: &Config) -> (u16, u16) {
    let r = &p_cfg.udp_port_range;
    (r[0].as_u64().unwrap() as u16, r[1].as_u64().unwrap() as u16)
}

pub async fn row(p_pairs: &RelayPairs, p_unit: &str) -> Value {
    p_pairs.list(None).await.into_iter().find(|r| r["unit"] == p_unit).unwrap_or(Value::Null)
}

pub async fn rejected(p_pairs: &RelayPairs, p_reason: &str) -> u64 {
    p_pairs.stats().await["rejected"][p_reason].as_u64().unwrap_or(0)
}

pub fn port_of(p_ms: &Value, p_socket: &str) -> u16 {
    p_ms[p_socket]["port"].as_u64().unwrap() as u16
}

// ----------------------------------------------------------------------
// relay (engine + control server)
// ----------------------------------------------------------------------

pub fn relay_config(p_overrides: Value) -> Config {
    let v_base = json!({
        "server_id": "DE_UdpRelay_test",
        "server_ip": HOST,
        "server_port": 0,
        "enable_SSL": false,
        "s2s_cert_enabled": false,
        "s2s_trusted_server_keys": {},
        "udp_bind_ip": HOST,
        "public_host": HOST,
        "udp_port_range": port_block(20),
        "allow_fixed_port": true,
        "udp_buffer_bytes": 0,
        "idle_timeout_s": 300,
        "reaper_interval_s": 60,
        "owner_grace_s": 120,
        "max_pps_per_socket": 0,
        "max_bps_per_socket": 0
    });
    Config::from_value(deep_merge(&v_base, &p_overrides), ".")
}

#[derive(Default)]
pub struct RelayDeps {
    pub now: Option<droneengage_udp_proxy::Clock>,
    pub hook_factory: Option<HookFactory>,
    pub handshake_timeout_ms: Option<u64>,
    /// false: no de_s2s_shared_secret (cert mode tests)
    pub no_secret_env: bool,
}

pub struct Relay {
    pub config: Config,
    pub pairs: RelayPairs,
    pub control: ControlServer,
    pub port: u16,
}

impl Relay {
    pub async fn stop(&self) {
        self.pairs.shutdown().await;
        self.control.stop().await;
    }
}

/// Starts engine + control server. Shared-secret mode uses SECRET as the
/// de_s2s_shared_secret env value unless p_deps.no_secret_env.
pub async fn start_relay(p_overrides: Value, p_deps: RelayDeps) -> Relay {
    let v_config = relay_config(p_overrides);
    let v_pairs = RelayPairs::new(
        &v_config,
        EngineDeps { now: p_deps.now, hook_factory: p_deps.hook_factory, ..Default::default() },
    )
    .unwrap();
    let v_control = ControlServer::new(
        &v_config,
        v_pairs.clone(),
        ControlDeps {
            log: None,
            handshake_timeout_ms: Some(p_deps.handshake_timeout_ms.unwrap_or(2000)),
            env_secret: if p_deps.no_secret_env { None } else { Some(SECRET.to_string()) },
        },
    );
    let v_port = v_control.start().await.unwrap();
    Relay { config: v_config, pairs: v_pairs, control: v_control, port: v_port }
}

// ----------------------------------------------------------------------
// S2S control client
// ----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Auto,
    None,
    Garbage,
}

pub struct ClientOpts {
    pub id: String,
    pub secret: String,
    pub private_key: Option<SigningKey>,
    pub answer: Answer,
}

impl ClientOpts {
    pub fn id(p_id: &str) -> ClientOpts {
        ClientOpts { id: p_id.to_string(), secret: SECRET.to_string(), private_key: None, answer: Answer::Auto }
    }
}

#[derive(Default)]
struct ClientState {
    pushes: Vec<Value>,
    errors: Vec<String>,
    pending: HashMap<u64, oneshot::Sender<Option<Value>>>,
    authed: Option<bool>,
    closed: bool,
    close_code: Option<u16>,
}

pub struct Client {
    st: Arc<Mutex<ClientState>>,
    tx: mpsc::UnboundedSender<Message>,
    rid: Mutex<u64>,
    task: JoinHandle<()>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Connects like the comm server's client. Returns once connected (not
/// necessarily authenticated); use authed().
pub async fn connect(p_port: u16, p_opts: ClientOpts) -> Client {
    let (v_ws, _) = tokio_tungstenite::connect_async(format!("ws://{}:{}", HOST, p_port)).await.unwrap();
    let (mut v_sink, mut v_source) = v_ws.split();
    let (v_tx, mut v_rx) = mpsc::unbounded_channel::<Message>();
    let v_st = Arc::new(Mutex::new(ClientState::default()));
    let v_st2 = v_st.clone();
    let v_tx2 = v_tx.clone();
    let v_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                v_out = v_rx.recv() => if let Some(m) = v_out {
                    let _ = v_sink.send(m).await;
                },
                v_in = v_source.next() => match v_in {
                    None | Some(Err(_)) => break,
                    Some(Ok(Message::Close(f))) => {
                        v_st2.lock().unwrap().close_code = f.map(|f| u16::from(f.code));
                    }
                    Some(Ok(Message::Text(t))) => {
                        let v_msg: Value = serde_json::from_str(t.as_str()).unwrap();
                        let mut st = v_st2.lock().unwrap();
                        if v_msg["s2s_auth"] == s2s_auth::S2S_AUTH_CHALLENGE {
                            let v_nonce = v_msg["nonce"].as_str().unwrap().to_string();
                            let v_sig = match p_opts.answer {
                                Answer::None => continue,
                                Answer::Garbage => {
                                    let b: [u8; 32] = rand::random();
                                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b)
                                }
                                Answer::Auto if v_msg["method"] == s2s_auth::S2S_AUTH_METHOD_HMAC => {
                                    s2s_auth::hmac_sign(&p_opts.secret, &v_nonce)
                                }
                                Answer::Auto => s2s_auth::sign(p_opts.private_key.as_ref().unwrap(), &v_nonce),
                            };
                            let _ = v_tx2.send(Message::text(s2s_auth::build_response(&v_sig, &p_opts.id)));
                        } else if v_msg["type"] == "auth_success" {
                            st.authed = Some(true);
                        } else if v_msg["type"] == "error" {
                            st.errors.push(v_msg["error"].as_str().unwrap_or("").to_string());
                        } else if let Some(r) = v_msg.get("rid").and_then(Value::as_u64).filter(|r| st.pending.contains_key(r)) {
                            let _ = st.pending.remove(&r).unwrap().send(Some(v_msg));
                        } else {
                            st.pushes.push(v_msg);
                        }
                    }
                    Some(Ok(_)) => {}
                },
            }
        }
        let mut st = v_st2.lock().unwrap();
        st.closed = true;
        st.authed.get_or_insert(false);
        for (_, r) in st.pending.drain() {
            let _ = r.send(None);
        }
    });
    Client { st: v_st, tx: v_tx, rid: Mutex::new(0), task: v_task }
}

pub async fn connect_authed(p_port: u16, p_opts: ClientOpts) -> Client {
    let v_id = p_opts.id.clone();
    let v_client = connect(p_port, p_opts).await;
    assert!(v_client.authed().await, "client {} failed to authenticate", v_id);
    v_client
}

impl Client {
    /// true once auth_success arrived, false if the connection closed first.
    pub async fn authed(&self) -> bool {
        loop {
            if let Some(a) = self.st.lock().unwrap().authed {
                return a;
            }
            sleep_ms(5).await;
        }
    }

    /// Waits for the connection to close; the close code we got, if any.
    pub async fn closed(&self) -> Option<u16> {
        loop {
            {
                let st = self.st.lock().unwrap();
                if st.closed {
                    return st.close_code;
                }
            }
            sleep_ms(5).await;
        }
    }

    pub async fn request(&self, p_mt: &str, p_ms: Value) -> Option<Value> {
        let v_rid = {
            let mut r = self.rid.lock().unwrap();
            *r += 1;
            *r
        };
        let (v_res, v_wait) = oneshot::channel();
        {
            let mut st = self.st.lock().unwrap();
            if st.closed {
                return None;
            }
            st.pending.insert(v_rid, v_res);
        }
        let _ = self.tx.send(Message::text(json!({ "mt": p_mt, "ms": p_ms, "rid": v_rid }).to_string()));
        v_wait.await.ok().flatten()
    }

    pub fn send_text(&self, p_text: &str) {
        let _ = self.tx.send(Message::text(p_text.to_string()));
    }

    pub fn pushes(&self) -> Vec<Value> {
        self.st.lock().unwrap().pushes.clone()
    }

    pub fn errors(&self) -> Vec<String> {
        self.st.lock().unwrap().errors.clone()
    }

    pub async fn close(&self) {
        let _ = self.tx.send(Message::Close(None));
        let _ = tokio::time::timeout(Duration::from_secs(3), self.closed()).await;
    }
}

// ----------------------------------------------------------------------
// UDP clients
// ----------------------------------------------------------------------

pub struct Udp {
    pub sock: Arc<UdpSocket>,
    inbox: Arc<Mutex<Vec<Vec<u8>>>>,
    task: JoinHandle<()>,
}

impl Drop for Udp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Udp {
    pub async fn bind(p_address: &str) -> Udp {
        let v_sock = Arc::new(UdpSocket::bind((p_address, 0)).await.unwrap());
        let v_inbox = Arc::new(Mutex::new(Vec::new()));
        let (s, i) = (v_sock.clone(), v_inbox.clone());
        let v_task = tokio::spawn(async move {
            let mut b = vec![0u8; 65536];
            loop {
                if let Ok((n, _)) = s.recv_from(&mut b).await {
                    i.lock().unwrap().push(b[..n].to_vec());
                }
            }
        });
        Udp { sock: v_sock, inbox: v_inbox, task: v_task }
    }

    pub async fn local() -> Udp {
        Udp::bind(HOST).await
    }

    pub fn port(&self) -> u16 {
        self.sock.local_addr().unwrap().port()
    }

    pub fn addr(&self) -> SocketAddr {
        self.sock.local_addr().unwrap()
    }

    pub async fn send(&self, p_port: u16, p_data: impl AsRef<[u8]>) {
        self.sock.send_to(p_data.as_ref(), (HOST, p_port)).await.unwrap();
    }

    pub fn has(&self, p_data: impl AsRef<[u8]>) -> bool {
        self.inbox.lock().unwrap().iter().any(|m| m.as_slice() == p_data.as_ref())
    }

    pub fn any(&self, p_pred: impl Fn(&[u8]) -> bool) -> bool {
        self.inbox.lock().unwrap().iter().any(|m| p_pred(m))
    }

    /// waits up to p_timeout_ms for p_data
    pub async fn got(&self, p_data: impl AsRef<[u8]>, p_timeout_ms: u64) -> bool {
        let d = p_data.as_ref().to_vec();
        wait_for(|| async { self.has(&d) }, p_timeout_ms).await
    }
}

//! wss control API of the UDP relay server (droneengage_server/wiki/UdpRelayServer.md §2.3).
//!
//! Every connection must pass the S2S handshake first, exactly like
//! droneengage_storage_server: Ed25519 challenge when s2s_cert_enabled,
//! shared-secret HMAC otherwise. No exemption for localhost; a peer that does
//! not answer within the handshake timeout is closed (fail closed).
//!
//! Envelope (storage server's): request {mt, ms, rid}; reply
//! {mt, ms, success, rid, error?, timestamp}; pushes have no rid.
//!
//! Requests: open, close, unit_offline, unit_online, sync, block, list, stats,
//!           peer_allow, peer_reset, peer_change_port.
//! Pushes:   closed {account, unit, owner, reason}, changed {account, unit, owner, socket1, socket2},
//!           gcs_switched {account, unit, owner, from_ip, from_port, reason}.
//!
//! Ownership (§2.4): the authenticated peer's server_id owns the pairs it
//! opens. Only the owner may close / unit_offline / unit_online / sync /
//! peer_allow / peer_reset them;
//! list and block are allowed for any trusted peer. When the owner's last
//! link drops, its pairs keep forwarding for owner_grace_s (RelayPairs).
//! Pushes go to every authenticated peer and carry `owner`, so each comm
//! server acts on its own pairs (list is open to all peers anyway).

use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep_until, Instant};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;

use crate::config::Config;
use crate::relay_pairs::{pair_key, OpenParams, PairEvent, RelayPairs};
use crate::s2s_auth::{self, S2sVerifier};
use crate::util::{is_name, is_true, js_to_string, now_ms};
use crate::{null_log, LogFn};

const MAX_PAYLOAD: usize = 1024 * 1024;
/// how long a peer has to answer our close frame before the socket is dropped
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

const MT_OPEN: &str = "open";
const MT_CLOSE: &str = "close";
const MT_UNIT_OFFLINE: &str = "unit_offline";
const MT_UNIT_ONLINE: &str = "unit_online";
const MT_SYNC: &str = "sync";
const MT_BLOCK: &str = "block";
const MT_LIST: &str = "list";
const MT_STATS: &str = "stats";
const MT_PEER_ALLOW: &str = "peer_allow";
const MT_PEER_RESET: &str = "peer_reset";
const MT_PEER_CHANGE_PORT: &str = "peer_change_port";
const MT_PEER_REJECT: &str = "peer_reject";
const MT_PEER_SWITCH: &str = "peer_switch";
const MT_PEER_KICK: &str = "peer_kick";

const ERR_NOT_OWNER: &str = "not_owner";
const ERR_NOT_FOUND: &str = "not_found";
const ERR_BAD_REQUEST: &str = "bad_request";

/// Optional dependencies of ControlServer.
#[derive(Default)]
pub struct ControlDeps {
    pub log: Option<LogFn>,
    /// default S2S_AUTH_HANDSHAKE_TIMEOUT_MS
    pub handshake_timeout_ms: Option<u64>,
    /// the de_s2s_shared_secret environment variable, if set
    pub env_secret: Option<String>,
}

struct Conn {
    m_tx: UnboundedSender<Message>,
    m_authenticated: bool,
    m_server_id: Option<String>,
}

#[derive(Default)]
struct Table {
    m_conns: HashMap<u64, Conn>,
    /// server_id -> number of authenticated links
    m_owner_links: HashMap<String, usize>,
    m_counter: u64,
}

struct Ctl {
    m_config: Config,
    m_pairs: RelayPairs,
    m_log: LogFn,
    m_handshake_timeout: Duration,
    m_relay_id: String,
    m_env_secret: Option<String>,
    m_verifier: StdMutex<Option<Arc<S2sVerifier>>>,
    m_table: StdMutex<Table>,
}

type Reply = (Value, Option<&'static str>);

fn text(p_value: &Value) -> Message {
    Message::text(p_value.to_string())
}

fn close_frame(p_reason: &'static str) -> Message {
    Message::Close(Some(CloseFrame { code: CloseCode::Policy, reason: p_reason.into() }))
}

/// JavaScript truthiness, for `x || 0`.
fn truthy(p_value: Option<&Value>) -> bool {
    match p_value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0 && !f.is_nan()).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

pub struct ControlServer {
    m: Arc<Ctl>,
    m_listener_id: u64,
    m_accept: StdMutex<Option<JoinHandle<()>>>,
}

impl ControlServer {
    /// @param p_config the configuration
    /// @param p_pairs  the pair engine
    /// @param p_deps   log, handshake_timeout_ms, env_secret
    pub fn new(p_config: &Config, p_pairs: RelayPairs, p_deps: ControlDeps) -> ControlServer {
        let v_ctl = Arc::new(Ctl {
            m_config: p_config.clone(),
            m_pairs: p_pairs.clone(),
            m_log: p_deps.log.unwrap_or_else(null_log),
            m_handshake_timeout: Duration::from_millis(
                p_deps.handshake_timeout_ms.unwrap_or(s2s_auth::S2S_AUTH_HANDSHAKE_TIMEOUT_MS),
            ),
            m_relay_id: p_config.server_id.clone(),
            m_env_secret: p_deps.env_secret,
            m_verifier: StdMutex::new(None),
            m_table: StdMutex::new(Table::default()),
        });
        let v_weak: Weak<Ctl> = Arc::downgrade(&v_ctl);
        let v_listener_id = p_pairs.on(move |p_ev| {
            if matches!(p_ev, PairEvent::Closed { .. } | PairEvent::Changed { .. } | PairEvent::GcsSwitched { .. } | PairEvent::GcsAttempt { .. }) {
                if let Some(v_ctl) = v_weak.upgrade() {
                    v_ctl.broadcast(p_ev.name(), p_ev.to_json());
                }
            }
        });
        ControlServer { m: v_ctl, m_listener_id: v_listener_id, m_accept: StdMutex::new(None) }
    }

    /// Validates the S2S mode and TLS files (errors: fail closed), then listens.
    /// @returns the bound port.
    pub async fn start(&self) -> Result<u16, String> {
        let v_verifier = S2sVerifier::from_config(&self.m.m_config, self.m.m_env_secret.as_deref(), &*self.m.m_log)?;
        *self.m.m_verifier.lock().unwrap() = Some(Arc::new(v_verifier));
        let v_tls = if self.m.m_config.enable_ssl { Some(self.tls_acceptor()?) } else { None };
        let v_addr = format!("{}:{}", self.m.m_config.server_ip, self.m.m_config.server_port);
        let v_listener = TcpListener::bind(&v_addr).await.map_err(|e| format!("listen {}: {}", v_addr, e))?;
        let v_port = v_listener.local_addr().map_err(|e| e.to_string())?.port();
        let v_ctl = self.m.clone();
        *self.m_accept.lock().unwrap() = Some(tokio::spawn(accept_loop(v_ctl, v_listener, v_tls)));
        Ok(v_port)
    }

    /// Stops listening and drops every control connection.
    pub async fn stop(&self) {
        self.m.m_pairs.off(self.m_listener_id);
        let v_accept = self.m_accept.lock().unwrap().take();
        if let Some(t) = v_accept {
            // dropping the accept loop's JoinSet terminates every connection
            t.abort();
            let _ = t.await;
        }
        self.m.m_table.lock().unwrap().m_conns.clear();
    }

    fn tls_acceptor(&self) -> Result<TlsAcceptor, String> {
        let c = &self.m.m_config;
        let v_cert = c.resolve(c.ssl_cert_file.as_deref().unwrap_or(""));
        let v_key = c.resolve(c.ssl_key_file.as_deref().unwrap_or(""));
        if c.ssl_cert_file.is_none() || !v_cert.is_file() {
            return Err(format!("SSL certificate file not found: {}", v_cert.display()));
        }
        if c.ssl_key_file.is_none() || !v_key.is_file() {
            return Err(format!("SSL key file not found: {}", v_key.display()));
        }
        let v_certs = CertificateDer::pem_file_iter(&v_cert)
            .and_then(|it| it.collect::<Result<Vec<_>, _>>())
            .map_err(|e| format!("invalid SSL certificate file {}: {}", v_cert.display(), e))?;
        let v_private = PrivateKeyDer::from_pem_file(&v_key)
            .map_err(|e| format!("invalid SSL key file {}: {}", v_key.display(), e))?;
        let v_provider = Arc::new(rustls::crypto::ring::default_provider());
        let v_server = rustls::ServerConfig::builder_with_provider(v_provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(v_certs, v_private)
            .map_err(|e| format!("SSL certificate/key rejected: {}", e))?;
        Ok(TlsAcceptor::from(Arc::new(v_server)))
    }
}

async fn accept_loop(p_ctl: Arc<Ctl>, p_listener: TcpListener, p_tls: Option<TlsAcceptor>) {
    let mut v_conns = JoinSet::new();
    loop {
        while v_conns.try_join_next().is_some() {}
        let (v_stream, v_addr) = match p_listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                (p_ctl.m_log)(&format!("control server error: {}", e));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let v_ctl = p_ctl.clone();
        let v_tls = p_tls.clone();
        v_conns.spawn(async move {
            match v_tls {
                Some(v_acceptor) => match v_acceptor.accept(v_stream).await {
                    Ok(s) => serve(v_ctl, s, v_addr).await,
                    Err(e) => (v_ctl.m_log)(&format!("control connection from {} TLS error: {}", v_addr, e)),
                },
                None => serve(v_ctl, v_stream, v_addr).await,
            }
        });
    }
}

// ----------------------------------------------------------------------
// connections and handshake
// ----------------------------------------------------------------------

async fn serve<S>(p_ctl: Arc<Ctl>, p_stream: S, p_addr: SocketAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let v_ws_config = WebSocketConfig::default().max_message_size(Some(MAX_PAYLOAD)).max_frame_size(Some(MAX_PAYLOAD));
    let v_ws = match tokio_tungstenite::accept_async_with_config(p_stream, Some(v_ws_config)).await {
        Ok(w) => w,
        Err(e) => {
            (p_ctl.m_log)(&format!("control connection from {} rejected: {}", p_addr, e));
            return;
        }
    };
    let (mut v_sink, mut v_source) = v_ws.split();
    let (v_tx, mut v_rx) = unbounded_channel::<Message>();
    let v_nonce = s2s_auth::generate_nonce();
    let v_id = {
        let mut t = p_ctl.m_table.lock().unwrap();
        t.m_counter += 1;
        let v_id = t.m_counter;
        t.m_conns.insert(v_id, Conn { m_tx: v_tx.clone(), m_authenticated: false, m_server_id: None });
        v_id
    };
    (p_ctl.m_log)(&format!("control connection {} from {}", v_id, p_addr.ip()));

    let v_method = p_ctl.verifier().map(|v| v.method());
    let _ = v_tx.send(Message::text(s2s_auth::build_challenge(&v_nonce, v_method)));

    let mut v_auth_deadline = Some(Instant::now() + p_ctl.m_handshake_timeout);
    let mut v_close_deadline: Option<Instant> = None;
    let v_far = Instant::now() + Duration::from_secs(86400 * 365);
    loop {
        tokio::select! {
            v_in = v_source.next() => match v_in {
                None | Some(Err(_)) => break,
                Some(Ok(Message::Text(t))) => p_ctl.on_message(v_id, &v_nonce, t.as_bytes()).await,
                Some(Ok(Message::Binary(b))) => p_ctl.on_message(v_id, &v_nonce, &b).await,
                // ping/pong and the peer's close are answered by tungstenite while reading
                Some(Ok(_)) => {}
            },
            v_out = v_rx.recv(), if v_close_deadline.is_none() => {
                let Some(v_msg) = v_out else { break };
                let v_is_close = matches!(v_msg, Message::Close(_));
                if v_sink.send(v_msg).await.is_err() {
                    break;
                }
                if v_is_close {
                    v_close_deadline = Some(Instant::now() + CLOSE_TIMEOUT);
                }
            },
            _ = sleep_until(v_auth_deadline.unwrap_or(v_far)), if v_auth_deadline.is_some() => {
                v_auth_deadline = None;
                if !p_ctl.is_authenticated(v_id) {
                    (p_ctl.m_log)(&format!("S2S auth timeout for control connection {}", v_id));
                    let _ = v_tx.send(close_frame("Auth timeout"));
                }
            },
            _ = sleep_until(v_close_deadline.unwrap_or(v_far)), if v_close_deadline.is_some() => break,
        }
    }
    p_ctl.on_close(v_id).await;
}

impl Ctl {
    fn verifier(&self) -> Option<Arc<S2sVerifier>> {
        self.m_verifier.lock().unwrap().clone()
    }

    fn is_authenticated(&self, p_id: u64) -> bool {
        self.m_table.lock().unwrap().m_conns.get(&p_id).map(|c| c.m_authenticated).unwrap_or(false)
    }

    /// The authenticated server_id of a connection.
    fn server_id(&self, p_id: u64) -> Option<String> {
        let t = self.m_table.lock().unwrap();
        t.m_conns.get(&p_id).filter(|c| c.m_authenticated).and_then(|c| c.m_server_id.clone())
    }

    fn has_owner_link(&self, p_owner: &str) -> bool {
        self.m_table.lock().unwrap().m_owner_links.contains_key(p_owner)
    }

    async fn on_close(&self, p_id: u64) {
        let v_lost = {
            let mut t = self.m_table.lock().unwrap();
            let Some(v_conn) = t.m_conns.remove(&p_id) else { return };
            if !v_conn.m_authenticated {
                return;
            }
            let v_server_id = v_conn.m_server_id.unwrap_or_default();
            let v_left = t.m_owner_links.get(&v_server_id).copied().unwrap_or(1).saturating_sub(1);
            if v_left > 0 {
                t.m_owner_links.insert(v_server_id, v_left);
                return;
            }
            t.m_owner_links.remove(&v_server_id);
            v_server_id
        };
        self.m_pairs.owner_lost(&v_lost).await;
        (self.m_log)(&format!("owner {} link lost; its pairs keep forwarding for owner_grace_s", v_lost));
    }

    async fn on_auth_response(&self, p_id: u64, p_nonce: &str, p_env: &Value) {
        if self.is_authenticated(p_id) {
            return;
        }
        let v_id = p_env.get("id");
        let v_valid =
            is_name(v_id) && self.verifier().map(|v| v.verify(p_nonce, p_env.get("sig"), v_id)).unwrap_or(false);
        if !v_valid {
            (self.m_log)(&format!("S2S auth failed for control connection {}", p_id));
            self.send(p_id, &json!({ "type": "error", "error": "Invalid signature", "timestamp": now_ms() }));
            self.send_raw(p_id, close_frame("Authentication failed"));
            return;
        }
        let v_server_id = js_to_string(v_id.unwrap());
        {
            let mut t = self.m_table.lock().unwrap();
            let Some(v_conn) = t.m_conns.get_mut(&p_id) else { return };
            v_conn.m_authenticated = true;
            v_conn.m_server_id = Some(v_server_id.clone());
            *t.m_owner_links.entry(v_server_id.clone()).or_insert(0) += 1;
        }
        (self.m_log)(&format!("control connection {} authenticated as {}", p_id, v_server_id));
        self.send(
            p_id,
            &json!({ "type": "auth_success", "connectionId": p_id, "relay_id": self.m_relay_id, "timestamp": now_ms() }),
        );
        // after auth_success, so `changed` pushes for restored leases follow it
        self.m_pairs.owner_back(&v_server_id).await;
    }

    async fn on_message(&self, p_id: u64, p_nonce: &str, p_data: &[u8]) {
        if let Some(v_env) = s2s_auth::parse_envelope(p_data) {
            if v_env.get("s2s_auth").and_then(Value::as_str) == Some(s2s_auth::S2S_AUTH_RESPONSE) {
                self.on_auth_response(p_id, p_nonce, &v_env).await;
            }
            return;
        }
        let Some(v_server_id) = self.server_id(p_id) else {
            self.send(p_id, &json!({ "type": "error", "error": "Not authenticated", "timestamp": now_ms() }));
            self.send_raw(p_id, close_frame("Authentication required"));
            return;
        };
        let v_msg = match serde_json::from_slice::<Value>(p_data) {
            Ok(v @ (Value::Object(_) | Value::Array(_))) => v,
            _ => {
                self.send(p_id, &json!({ "type": "error", "error": "Invalid message format", "timestamp": now_ms() }));
                return;
            }
        };
        let (v_ms, v_error) = self.handle_request(&v_server_id, &v_msg).await;
        self.reply(p_id, &v_msg, v_ms, v_error);
    }

    // ------------------------------------------------------------------
    // requests
    // ------------------------------------------------------------------

    async fn handle_request(&self, p_server_id: &str, p_msg: &Value) -> Reply {
        let v_ms = match p_msg.get("ms") {
            Some(v @ Value::Object(_)) => v.clone(),
            _ => json!({}),
        };
        let fn_names = || is_name(v_ms.get("account")) && is_name(v_ms.get("unit"));
        match p_msg.get("mt").and_then(Value::as_str).unwrap_or("") {
            MT_OPEN => self.open(p_server_id, &v_ms).await,
            v_mt @ (MT_CLOSE | MT_UNIT_OFFLINE | MT_UNIT_ONLINE | MT_PEER_ALLOW | MT_PEER_RESET | MT_PEER_CHANGE_PORT | MT_PEER_REJECT | MT_PEER_SWITCH | MT_PEER_KICK) => {
                self.owner_op(p_server_id, &v_ms, v_mt).await
            }
            MT_SYNC => self.sync(p_server_id, &v_ms).await,
            MT_BLOCK => {
                if !fn_names() {
                    return (json!({}), Some(ERR_BAD_REQUEST));
                }
                let v_res = self.m_pairs.block(&v_ms["account"], &v_ms["unit"], is_true(v_ms.get("blocked"))).await;
                (v_res, None)
            }
            MT_LIST => {
                let v_pairs = self.m_pairs.list(v_ms.get("account")).await;
                (json!({ "relay_id": self.m_relay_id, "pairs": v_pairs }), None)
            }
            MT_STATS => {
                let mut v_out = Map::new();
                v_out.insert("relay_id".into(), json!(self.m_relay_id));
                if let Value::Object(m) = self.m_pairs.stats().await {
                    v_out.extend(m);
                }
                (Value::Object(v_out), None)
            }
            _ => (json!({}), Some("unknown_mt")),
        }
    }

    /// Unknown ms fields (e.g. cap, gcs_ips) are passed to the pair policy
    /// hook as opts; fields the hook adds (e.g. tk) come back in the reply.
    /// A unit that is still owned by another live, online comm server can't
    /// be taken over (not_owner); otherwise (owner link lost, unit offline)
    /// the new opener becomes the owner.
    async fn open(&self, p_server_id: &str, p_ms: &Value) -> Reply {
        if !is_name(p_ms.get("account")) || !is_name(p_ms.get("unit")) {
            return (json!({ "en": false }), Some(ERR_BAD_REQUEST));
        }
        let (v_account, v_unit) = (&p_ms["account"], &p_ms["unit"]);
        if let Some(v_info) = self.m_pairs.get_pair_info(v_account, v_unit).await {
            if let Some(v_owner) = v_info.owner.as_deref() {
                if v_owner != p_server_id && self.has_owner_link(v_owner) && v_info.online {
                    return (json!({ "en": false }), Some(ERR_NOT_OWNER));
                }
            }
        }
        let v_req = p_ms.get("req").filter(|r| r.is_object()).cloned().unwrap_or_else(|| json!({}));
        let fn_port = |k: &str| if truthy(v_req.get(k)) { v_req[k].clone() } else { json!(0) };
        let v_params = OpenParams {
            account: v_account.clone(),
            group: p_ms.get("group").cloned(),
            unit: v_unit.clone(),
            owner: Some(p_server_id.to_string()),
            p1: fn_port("p1"),
            p2: fn_port("p2"),
            opts: p_ms.clone(),
        };
        let v_res = self.m_pairs.open(v_params).await;
        if v_res.get("en") != Some(&Value::Bool(true)) {
            let v_error: &'static str = match v_res.get("error").and_then(Value::as_str) {
                Some("no_ports") => "no_ports",
                Some("token_required") => "token_required",
                Some("bad_request") => ERR_BAD_REQUEST,
                Some("recreate_failed") => "recreate_failed",
                Some("shutdown") => "shutdown",
                _ => "open_failed",
            };
            return (v_res, Some(v_error));
        }
        let mut v_out = Map::new();
        v_out.insert("relay_id".into(), json!(self.m_relay_id));
        if let Value::Object(m) = v_res {
            v_out.extend(m);
        }
        (Value::Object(v_out), None)
    }

    async fn owner_op(&self, p_server_id: &str, p_ms: &Value, p_mt: &str) -> Reply {
        if !is_name(p_ms.get("account")) || !is_name(p_ms.get("unit")) {
            return (json!({}), Some(ERR_BAD_REQUEST));
        }
        let (v_account, v_unit) = (&p_ms["account"], &p_ms["unit"]);
        let Some(v_info) = self.m_pairs.get_pair_info(v_account, v_unit).await else {
            // close is idempotent; anything else on an unknown pair is an error
            return if p_mt == MT_CLOSE { (json!({ "en": false }), None) } else { (json!({}), Some(ERR_NOT_FOUND)) };
        };
        if v_info.owner.as_deref() != Some(p_server_id) {
            return (json!({}), Some(ERR_NOT_OWNER));
        }
        match p_mt {
            MT_CLOSE => (self.m_pairs.close(v_account, v_unit, None).await, None),
            MT_PEER_ALLOW => match p_ms.get("ips") {
                Some(v_ips @ Value::Array(_)) => (self.m_pairs.peer_allow(v_account, v_unit, v_ips).await, None),
                _ => (json!({}), Some(ERR_BAD_REQUEST)),
            },
            MT_PEER_RESET => match p_ms.get("side").and_then(Value::as_str) {
                Some(v_side @ ("gcs" | "unit")) => (self.m_pairs.peer_reset(v_account, v_unit, v_side).await, None),
                _ => (json!({}), Some(ERR_BAD_REQUEST)),
            },
            MT_PEER_CHANGE_PORT => (self.m_pairs.peer_change_port(v_account, v_unit).await, None),
            MT_PEER_REJECT => match p_ms.get("ip").and_then(Value::as_str) {
                Some(v_ip) => (self.m_pairs.peer_reject(v_account, v_unit, v_ip, p_ms.get("secs")).await, None),
                _ => (json!({}), Some(ERR_BAD_REQUEST)),
            },
            MT_PEER_SWITCH => match p_ms.get("ip").and_then(Value::as_str) {
                Some(v_ip) => (self.m_pairs.peer_switch(v_account, v_unit, v_ip, p_ms.get("port")).await, None),
                _ => (json!({}), Some(ERR_BAD_REQUEST)),
            },
            MT_PEER_KICK => (self.m_pairs.peer_kick(v_account, v_unit, p_ms.get("secs")).await, None),
            MT_UNIT_OFFLINE => {
                self.m_pairs.mark_offline(v_account, v_unit).await;
                (json!({ "applied": true }), None)
            }
            _ => {
                self.m_pairs.mark_online(v_account, v_unit).await;
                (json!({ "applied": true }), None)
            }
        }
    }

    /// sync {units}: the owner's full list of online units, sent after every
    /// (re)connect. Listed units are kept online; the owner's other pairs are
    /// marked offline and idle out. A unit is {account, unit} or a bare unit
    /// name (matches that name in any account the owner has pairs in).
    async fn sync(&self, p_server_id: &str, p_ms: &Value) -> Reply {
        let Some(Value::Array(v_units)) = p_ms.get("units") else {
            return (json!({}), Some(ERR_BAD_REQUEST));
        };
        let mut v_keys = HashSet::new();
        let mut v_names = HashSet::new();
        for v_u in v_units {
            if v_u.is_object() && is_name(v_u.get("account")) && is_name(v_u.get("unit")) {
                v_keys.insert(pair_key(&v_u["account"], &v_u["unit"]));
            } else if is_name(Some(v_u)) {
                v_names.insert(js_to_string(v_u));
            }
        }
        let (v_kept, v_dropped) = self.m_pairs.sync_owner(p_server_id, &v_keys, &v_names).await;
        (json!({ "kept": v_kept, "dropped": v_dropped }), None)
    }

    // ------------------------------------------------------------------
    // output
    // ------------------------------------------------------------------

    fn reply(&self, p_id: u64, p_msg: &Value, p_ms: Value, p_error: Option<&str>) {
        let mut v_env = Map::new();
        if let Some(v_mt) = p_msg.get("mt") {
            v_env.insert("mt".into(), v_mt.clone());
        }
        v_env.insert("ms".into(), p_ms);
        v_env.insert("success".into(), json!(p_error.is_none()));
        v_env.insert("timestamp".into(), json!(now_ms()));
        if let Some(v_rid) = p_msg.get("rid").filter(|r| !r.is_null()) {
            v_env.insert("rid".into(), v_rid.clone());
        }
        if let Some(e) = p_error {
            v_env.insert("error".into(), json!(e));
        }
        self.send(p_id, &Value::Object(v_env));
    }

    fn broadcast(&self, p_mt: &str, p_ms: Value) {
        let v_msg = text(&json!({ "mt": p_mt, "ms": p_ms, "timestamp": now_ms() }));
        let t = self.m_table.lock().unwrap();
        for v_conn in t.m_conns.values().filter(|c| c.m_authenticated) {
            let _ = v_conn.m_tx.send(v_msg.clone());
        }
    }

    fn send(&self, p_id: u64, p_obj: &Value) {
        self.send_raw(p_id, text(p_obj));
    }

    fn send_raw(&self, p_id: u64, p_msg: Message) {
        let t = self.m_table.lock().unwrap();
        if let Some(v_conn) = t.m_conns.get(&p_id) {
            let _ = v_conn.m_tx.send(p_msg);
        }
    }
}

//! Pair engine of the UDP relay server.
//!
//! A pair is two UDP sockets bound inside udp_port_range. A datagram that
//! arrives on socket1 is sent out of socket2 to socket2's peer and the other
//! way round. Peers are learned from inbound traffic by the per-pair policy
//! hook. The default policy (gcs_policy.rs) keeps js_udp_proxy.js's
//! last-sender behaviour on socket1 and pins socket2 per gcs_peer_policy.
//!
//! A hook returns Forward; Consume (handled, e.g. a DEU1 hello: not
//! forwarded, not counted); or Drop(reason), where a reason other than
//! "drop" names the rejected.<reason> counter (e.g. gcs_not_allowed).
//!
//! Pairs are keyed by (account, unit).
//!
//! Events:
//!   closed    {account, unit, owner, reason}  reason: idle | recreate_failed | admin_close | owner_lost
//!   recreated {account, unit, owner, reason, ready}  reason: suspend | not_ready | manual
//!   changed   {account, unit, owner, socket1, socket2}  a restored lease got new ports;
//!             emitted when its owner is back (owner_back)
//!   gcs_switched {account, unit, owner, from_ip, from_port, reason}
//!             the tofu pin moved to a new source by itself;
//!             reason: same_ip | idle
//!
//! With a state store (state_file) every change to a pair's lease is saved,
//! and restore() re-binds the saved leases on start (§2.5).
//!
//! Concurrency (GL-0090): the global async Mutex m_state guards only the
//! pair table and control operations. The per-datagram forwarding state of a
//! pair (sockets, peers, policy, counters, rate windows, blocked) lives in
//! the pair's own PairShared under a std Mutex held directly by the pair's
//! two recv loops, so datagrams on different pairs never share a lock and no
//! String-key lookup happens per datagram. Lock order is m_state -> pair
//! lock, and the data path never takes m_state. A policy change on the data
//! path (a TOFU pin, a unit hello) sets a dirty flag; a debounced flush task
//! collects the leases and writes the state file off the data path, while
//! control-path changes still persist synchronously — either way the file
//! write never happens while holding a lock forwarding needs.
//!
//! Stale recv loops: a socket's generation (m_gen) is bumped when its side
//! closes and again when a new socket attaches, and a closed pair raises
//! m_closed, so a datagram racing close/recreate/reopen is dropped instead
//! of forwarded through a replaced socket or peer.

use indexmap::IndexMap;
use rand::{Rng, RngCore};
use serde_json::{json, Map, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, Weak};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;

use crate::config::Config;
use crate::gcs_policy::{wants_token, GcsPolicy};
use crate::state_store::StateStore;
use crate::util::{js_number, js_parse_int, js_strict_eq, js_to_string};
use crate::{null_log, Clock, LogFn};

pub const SIDE_UNIT: u8 = 1;
pub const SIDE_GCS: u8 = 2;

const RATE_WINDOW_MS: i64 = 1000;
const SUSPEND_FACTOR: i64 = 3;
const DROP_DEFAULT: &str = "drop";
/// debounce for data-path persist: pin/hello changes coalesce into one write
const PERSIST_FLUSH_MS: u64 = 20;

pub const CLOSE_IDLE: &str = "idle";
pub const CLOSE_RECREATE_FAILED: &str = "recreate_failed";
pub const CLOSE_ADMIN: &str = "admin_close";
pub const CLOSE_OWNER_LOST: &str = "owner_lost";

const REJECTED_COUNTERS: [&str; 12] = [
    "rate_limit",
    "policy",
    "blocked",
    "no_peer",
    "no_ports",
    "gcs_not_allowed",
    "gcs_unpinned",
    "gcs_rejected",
    "unit_unpinned",
    "unit_bad_hello",
    "token_required",
    "send_fail",
];

// ----------------------------------------------------------------------
// policy hook interface
// ----------------------------------------------------------------------

/// What a policy hook decided for one inbound datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Forward,
    /// handled by the policy (e.g. a hello): not forwarded, not counted
    Consume,
    /// dropped and counted as rejected.<reason> ("drop" counts as policy)
    Drop(String),
}

impl Verdict {
    pub fn drop(p_reason: &str) -> Verdict {
        Verdict::Drop(p_reason.to_string())
    }
}

/// The pair as seen by its policy: the peers of both sockets, the engine
/// clock, a flag the policy raises when its persisted state changed
/// (state_file), and a flag it raises when the GCS pin moved by itself
/// (gcs_switched).
pub struct PolicyCtx<'a> {
    m_peers: &'a mut [Option<SocketAddr>; 2],
    m_now_ms: i64,
    m_changed: bool,
    m_gcs_switch: Option<String>,
    m_gcs_attempt: Option<(u64, i64)>,
}

impl<'a> PolicyCtx<'a> {
    pub fn new(p_peers: &'a mut [Option<SocketAddr>; 2], p_now_ms: i64) -> Self {
        PolicyCtx { m_peers: p_peers, m_now_ms: p_now_ms, m_changed: false, m_gcs_switch: None, m_gcs_attempt: None }
    }

    /// Engine milliseconds (the Clock given to RelayPairs::new).
    pub fn now_ms(&self) -> i64 {
        self.m_now_ms
    }

    /// p_side: SIDE_UNIT (socket1) or SIDE_GCS (socket2)
    pub fn get_peer(&self, p_side: u8) -> Option<SocketAddr> {
        self.m_peers[(p_side as usize).clamp(1, 2) - 1]
    }

    pub fn set_peer(&mut self, p_side: u8, p_peer: Option<SocketAddr>) {
        self.m_peers[(p_side as usize).clamp(1, 2) - 1] = p_peer;
    }

    pub fn notify_change(&mut self) {
        self.m_changed = true;
    }

    pub fn changed(&self) -> bool {
        self.m_changed
    }

    /// The policy moved the GCS pin on its own (not peer_reset): the engine
    /// emits gcs_switched with this reason and the datagram's source.
    pub fn notify_gcs_switch(&mut self, p_reason: &str) {
        self.m_gcs_switch = Some(p_reason.to_string());
    }

    pub fn gcs_switch(&self) -> Option<&str> {
        self.m_gcs_switch.as_deref()
    }

    /// The policy recorded a new waiting connection attempt (GL-0106):
    /// the engine emits gcs_attempt with the datagram's source, the
    /// count of other sources seen meanwhile and the request's expiry
    /// (engine ms), so a webclient can show a countdown.
    pub fn notify_gcs_attempt(&mut self, p_others: u64, p_until_ms: i64) {
        self.m_gcs_attempt = Some((p_others, p_until_ms));
    }

    pub fn gcs_attempt(&self) -> Option<(u64, i64)> {
        self.m_gcs_attempt
    }
}

/// Per-pair policy. Only `hook` is required.
pub trait PairPolicy: Send {
    /// Called for every inbound datagram that passed the rate limit.
    fn hook(&mut self, p_side: u8, p_from: SocketAddr, p_buf: &[u8], p_ctx: &mut PolicyCtx) -> Verdict;
    /// Extra fields for the open reply (e.g. tk).
    fn reply(&self) -> Map<String, Value> {
        Map::new()
    }
    /// peer_allow
    fn allow(&mut self, _p_ips: &Value, _p_ctx: &mut PolicyCtx) -> bool {
        false
    }
    /// peer_reset ('gcs' | 'unit')
    fn reset(&mut self, _p_side: &str, _p_ctx: &mut PolicyCtx) -> bool {
        false
    }
    /// a later open of the same pair
    fn reopen(&mut self, _p_opts: &Value, _p_ctx: &mut PolicyCtx) {}
    /// state saved with the lease (Null = nothing)
    fn export(&self) -> Value {
        Value::Null
    }
    /// state restored from the lease
    fn import(&mut self, _p_state: &Value, _p_ctx: &mut PolicyCtx) {}
    /// `pinned` in list rows (Null = none)
    fn describe(&self, _p_ctx: &PolicyCtx) -> Value {
        Value::Null
    }
    /// peer_reject {account, unit, ip, secs}: reject an IP until
    /// p_until_ms (engine clock)
    fn reject(&mut self, _p_ip: std::net::IpAddr, _p_until_ms: i64, _p_ctx: &mut PolicyCtx) -> bool {
        false
    }
    /// peer_switch {account, unit, ip, port}: move the GCS lock to
    /// p_addr in one step — only the waiting request's address applies
    fn approve(&mut self, _p_addr: SocketAddr, _p_ctx: &mut PolicyCtx) -> bool {
        false
    }
    /// peer_kick {account, unit, secs}: reject the pinned GCS's IP until
    /// p_until_ms and free the lock; returns the kicked address
    fn kick(&mut self, _p_until_ms: i64, _p_ctx: &mut PolicyCtx) -> Option<SocketAddr> {
        None
    }
}

/// What a hook factory knows about the pair it builds a policy for.
#[derive(Debug, Clone)]
pub struct HookInfo {
    pub account: Value,
    pub group: Option<Value>,
    pub unit: Value,
    pub pair_id: String,
}

/// hookFactory(ctx, opts): builds the policy of a new pair. opts are the open
/// request's fields ({} for a restored lease).
pub type HookFactory = Arc<dyn Fn(&HookInfo, &Value) -> Box<dyn PairPolicy> + Send + Sync>;

// ----------------------------------------------------------------------
// events
// ----------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum PairEvent {
    Closed { account: Value, unit: Value, owner: Option<String>, reason: String },
    Recreated { account: Value, unit: Value, owner: Option<String>, reason: String, ready: bool },
    Changed { account: Value, unit: Value, owner: Option<String>, socket1: Value, socket2: Value },
    GcsSwitched { account: Value, unit: Value, owner: Option<String>, from_ip: String, from_port: u16, reason: String },
    GcsAttempt { account: Value, unit: Value, owner: Option<String>, from_ip: String, from_port: u16, others: u64, until_ms: i64 },
}

impl PairEvent {
    pub fn name(&self) -> &'static str {
        match self {
            PairEvent::Closed { .. } => "closed",
            PairEvent::Recreated { .. } => "recreated",
            PairEvent::Changed { .. } => "changed",
            PairEvent::GcsSwitched { .. } => "gcs_switched",
            PairEvent::GcsAttempt { .. } => "gcs_attempt",
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        let (account, unit, owner) = match self {
            PairEvent::Closed { account, unit, owner, .. }
            | PairEvent::Recreated { account, unit, owner, .. }
            | PairEvent::Changed { account, unit, owner, .. }
            | PairEvent::GcsSwitched { account, unit, owner, .. }
            | PairEvent::GcsAttempt { account, unit, owner, .. } => (account, unit, owner),
        };
        m.insert("account".into(), account.clone());
        m.insert("unit".into(), unit.clone());
        if let Some(o) = owner {
            m.insert("owner".into(), json!(o));
        }
        match self {
            PairEvent::Closed { reason, .. } => {
                m.insert("reason".into(), json!(reason));
            }
            PairEvent::Recreated { reason, ready, .. } => {
                m.insert("reason".into(), json!(reason));
                m.insert("ready".into(), json!(ready));
            }
            PairEvent::Changed { socket1, socket2, .. } => {
                m.insert("socket1".into(), socket1.clone());
                m.insert("socket2".into(), socket2.clone());
            }
            PairEvent::GcsSwitched { from_ip, from_port, reason, .. } => {
                m.insert("from_ip".into(), json!(from_ip));
                m.insert("from_port".into(), json!(from_port));
                m.insert("reason".into(), json!(reason));
            }
            PairEvent::GcsAttempt { from_ip, from_port, others, until_ms, .. } => {
                m.insert("from_ip".into(), json!(from_ip));
                m.insert("from_port".into(), json!(from_port));
                m.insert("others".into(), json!(others));
                m.insert("until_ms".into(), json!(until_ms));
            }
        }
        Value::Object(m)
    }
}

pub type Listener = Arc<dyn Fn(&PairEvent) + Send + Sync>;

// ----------------------------------------------------------------------
// engine
// ----------------------------------------------------------------------

/// Optional dependencies of RelayPairs.
#[derive(Default)]
pub struct EngineDeps {
    /// ms clock, injectable for tests
    pub now: Option<Clock>,
    pub hook_factory: Option<HookFactory>,
    pub log: Option<LogFn>,
    /// default from config.state_file (empty = none)
    pub state_store: Option<StateStore>,
}

/// Parameters of RelayPairs::open.
#[derive(Debug, Clone)]
pub struct OpenParams {
    pub account: Value,
    pub group: Option<Value>,
    pub unit: Value,
    pub owner: Option<String>,
    /// requested ports, 0 = any
    pub p1: Value,
    pub p2: Value,
    /// the open request's fields, passed to the policy hook
    pub opts: Value,
}

impl OpenParams {
    pub fn new(p_account: impl Into<Value>, p_unit: impl Into<Value>) -> OpenParams {
        OpenParams {
            account: p_account.into(),
            group: None,
            unit: p_unit.into(),
            owner: None,
            p1: json!(0),
            p2: json!(0),
            opts: json!({}),
        }
    }

    pub fn owner(mut self, p_owner: &str) -> Self {
        self.owner = Some(p_owner.to_string());
        self
    }

    pub fn group(mut self, p_group: impl Into<Value>) -> Self {
        self.group = Some(p_group.into());
        self
    }

    pub fn ports(mut self, p_p1: impl Into<Value>, p_p2: impl Into<Value>) -> Self {
        self.p1 = p_p1.into();
        self.p2 = p_p2.into();
        self
    }

    pub fn opts(mut self, p_opts: Value) -> Self {
        self.opts = p_opts;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RestoreResult {
    pub restored: u64,
    pub moved: u64,
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairInfo {
    pub owner: Option<String>,
    pub online: bool,
}

#[derive(Default, Clone, Copy)]
struct Counter {
    pkts: u64,
    bytes: u64,
}

impl Counter {
    fn to_json(self) -> Value {
        json!({ "pkts": self.pkts, "bytes": self.bytes })
    }
}

struct Side {
    m_port: u16,
    m_sock: Option<Arc<UdpSocket>>,
    m_task: Option<JoinHandle<()>>,
    /// bumped on attach and on close; a receive task of an older socket is
    /// ignored even if it outlives the abort
    m_gen: u64,
    m_last_access: i64,
    m_rx: Counter,
    m_tx: Counter,
    m_dropped_rate_limit: u64,
    /// send_to failed (e.g. a full send buffer): counted, never in m_tx
    m_dropped_send_fail: u64,
    m_win_start: i64,
    m_win_pkts: u64,
    m_win_bytes: u64,
}

impl Side {
    fn new(p_port: u16) -> Side {
        Side {
            m_port: p_port,
            m_sock: None,
            m_task: None,
            m_gen: 0,
            m_last_access: 0,
            m_rx: Counter::default(),
            m_tx: Counter::default(),
            m_dropped_rate_limit: 0,
            m_dropped_send_fail: 0,
            m_win_start: 0,
            m_win_pkts: 0,
            m_win_bytes: 0,
        }
    }

    /// Stops receiving and retires the generation, so a task that outlives
    /// the abort still drops anything it receives; the socket is closed once
    /// the returned task is gone.
    fn close(&mut self) -> Option<JoinHandle<()>> {
        self.m_gen += 1;
        self.m_sock = None;
        self.m_task.take().inspect(|t| t.abort())
    }
}

/// The per-pair state the data path mutates. Held under a std Mutex that the
/// pair's two recv loops take directly; control operations take it through
/// the pair's Arc. Everything mutable that a datagram, a policy call or a
/// list row touches lives here — the immutable identity stays on Pair.
struct PairShared {
    m_sides: [Side; 2],
    m_peers: [Option<SocketAddr>; 2],
    m_policy: Box<dyn PairPolicy>,
    m_blocked: bool,
    m_ready: bool,
    m_online: bool,
    m_owner: Option<String>,
    m_group: Option<Value>,
    m_last_access: i64,
    /// rejected.<reason> counters of this pair; stats() sums them
    m_rejected: Vec<(String, u64)>,
    /// set when the pair is released; stale recv loops drop, never forward
    m_closed: bool,
}

impl PairShared {
    fn new(p_port1: u16, p_port2: u16, p_owner: Option<String>, p_group: Option<Value>, p_policy: Box<dyn PairPolicy>, p_blocked: bool, p_now: i64) -> PairShared {
        PairShared {
            m_sides: [Side::new(p_port1), Side::new(p_port2)],
            m_peers: [None, None],
            m_policy: p_policy,
            m_blocked: p_blocked,
            m_ready: true,
            m_online: true,
            m_owner: p_owner,
            m_group: p_group,
            m_last_access: p_now,
            m_rejected: REJECTED_COUNTERS.iter().map(|k| (k.to_string(), 0)).collect(),
            m_closed: false,
        }
    }

    fn last_access(&self) -> i64 {
        self.m_last_access.max(self.m_sides[0].m_last_access).max(self.m_sides[1].m_last_access)
    }

    /// Closes both sockets (ports stay reserved); peers are forgotten.
    fn close_sides(&mut self) -> Vec<JoinHandle<()>> {
        self.m_peers = [None, None];
        self.m_sides.iter_mut().filter_map(Side::close).collect()
    }

    fn reject(&mut self, p_reason: &str) {
        add_rejected(&mut self.m_rejected, p_reason, 1);
    }
}

/// The pair: an immutable identity plus the shared forwarding state. Held by
/// the pair table and directly by the pair's recv loops.
struct Pair {
    m_key: String,
    /// distinguishes a replaced pair inside the table (reaper re-checks)
    m_serial: u64,
    m_account: Value,
    m_unit: Value,
    m_pair_id: String,
    m_created: i64,
    m_shared: StdMutex<PairShared>,
}

/// Lock the pair's shared state. A poisoned lock yields the state anyway —
/// same behaviour as the previous async mutex, which is never poisoned.
fn shared_lock(p_pair: &Pair) -> StdMutexGuard<'_, PairShared> {
    p_pair.m_shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// A bound, not yet attached socket.
struct Bound {
    m_port: u16,
    m_sock: std::net::UdpSocket,
}

struct State {
    m_pairs: IndexMap<String, Arc<Pair>>,
    /// ports owned (bound or reserved) by this engine
    m_used_ports: HashSet<u16>,
    /// owner -> time its control link was lost
    m_lost_owners: HashMap<Option<String>, i64>,
    /// owner -> keys whose ports moved at restore
    m_pending_changed: HashMap<Option<String>, Vec<String>>,
    m_reaper: Option<JoinHandle<()>>,
    m_last_tick: i64,
    m_restoring: bool,
    m_next_serial: u64,
    /// rejections of control-path operations (no_ports, token_required) that
    /// are not attributed to a pair; stats() merges them over the per-pair ones
    m_rejected: Vec<(String, u64)>,
}

impl State {
    fn reject(&mut self, p_reason: &str) {
        add_rejected(&mut self.m_rejected, p_reason, 1);
    }
}

/// Bumps the named entry of a rejected-counters list, appending new reasons.
fn add_rejected(p_totals: &mut Vec<(String, u64)>, p_reason: &str, p_n: u64) {
    match p_totals.iter_mut().find(|(k, _)| k == p_reason) {
        Some((_, v)) => *v += p_n,
        None => p_totals.push((p_reason.to_string(), p_n)),
    }
}

struct Engine {
    m_state: Mutex<State>,
    m_now: Clock,
    m_hook_factory: HookFactory,
    m_log: LogFn,
    m_store: Option<Arc<StateStore>>,
    /// raised by the data path when a policy change must reach the state file
    m_persist_needed: AtomicBool,
    m_persist_notify: Arc<Notify>,
    m_listeners: StdMutex<Vec<(u64, Listener)>>,
    m_next_listener: AtomicU64,
    m_shutdown: AtomicBool,

    m_port_lo: u16,
    m_port_hi: u16,
    m_bind_ip: Ipv4Addr,
    m_announce_host: String,
    m_allow_fixed_port: bool,
    m_buffer_bytes: usize,
    m_idle_timeout_ms: i64,
    m_reaper_interval_ms: i64,
    m_owner_grace_ms: i64,
    m_max_pps: f64,
    m_max_bps: f64,
    m_require_unit_token: bool,
    m_gcs_reject_default_ms: i64,
    m_gcs_reject_max_ms: i64,
}

/// `parseInt(p_value, 10)` as a port, or 0.
fn to_port(p_value: Option<&Value>) -> u16 {
    match js_parse_int(p_value) {
        Some(p) if p > 0 && p < 65536 => p as u16,
        _ => 0,
    }
}

/// The (account, unit) key of a pair.
pub fn pair_key(p_account: &Value, p_unit: &Value) -> String {
    format!("{}\u{0}{}", js_to_string(p_account), js_to_string(p_unit))
}

/// Binds one udp4 socket (no SO_REUSEADDR, so a port held by anyone else
/// fails). None on any bind error.
fn bind_socket(p_ip: Ipv4Addr, p_port: u16, p_buffer_bytes: usize) -> Option<std::net::UdpSocket> {
    let v_sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    v_sock.bind(&SocketAddr::from((p_ip, p_port)).into()).ok()?;
    if p_buffer_bytes > 0 {
        // the kernel silently caps to rmem_max / wmem_max
        let _ = v_sock.set_recv_buffer_size(p_buffer_bytes);
        let _ = v_sock.set_send_buffer_size(p_buffer_bytes);
    }
    v_sock.set_nonblocking(true).ok()?;
    Some(v_sock.into())
}

async fn join_all(p_tasks: Vec<JoinHandle<()>>) {
    for t in p_tasks {
        let _ = t.await;
    }
}

fn gcd(p_a: u64, p_b: u64) -> u64 {
    if p_b == 0 { p_a } else { gcd(p_b, p_a % p_b) }
}

fn peer_json(p_peer: &Option<SocketAddr>) -> Value {
    match p_peer {
        Some(a) => json!({ "address": a.ip().to_string(), "port": a.port() }),
        None => Value::Null,
    }
}

/// The pair engine. Cheap to clone; all clones share one engine.
#[derive(Clone)]
pub struct RelayPairs {
    m: Arc<Engine>,
}

impl RelayPairs {
    /// @param p_config the configuration (see server.config)
    /// @param p_deps   now, hook_factory, log, state_store
    pub fn new(p_config: &Config, p_deps: EngineDeps) -> Result<RelayPairs, String> {
        let v_range = match &p_config.udp_port_range {
            Value::Array(a) => a.clone(),
            _ => vec![json!(40000), json!(40999)],
        };
        let v_lo = to_port(v_range.first());
        let v_hi = to_port(v_range.get(1));
        if v_lo == 0 || v_hi < v_lo {
            return Err(format!("invalid udp_port_range {}", Value::Array(v_range)));
        }
        let v_bind_ip: Ipv4Addr = p_config
            .udp_bind_ip
            .parse()
            .map_err(|_| format!("invalid udp_bind_ip {:?} (an IPv4 address is required)", p_config.udp_bind_ip))?;
        let v_log = p_deps.log.unwrap_or_else(null_log);
        let v_store = p_deps.state_store.or_else(|| {
            (!p_config.state_file.is_empty())
                .then(|| StateStore::new(p_config.resolve(&p_config.state_file), Some(v_log.clone())))
        });
        let v_policy_name = p_config.gcs_peer_policy.clone();
        let v_gcs_idle_release_ms = (p_config.gcs_idle_release_s * 1000.0) as i64;
        let v_gcs_cfg = crate::gcs_policy::GcsRejectCfg {
            request_timeout_ms: (p_config.gcs_request_timeout_s * 1000.0) as i64,
            reject_default_ms: (p_config.gcs_reject_default_s * 1000.0) as i64,
            reject_max_ms: (p_config.gcs_reject_max_s * 1000.0) as i64,
            max_rejects: p_config.gcs_max_rejects.max(1) as usize,
        };
        let v_hook_factory = p_deps.hook_factory.unwrap_or_else(|| {
            Arc::new(move |_info: &HookInfo, p_opts: &Value| {
                Box::new(GcsPolicy::new(p_opts, v_policy_name.as_deref(), v_gcs_idle_release_ms, v_gcs_cfg))
                    as Box<dyn PairPolicy>
            })
        });
        let v_announce_host =
            if p_config.udp_bind_ip == "0.0.0.0" { p_config.public_host.clone() } else { p_config.udp_bind_ip.clone() };
        let v_engine = Arc::new(Engine {
            m_state: Mutex::new(State {
                m_pairs: IndexMap::new(),
                m_used_ports: HashSet::new(),
                m_lost_owners: HashMap::new(),
                m_pending_changed: HashMap::new(),
                m_reaper: None,
                m_last_tick: 0,
                m_restoring: false,
                m_next_serial: 1,
                m_rejected: REJECTED_COUNTERS.iter().map(|k| (k.to_string(), 0)).collect(),
            }),
            m_now: p_deps.now.unwrap_or_else(|| Arc::new(crate::util::now_ms)),
            m_hook_factory: v_hook_factory,
            m_log: v_log,
            m_store: v_store.map(Arc::new),
            m_persist_needed: AtomicBool::new(false),
            m_persist_notify: Arc::new(Notify::new()),
            m_listeners: StdMutex::new(Vec::new()),
            m_next_listener: AtomicU64::new(1),
            m_shutdown: AtomicBool::new(false),
            m_port_lo: v_lo,
            m_port_hi: v_hi,
            m_bind_ip: v_bind_ip,
            m_announce_host: v_announce_host,
            m_allow_fixed_port: p_config.allow_fixed_port,
            m_buffer_bytes: p_config.udp_buffer_bytes as usize,
            m_idle_timeout_ms: (p_config.idle_timeout_s * 1000.0) as i64,
            m_reaper_interval_ms: (p_config.reaper_interval_s * 1000.0) as i64,
            m_owner_grace_ms: (p_config.owner_grace_s * 1000.0) as i64,
            m_max_pps: p_config.max_pps_per_socket,
            m_max_bps: p_config.max_bps_per_socket,
            m_require_unit_token: p_config.require_unit_token,
            m_gcs_reject_default_ms: (p_config.gcs_reject_default_s * 1000.0) as i64,
            m_gcs_reject_max_ms: (p_config.gcs_reject_max_s * 1000.0) as i64,
        });
        // debounced state_file flush for changes made on the data path;
        // the task holds only a Weak, so it dies with the engine
        if v_engine.m_store.is_some() {
            let v_weak = Arc::downgrade(&v_engine);
            let v_notify = v_engine.m_persist_notify.clone();
            tokio::spawn(async move {
                loop {
                    v_notify.notified().await;
                    let Some(v_engine) = v_weak.upgrade() else { return };
                    tokio::time::sleep(Duration::from_millis(PERSIST_FLUSH_MS)).await;
                    // shutdown does the last flush itself and wakes this task to end it
                    if v_engine.m_shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    if v_engine.m_persist_needed.swap(false, Ordering::SeqCst) {
                        RelayPairs { m: v_engine }.flush_state().await;
                    }
                }
            });
        }
        Ok(RelayPairs { m: v_engine })
    }

    // ------------------------------------------------------------------
    // events
    // ------------------------------------------------------------------

    /// Registers an event listener; it runs synchronously inside the engine
    /// and must not call back into it. @returns an id for off().
    pub fn on(&self, p_listener: impl Fn(&PairEvent) + Send + Sync + 'static) -> u64 {
        let v_id = self.m.m_next_listener.fetch_add(1, Ordering::Relaxed);
        self.m.m_listeners.lock().unwrap().push((v_id, Arc::new(p_listener)));
        v_id
    }

    pub fn off(&self, p_id: u64) {
        self.m.m_listeners.lock().unwrap().retain(|(id, _)| *id != p_id);
    }

    /// Delivers p_event to every listener.
    pub fn emit(&self, p_event: &PairEvent) {
        let v_listeners: Vec<Listener> = self.m.m_listeners.lock().unwrap().iter().map(|(_, l)| l.clone()).collect();
        for l in v_listeners {
            l(p_event);
        }
    }

    fn log(&self, p_text: &str) {
        (self.m.m_log)(p_text);
    }

    fn now(&self) -> i64 {
        (self.m.m_now)()
    }

    fn is_shutdown(&self) -> bool {
        self.m.m_shutdown.load(Ordering::SeqCst)
    }

    // ------------------------------------------------------------------
    // public API
    // ------------------------------------------------------------------

    /// Opens (or reuses) the pair of (account, unit).
    /// @returns {en:true, socket1, socket2, pair_id, ...hook reply} | {en:false, error}
    pub async fn open(&self, p_params: OpenParams) -> Value {
        let fn_missing = |v: &Value| v.is_null() || v.as_str() == Some("");
        if fn_missing(&p_params.account) || fn_missing(&p_params.unit) {
            return json!({ "en": false, "error": "bad_request" });
        }
        if self.is_shutdown() {
            return json!({ "en": false, "error": "shutdown" });
        }
        let mut st = self.m.m_state.lock().await;
        // shutdown may have emptied the table while this call waited on
        // m_state; a pair created now would never be saved or closed
        if self.is_shutdown() {
            return json!({ "en": false, "error": "shutdown" });
        }
        self.open_locked(&mut st, p_params).await
    }

    pub async fn close(&self, p_account: &Value, p_unit: &Value, p_reason: Option<&str>) -> Value {
        let mut st = self.m.m_state.lock().await;
        self.close_pair(&mut st, &pair_key(p_account, p_unit), p_reason.unwrap_or(CLOSE_ADMIN)).await;
        json!({ "en": false })
    }

    pub async fn block(&self, p_account: &Value, p_unit: &Value, p_blocked: bool) -> Value {
        let st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return json!({ "applied": false });
        };
        {
            shared_lock(&v_pair).m_blocked = p_blocked;
        }
        self.persist(&st);
        json!({ "applied": true })
    }

    pub async fn mark_offline(&self, p_account: &Value, p_unit: &Value) {
        let st = self.m.m_state.lock().await;
        if let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)) {
            shared_lock(v_pair).m_online = false;
        }
    }

    pub async fn mark_online(&self, p_account: &Value, p_unit: &Value) {
        let v_now = self.now();
        let st = self.m.m_state.lock().await;
        if let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)) {
            let mut sh = shared_lock(v_pair);
            sh.m_online = true;
            sh.m_last_access = v_now;
        }
    }

    /// The owner's control link is gone: its pairs keep forwarding for
    /// owner_grace_s, then close with reason owner_lost unless owner_back().
    pub async fn owner_lost(&self, p_owner: &str) {
        let v_now = self.now();
        let mut st = self.m.m_state.lock().await;
        st.m_lost_owners.entry(Some(p_owner.to_string())).or_insert(v_now);
    }

    pub async fn owner_back(&self, p_owner: &str) {
        let v_owner = Some(p_owner.to_string());
        let mut st = self.m.m_state.lock().await;
        st.m_lost_owners.remove(&v_owner);
        let Some(v_moved) = st.m_pending_changed.remove(&v_owner) else {
            return;
        };
        for v_key in v_moved {
            let Some(v_pair) = st.m_pairs.get(&v_key).cloned() else { continue };
            let v_sh = shared_lock(&v_pair);
            if v_sh.m_owner != v_owner {
                continue;
            }
            let v_ev = PairEvent::Changed {
                account: v_pair.m_account.clone(),
                unit: v_pair.m_unit.clone(),
                owner: v_sh.m_owner.clone(),
                socket1: self.socket_config(&v_sh.m_sides[0]),
                socket2: self.socket_config(&v_sh.m_sides[1]),
            };
            drop(v_sh);
            self.emit(&v_ev);
        }
    }

    pub async fn is_owner_lost(&self, p_owner: &str) -> bool {
        self.m.m_state.lock().await.m_lost_owners.contains_key(&Some(p_owner.to_string()))
    }

    /// peer_allow: adds GCS IPs to the pair's allowlist. @returns {applied}
    pub async fn peer_allow(&self, p_account: &Value, p_unit: &Value, p_ips: &Value) -> Value {
        let st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return json!({ "applied": false });
        };
        let (v_changed, v_applied) = {
            let sh = &mut *shared_lock(&v_pair);
            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, self.now());
            let v_applied = sh.m_policy.allow(p_ips, &mut v_ctx);
            (v_ctx.changed(), v_applied)
        };
        if v_changed {
            self.persist(&st);
        }
        json!({ "applied": v_applied })
    }

    /// peer_reset: unpins one side ('gcs' | 'unit'). @returns {applied}
    pub async fn peer_reset(&self, p_account: &Value, p_unit: &Value, p_side: &str) -> Value {
        let st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return json!({ "applied": false });
        };
        let (v_changed, v_applied) = {
            let sh = &mut *shared_lock(&v_pair);
            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, self.now());
            let v_applied = sh.m_policy.reset(p_side, &mut v_ctx);
            (v_ctx.changed(), v_applied)
        };
        if v_changed {
            self.persist(&st);
        }
        json!({ "applied": v_applied })
    }

    /// peer_change_port: moves the pair's GCS socket (socket2) to a new
    /// random free in-range port, so a stray source that keeps sending to
    /// the old port is shaken off. The new port has no lock — it is
    /// first-come with no IP restriction, like after peer_reset 'gcs'.
    /// The unit side (socket1) stays put, so the drone needs no new
    /// address. Emits 'changed' with the new sockets.
    /// @returns {applied} (+ error no_ports when the range is full)
    pub async fn peer_change_port(&self, p_account: &Value, p_unit: &Value) -> Value {
        let mut st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return json!({ "applied": false });
        };
        // bind the new port first: the old socket2 keeps serving if the
        // range turns out to be exhausted
        let Some(v_bound) = self.alloc_and_bind(&mut st, 0) else {
            st.reject("no_ports");
            return json!({ "applied": false, "error": "no_ports" });
        };
        let v_task = {
            let sh = &mut *shared_lock(&v_pair);
            let v_task = sh.m_sides[1].close();
            st.m_used_ports.remove(&sh.m_sides[1].m_port);
            sh.m_sides[1].m_port = v_bound.m_port;
            // the lock does not move with the port
            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, self.now());
            sh.m_policy.reset("gcs", &mut v_ctx);
            v_task
        };
        join_all(v_task.into_iter().collect()).await;
        let v_ok = self.attach_socket(&v_pair, 1, v_bound.m_sock);
        let v_ev = {
            let sh = &mut *shared_lock(&v_pair);
            sh.m_ready &= v_ok;
            PairEvent::Changed {
                account: v_pair.m_account.clone(),
                unit: v_pair.m_unit.clone(),
                owner: sh.m_owner.clone(),
                socket1: self.socket_config(&sh.m_sides[0]),
                socket2: self.socket_config(&sh.m_sides[1]),
            }
        };
        self.persist(&st);
        self.emit(&v_ev);
        json!({ "applied": true })
    }

    /// peer_reject {account, unit, ip, secs}: reject a GCS IP for secs
    /// (default gcs_reject_default_s, capped at gcs_reject_max_s). The
    /// reject list is per pair, matched by IP, and never persisted.
    /// @returns {applied} | {applied:false, error: bad_request}
    pub async fn peer_reject(&self, p_account: &Value, p_unit: &Value, p_ip: &str, p_secs: Option<&Value>) -> Value {
        let st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return json!({ "applied": false });
        };
        let Ok(v_ip) = p_ip.parse::<std::net::IpAddr>() else {
            return json!({ "applied": false, "error": "bad_request" });
        };
        let v_until = self.reject_until(p_secs);
        let v_applied = {
            let sh = &mut *shared_lock(&v_pair);
            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, self.now());
            sh.m_policy.reject(v_ip, v_until, &mut v_ctx)
        };
        json!({ "applied": v_applied, "secs": (v_until - self.now()) as f64 / 1000.0 })
    }

    /// Shared secs parsing for peer_reject/peer_kick: default
    /// gcs_reject_default_s, capped at gcs_reject_max_s.
    fn reject_until(&self, p_secs: Option<&Value>) -> i64 {
        let v_secs = match p_secs {
            Some(v) => {
                let v = js_number(Some(v));
                if v.is_finite() && v > 0.0 { v.min(self.m.m_gcs_reject_max_ms as f64 / 1000.0) } else { self.m.m_gcs_reject_default_ms as f64 / 1000.0 }
            }
            None => self.m.m_gcs_reject_default_ms as f64 / 1000.0,
        };
        self.now() + (v_secs * 1000.0) as i64
    }

    /// peer_switch {account, unit, ip, port}: approve the waiting request
    /// — the lock moves to that address in one step, so no third source
    /// can take it in between. Only the exact waiting address applies;
    /// anything else is {applied:false} and changes nothing.
    /// @returns {applied} | {applied:false, error: bad_request}
    pub async fn peer_switch(&self, p_account: &Value, p_unit: &Value, p_ip: &str, p_port: Option<&Value>) -> Value {
        let st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return json!({ "applied": false });
        };
        let (Ok(v_ip), Some(v_port)) = (p_ip.parse::<std::net::IpAddr>(), p_port.and_then(|v| v.as_u64())) else {
            return json!({ "applied": false, "error": "bad_request" });
        };
        if v_port == 0 || v_port > u16::MAX as u64 {
            return json!({ "applied": false, "error": "bad_request" });
        }
        let v_addr = SocketAddr::new(v_ip, v_port as u16);
        let (v_applied, v_changed, v_switch) = {
            let sh = &mut *shared_lock(&v_pair);
            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, self.now());
            let v_applied = sh.m_policy.approve(v_addr, &mut v_ctx);
            (v_applied, v_ctx.changed(), v_ctx.gcs_switch().map(str::to_string))
        };
        if v_changed {
            self.persist_needed();
        }
        if let Some(v_reason) = v_switch {
            self.emit(&PairEvent::GcsSwitched {
                account: p_account.clone(),
                unit: p_unit.clone(),
                owner: shared_lock(&v_pair).m_owner.clone(),
                from_ip: v_addr.ip().to_string(),
                from_port: v_addr.port(),
                reason: v_reason,
            });
        }
        json!({ "applied": v_applied })
    }

    /// peer_kick {account, unit, secs?}: reject the current GCS's IP for
    /// secs (default gcs_reject_default_s, capped at gcs_reject_max_s)
    /// and free the lock, so the next other source can take it.
    /// @returns {applied} (false when the pair or the pin is absent)
    pub async fn peer_kick(&self, p_account: &Value, p_unit: &Value, p_secs: Option<&Value>) -> Value {
        let st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return json!({ "applied": false });
        };
        let v_until = self.reject_until(p_secs);
        let (v_kicked, v_changed, v_switch) = {
            let sh = &mut *shared_lock(&v_pair);
            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, self.now());
            let v_kicked = sh.m_policy.kick(v_until, &mut v_ctx);
            (v_kicked, v_ctx.changed(), v_ctx.gcs_switch().map(str::to_string))
        };
        let Some(v_old) = v_kicked else { return json!({ "applied": false }) };
        if v_changed {
            self.persist_needed();
        }
        if let Some(v_reason) = v_switch {
            self.emit(&PairEvent::GcsSwitched {
                account: p_account.clone(),
                unit: p_unit.clone(),
                owner: shared_lock(&v_pair).m_owner.clone(),
                from_ip: v_old.ip().to_string(),
                from_port: v_old.port(),
                reason: v_reason,
            });
        }
        json!({ "applied": true, "secs": (v_until - self.now()) as f64 / 1000.0 })
    }

    /// @returns {owner, online} of the pair, or None.
    pub async fn get_pair_info(&self, p_account: &Value, p_unit: &Value) -> Option<PairInfo> {
        let st = self.m.m_state.lock().await;
        st.m_pairs.get(&pair_key(p_account, p_unit)).map(|p| {
            let sh = shared_lock(p);
            PairInfo { owner: sh.m_owner.clone(), online: sh.m_online }
        })
    }

    /// sync: the owner's listed units (by key, or bare unit names) are marked
    /// online, its other pairs offline. @returns (kept, dropped) as {account, unit}.
    pub async fn sync_owner(
        &self,
        p_owner: &str,
        p_keys: &HashSet<String>,
        p_names: &HashSet<String>,
    ) -> (Vec<Value>, Vec<Value>) {
        let v_now = self.now();
        let st = self.m.m_state.lock().await;
        let mut v_kept = Vec::new();
        let mut v_dropped = Vec::new();
        for v_pair in st.m_pairs.values() {
            let mut sh = shared_lock(v_pair);
            if sh.m_owner.as_deref() != Some(p_owner) {
                continue;
            }
            let v_ref = json!({ "account": v_pair.m_account, "unit": v_pair.m_unit });
            if p_keys.contains(&v_pair.m_key) || p_names.contains(&js_to_string(&v_pair.m_unit)) {
                sh.m_online = true;
                sh.m_last_access = v_now;
                v_kept.push(v_ref);
            } else {
                sh.m_online = false;
                v_dropped.push(v_ref);
            }
        }
        (v_kept, v_dropped)
    }

    /// Closes and rebinds the pair on the same ports, keeping the block.
    /// @returns {en, ready}
    pub async fn recreate(&self, p_account: &Value, p_unit: &Value) -> Value {
        let v_key = pair_key(p_account, p_unit);
        let mut st = self.m.m_state.lock().await;
        if !st.m_pairs.contains_key(&v_key) {
            return json!({ "en": false, "error": "not_found" });
        }
        let v_ready = self.recreate_pair(&mut st, &v_key, "manual").await;
        json!({ "en": true, "ready": v_ready })
    }

    /// list rows, optionally of one account.
    pub async fn list(&self, p_account: Option<&Value>) -> Vec<Value> {
        let st = self.m.m_state.lock().await;
        let v_account = p_account.filter(|a| !a.is_null());
        st.m_pairs
            .values()
            .filter(|p| v_account.map(|a| js_strict_eq(&p.m_account, a)).unwrap_or(true))
            .map(|p| self.row(p))
            .collect()
    }

    pub async fn stats(&self) -> Value {
        let st = self.m.m_state.lock().await;
        let v_size = (self.m.m_port_hi - self.m.m_port_lo) as usize + 1;
        let mut v_totals: Vec<(String, u64)> = st.m_rejected.clone();
        for v_pair in st.m_pairs.values() {
            let sh = shared_lock(v_pair);
            for (k, v) in &sh.m_rejected {
                add_rejected(&mut v_totals, k, *v);
            }
        }
        let v_rejected: Map<String, Value> = v_totals.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        json!({
            "pairs": st.m_pairs.len(),
            "ports_free": v_size - st.m_used_ports.len(),
            "rejected": v_rejected,
        })
    }

    /// Runs one reaper pass. Called by the timer; public so tests can drive it
    /// with a fake clock.
    pub async fn reap(&self) {
        if self.is_shutdown() {
            return;
        }
        let mut st = self.m.m_state.lock().await;
        if self.is_shutdown() {
            return;
        }
        self.reap_locked(&mut st).await;
        if st.m_pairs.is_empty() {
            Self::stop_reaper(&mut st);
        }
    }

    /// True while the reaper timer runs (it stops when no pairs are left).
    pub async fn reaper_running(&self) -> bool {
        self.m.m_state.lock().await.m_reaper.is_some()
    }

    /// Closes every pair without emitting events (the next start restores
    /// them from the state file). The leases are saved once forwarding has
    /// stopped and before the table empties, so a pin learned up to the last
    /// datagram reaches the file; a later shutdown has no pairs and saves
    /// nothing, so it cannot overwrite them.
    pub async fn shutdown(&self) {
        self.m.m_shutdown.store(true, Ordering::SeqCst);
        self.m.m_persist_notify.notify_one();
        let mut st = self.m.m_state.lock().await;
        Self::stop_reaper(&mut st);
        let v_pairs: Vec<Arc<Pair>> = st.m_pairs.values().cloned().collect();
        for v_pair in &v_pairs {
            Self::release_pair(&mut st, v_pair).await;
        }
        if !v_pairs.is_empty() {
            self.save_off_path(&st).await;
        }
        st.m_pairs.clear();
    }

    /// Test helper: closes one socket of a pair underneath the engine, as if
    /// it died, and marks the pair not ready. p_side: 1 or 2.
    #[doc(hidden)]
    pub async fn break_socket(&self, p_account: &Value, p_unit: &Value, p_side: u8) -> bool {
        let st = self.m.m_state.lock().await;
        let Some(v_pair) = st.m_pairs.get(&pair_key(p_account, p_unit)).cloned() else {
            return false;
        };
        let v_idx = (p_side as usize).clamp(1, 2) - 1;
        let v_task = {
            let mut sh = shared_lock(&v_pair);
            let v_task = sh.m_sides[v_idx].close();
            sh.m_peers[v_idx] = None;
            sh.m_ready = false;
            v_task
        };
        join_all(v_task.into_iter().collect()).await;
        true
    }

    // ------------------------------------------------------------------
    // open / close
    // ------------------------------------------------------------------

    async fn open_locked(&self, st: &mut State, p_params: OpenParams) -> Value {
        let v_key = pair_key(&p_params.account, &p_params.unit);
        let v_p1 = self.normalise_requested_port(&p_params.p1);
        let v_p2 = self.normalise_requested_port(&p_params.p2);
        let v_opts = &p_params.opts;

        // require_unit_token: units that can't carry the token (old de_mavlink) are refused
        if self.m.m_require_unit_token && !wants_token(v_opts) {
            st.reject("token_required");
            return json!({ "en": false, "error": "token_required" });
        }

        if let Some(v_pair) = st.m_pairs.get(&v_key).cloned() {
            let v_compatible = {
                let sh = shared_lock(&v_pair);
                (v_p1 == 0 || v_p1 == sh.m_sides[0].m_port) && (v_p2 == 0 || v_p2 == sh.m_sides[1].m_port)
            };
            if v_compatible {
                let v_ready0 = shared_lock(&v_pair).m_ready;
                if !v_ready0 {
                    self.recreate_pair(st, &v_key, "not_ready").await;
                }
                if !shared_lock(&v_pair).m_ready {
                    self.close_pair(st, &v_key, CLOSE_RECREATE_FAILED).await;
                    return json!({ "en": false, "error": "recreate_failed" });
                }
                let v_now = self.now();
                {
                    let sh = &mut *shared_lock(&v_pair);
                    let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, v_now);
                    sh.m_policy.reopen(v_opts, &mut v_ctx);
                    if p_params.owner.is_some() {
                        sh.m_owner = p_params.owner.clone();
                    }
                    if p_params.group.is_some() {
                        sh.m_group = p_params.group.clone();
                    }
                    sh.m_online = true;
                    sh.m_last_access = v_now;
                }
                self.persist(st);
                return self.open_reply(&v_pair);
            }
            // different ports: replace the pair
            let v_old = st.m_pairs.shift_remove(&v_key).unwrap();
            Self::release_pair(st, &v_old).await;
        }

        let Some(v_b1) = self.alloc_and_bind(st, v_p1) else {
            st.reject("no_ports");
            return json!({ "en": false, "error": "no_ports" });
        };
        let Some(v_b2) = self.alloc_and_bind(st, v_p2) else {
            st.m_used_ports.remove(&v_b1.m_port);
            st.reject("no_ports");
            return json!({ "en": false, "error": "no_ports" });
        };
        if self.is_shutdown() {
            st.m_used_ports.remove(&v_b1.m_port);
            st.m_used_ports.remove(&v_b2.m_port);
            return json!({ "en": false, "error": "shutdown" });
        }

        let (v_port1, v_port2) = (v_b1.m_port, v_b2.m_port);
        self.create_pair(st, v_key.clone(), &p_params, v_b1, v_b2, v_opts, None);
        self.persist(st);
        self.log(&format!(
            "pair opened {}/{} {}<->{}",
            js_to_string(&p_params.account),
            js_to_string(&p_params.unit),
            v_port1,
            v_port2
        ));
        self.open_reply(&st.m_pairs[&v_key])
    }

    /// Builds, wires and registers a pair on two bound sockets. p_lease
    /// (restore) carries the saved pair_id/created/blocked/policy state.
    #[allow(clippy::too_many_arguments)]
    fn create_pair(
        &self,
        st: &mut State,
        p_key: String,
        p_params: &OpenParams,
        p_bound1: Bound,
        p_bound2: Bound,
        p_opts: &Value,
        p_lease: Option<&Value>,
    ) {
        let v_now = self.now();
        let v_lease = p_lease.cloned().unwrap_or_else(|| json!({}));
        let v_pair_id = match v_lease.get("pair_id") {
            Some(Value::String(s)) => s.clone(),
            _ => {
                let mut b = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut b);
                b.iter().map(|x| format!("{:02x}", x)).collect()
            }
        };
        let v_created =
            v_lease.get("created").and_then(Value::as_f64).filter(|f| f.is_finite()).map(|f| f as i64).unwrap_or(v_now);
        let v_info = HookInfo {
            account: p_params.account.clone(),
            group: p_params.group.clone(),
            unit: p_params.unit.clone(),
            pair_id: v_pair_id.clone(),
        };
        let v_policy = (self.m.m_hook_factory)(&v_info, p_opts);
        let v_serial = st.m_next_serial;
        st.m_next_serial += 1;
        let v_pair = Arc::new(Pair {
            m_key: p_key.clone(),
            m_serial: v_serial,
            m_account: p_params.account.clone(),
            m_unit: p_params.unit.clone(),
            m_pair_id: v_pair_id,
            m_created: v_created,
            m_shared: StdMutex::new(PairShared::new(
                p_bound1.m_port,
                p_bound2.m_port,
                p_params.owner.clone(),
                p_params.group.clone(),
                v_policy,
                v_lease.get("blocked") == Some(&Value::Bool(true)),
                v_now,
            )),
        });
        if let Some(v_state) = v_lease.get("policy").filter(|p| p.is_object()) {
            let sh = &mut *shared_lock(&v_pair);
            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, v_now);
            sh.m_policy.import(v_state, &mut v_ctx);
        }
        let v_ok1 = self.attach_socket(&v_pair, 0, p_bound1.m_sock);
        let v_ok2 = self.attach_socket(&v_pair, 1, p_bound2.m_sock);
        shared_lock(&v_pair).m_ready = v_ok1 && v_ok2;
        st.m_pairs.insert(p_key, v_pair);
        self.start_reaper(st);
    }

    fn open_reply(&self, p_pair: &Pair) -> Value {
        let sh = shared_lock(p_pair);
        let mut v_reply = sh.m_policy.reply();
        v_reply.insert("en".into(), json!(true));
        v_reply.insert("socket1".into(), self.socket_config(&sh.m_sides[0]));
        v_reply.insert("socket2".into(), self.socket_config(&sh.m_sides[1]));
        v_reply.insert("pair_id".into(), json!(p_pair.m_pair_id));
        Value::Object(v_reply)
    }

    async fn close_pair(&self, st: &mut State, p_key: &str, p_reason: &str) {
        let Some(v_pair) = st.m_pairs.shift_remove(p_key) else {
            return;
        };
        Self::release_pair(st, &v_pair).await;
        let v_owner = shared_lock(&v_pair).m_owner.clone();
        self.persist(st);
        self.log(&format!(
            "pair closed {}/{} reason {}",
            js_to_string(&v_pair.m_account),
            js_to_string(&v_pair.m_unit),
            p_reason
        ));
        self.emit(&PairEvent::Closed {
            account: v_pair.m_account.clone(),
            unit: v_pair.m_unit.clone(),
            owner: v_owner,
            reason: p_reason.to_string(),
        });
    }

    /// Marks the pair closed, closes both sockets and frees both ports;
    /// returns once they are closed.
    async fn release_pair(st: &mut State, p_pair: &Arc<Pair>) {
        let v_tasks = {
            let mut sh = shared_lock(p_pair);
            sh.m_closed = true;
            sh.m_ready = false;
            sh.close_sides()
        };
        {
            let sh = shared_lock(p_pair);
            for v_side in &sh.m_sides {
                st.m_used_ports.remove(&v_side.m_port);
            }
            // the totals stats() reports must outlive the pair
            for (k, v) in &sh.m_rejected {
                add_rejected(&mut st.m_rejected, k, *v);
            }
        }
        join_all(v_tasks).await;
    }

    // ------------------------------------------------------------------
    // state_file
    // ------------------------------------------------------------------

    fn leases(st: &State) -> Vec<Value> {
        st.m_pairs
            .values()
            .map(|p| {
                let sh = shared_lock(p);
                let mut m = Map::new();
                m.insert("account".into(), p.m_account.clone());
                if let Some(g) = &sh.m_group {
                    m.insert("group".into(), g.clone());
                }
                m.insert("unit".into(), p.m_unit.clone());
                if let Some(o) = &sh.m_owner {
                    m.insert("owner".into(), json!(o));
                }
                m.insert("p1".into(), json!(sh.m_sides[0].m_port));
                m.insert("p2".into(), json!(sh.m_sides[1].m_port));
                m.insert("blocked".into(), json!(sh.m_blocked));
                m.insert("created".into(), json!(p.m_created));
                m.insert("pair_id".into(), json!(p.m_pair_id));
                m.insert("policy".into(), sh.m_policy.export());
                Value::Object(m)
            })
            .collect()
    }

    /// Saves every lease from a control path (no-op without a state store,
    /// while restoring, or after shutdown, which must keep the file for the
    /// next start). The file write happens under m_state only — forwarding
    /// never takes m_state, so it is never blocked by it.
    fn persist(&self, st: &State) {
        let Some(v_store) = &self.m.m_store else { return };
        if st.m_restoring || self.is_shutdown() {
            return;
        }
        if let Err(e) = v_store.save(&Self::leases(st)) {
            self.log(&format!("state file write failed: {}", e));
        }
    }

    /// Raised by the data path when a policy change must reach the state
    /// file; a debounced task performs the actual write off the data path.
    fn persist_needed(&self) {
        if self.m.m_store.is_none() || self.is_shutdown() {
            return;
        }
        self.m.m_persist_needed.store(true, Ordering::SeqCst);
        self.m.m_persist_notify.notify_one();
    }

    /// Collects all leases and writes the state file off the data path.
    /// Used by the debounced flusher. Once shutdown has started it does the
    /// last save itself, and the table this flush would read may be empty.
    async fn flush_state(&self) {
        let st = self.m.m_state.lock().await;
        if self.is_shutdown() {
            return;
        }
        self.save_off_path(&st).await;
    }

    /// Writes the leases on a blocking thread. The caller keeps m_state held
    /// through the write, like every other save: a later control-path save
    /// cannot be overwritten by this older snapshot, and two saves never
    /// share the store's temp file. Forwarding never takes m_state, so the
    /// write does not block it.
    async fn save_off_path(&self, st: &State) {
        let Some(v_store) = self.m.m_store.clone() else { return };
        let v_leases = Self::leases(st);
        let v_log = self.m.m_log.clone();
        match tokio::task::spawn_blocking(move || v_store.save(&v_leases)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => v_log(&format!("state file write failed: {}", e)),
            Err(e) => v_log(&format!("state file write task failed: {}", e)),
        }
    }

    /// Re-binds the saved leases (state_file) on start. Each lease gets its
    /// saved ports when they are free and inside the range, otherwise new
    /// ones; its owner then has owner_grace_s to come back and sync, and a
    /// lease whose ports moved is announced with 'changed' when it does.
    pub async fn restore(&self) -> RestoreResult {
        let mut v_result = RestoreResult::default();
        let Some(v_store) = &self.m.m_store else {
            return v_result;
        };
        let v_leases = v_store.load();
        let mut st = self.m.m_state.lock().await;
        if self.is_shutdown() {
            // shutdown already emptied the table; restored pairs would leak
            return v_result;
        }
        st.m_restoring = true;
        for v_lease in &v_leases {
            if !v_lease.is_object() {
                continue;
            }
            let (Some(v_account), Some(v_unit)) = (v_lease.get("account"), v_lease.get("unit")) else {
                continue;
            };
            let v_key = pair_key(v_account, v_unit);
            if st.m_pairs.contains_key(&v_key) {
                continue;
            }
            let v_b1 = self.bind_saved(&mut st, v_lease.get("p1"));
            let v_b2 = if v_b1.is_some() { self.bind_saved(&mut st, v_lease.get("p2")) } else { None };
            let (Some(v_b1), Some(v_b2)) = (v_b1, v_b2) else {
                // the bound socket (if any) closes when dropped here
                v_result.dropped += 1;
                self.log(&format!("lease {}/{} dropped: no ports", js_to_string(v_account), js_to_string(v_unit)));
                continue;
            };
            let v_owner = v_lease.get("owner").filter(|o| !o.is_null()).map(js_to_string);
            let mut v_params = OpenParams::new(v_account.clone(), v_unit.clone());
            v_params.group = v_lease.get("group").cloned();
            v_params.owner = v_owner.clone();
            let (v_port1, v_port2) = (v_b1.m_port, v_b2.m_port);
            self.create_pair(&mut st, v_key.clone(), &v_params, v_b1, v_b2, &json!({}), Some(v_lease));
            v_result.restored += 1;

            let fn_same = |p: Option<&Value>, port: u16| p.and_then(Value::as_f64) == Some(port as f64);
            if !fn_same(v_lease.get("p1"), v_port1) || !fn_same(v_lease.get("p2"), v_port2) {
                v_result.moved += 1;
                let v_list = st.m_pending_changed.entry(v_owner.clone()).or_default();
                if !v_list.contains(&v_key) {
                    v_list.push(v_key.clone());
                }
                self.log(&format!(
                    "lease {}/{} moved to {}<->{}",
                    js_to_string(v_account),
                    js_to_string(v_unit),
                    v_port1,
                    v_port2
                ));
            }
            // awaiting its owner: closes with owner_lost unless the owner syncs in time
            let v_now = self.now();
            st.m_lost_owners.entry(v_owner).or_insert(v_now);
        }
        st.m_restoring = false;
        self.persist(&st);
        v_result
    }

    fn bind_saved(&self, st: &mut State, p_port: Option<&Value>) -> Option<Bound> {
        let v_port = to_port(p_port);
        if v_port != 0 && self.in_range(v_port) && !st.m_used_ports.contains(&v_port) {
            if let Some(v_res) = self.try_bind(st, v_port) {
                return Some(v_res);
            }
        }
        self.alloc_and_bind(st, 0)
    }

    // ------------------------------------------------------------------
    // ports
    // ------------------------------------------------------------------

    fn in_range(&self, p_port: u16) -> bool {
        p_port >= self.m.m_port_lo && p_port <= self.m.m_port_hi
    }

    /// A requested port is honoured only when fixed ports are allowed and it
    /// is inside the range; anything else means "any port".
    fn normalise_requested_port(&self, p_value: &Value) -> u16 {
        let v_port = to_port(Some(p_value));
        if v_port == 0 || !self.m.m_allow_fixed_port || !self.in_range(v_port) {
            return 0;
        }
        v_port
    }

    /// Reserves and binds a port: the requested one if free, otherwise a
    /// free in-range port picked at random — a moving cursor makes the next
    /// port easy to guess for a stray source shaken off by peer_change_port.
    /// The bind result is the truth (another process may hold a port we think
    /// is free). None when the range is exhausted.
    fn alloc_and_bind(&self, st: &mut State, p_requested: u16) -> Option<Bound> {
        if p_requested != 0 && !st.m_used_ports.contains(&p_requested) {
            if let Some(v_res) = self.try_bind(st, p_requested) {
                return Some(v_res);
            }
        }
        let v_size = (self.m.m_port_hi - self.m.m_port_lo) as u64 + 1;
        // walk the range in a random order: a random start and a step
        // coprime to the range size, so every port is tried exactly once
        let mut v_rng = rand::thread_rng();
        let v_start = v_rng.gen_range(0..v_size);
        let v_step = match v_size {
            1 => 1,
            _ => (0..64)
                .filter_map(|_| {
                    let v_step = v_rng.gen_range(1..v_size);
                    (gcd(v_step, v_size) == 1).then_some(v_step)
                })
                .next()
                .unwrap_or(1),
        };
        for i in 0..v_size {
            let v_port = self.m.m_port_lo + ((v_start + i * v_step) % v_size) as u16;
            if st.m_used_ports.contains(&v_port) {
                continue;
            }
            if let Some(v_res) = self.try_bind(st, v_port) {
                return Some(v_res);
            }
        }
        None
    }

    fn try_bind(&self, st: &mut State, p_port: u16) -> Option<Bound> {
        let v_sock = bind_socket(self.m.m_bind_ip, p_port, self.m.m_buffer_bytes)?;
        st.m_used_ports.insert(p_port);
        Some(Bound { m_port: p_port, m_sock: v_sock })
    }

    // ------------------------------------------------------------------
    // data path
    // ------------------------------------------------------------------

    /// Starts receiving on p_sock for side p_idx. False if the socket can't
    /// be registered with the runtime.
    fn attach_socket(&self, p_pair: &Arc<Pair>, p_idx: usize, p_sock: std::net::UdpSocket) -> bool {
        let v_port = shared_lock(p_pair).m_sides[p_idx].m_port;
        let v_sock = match UdpSocket::from_std(p_sock) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                self.log(&format!("udp socket error {}: {}", v_port, e));
                return false;
            }
        };
        let mut sh = shared_lock(p_pair);
        let v_side = &mut sh.m_sides[p_idx];
        v_side.m_gen += 1;
        v_side.m_sock = Some(v_sock.clone());
        v_side.m_task = Some(tokio::spawn(recv_loop(
            Arc::downgrade(&self.m),
            p_pair.clone(),
            v_sock,
            p_idx,
            v_side.m_gen,
            v_side.m_port,
        )));
        true
    }

    /// The whole forwarding decision of one datagram, inside the pair's own
    /// lock — never m_state. A stale loop (gen bumped by a later attach or a
    /// close) drops instead of forwarding through a replaced socket or peer.
    fn on_datagram(&self, p_pair: &Arc<Pair>, p_idx: usize, p_gen: u64, p_buf: &[u8], p_from: SocketAddr) {
        let v_now = self.now();
        let (v_changed, v_switch, v_attempt) = {
            let sh = &mut *shared_lock(p_pair);
            if sh.m_closed || sh.m_sides[p_idx].m_gen != p_gen {
                return;
            }
            {
                let v_side = &mut sh.m_sides[p_idx];
                if !self.rate_allow(v_side, p_buf.len(), v_now) {
                    v_side.m_dropped_rate_limit += 1;
                    sh.reject("rate_limit");
                    return;
                }
                v_side.m_rx.pkts += 1;
                v_side.m_rx.bytes += p_buf.len() as u64;
                v_side.m_last_access = v_now;
            }

            let mut v_ctx = PolicyCtx::new(&mut sh.m_peers, v_now);
            let v_verdict = sh.m_policy.hook(p_idx as u8 + 1, p_from, p_buf, &mut v_ctx);
            let v_changed = v_ctx.changed();
            let v_switch = v_ctx.gcs_switch().map(str::to_string);
            let v_attempt = v_ctx.gcs_attempt();
            drop(v_ctx);

            let v_reject = match v_verdict {
                Verdict::Consume => None,
                Verdict::Drop(r) => Some(if r.is_empty() || r == DROP_DEFAULT { "policy".to_string() } else { r }),
                Verdict::Forward if sh.m_blocked => Some("blocked".to_string()),
                Verdict::Forward => {
                    let v_other_idx = 1 - p_idx;
                    match (sh.m_sides[v_other_idx].m_sock.is_some(), sh.m_peers[v_other_idx]) {
                        (true, Some(v_peer)) => {
                            let v_other = &mut sh.m_sides[v_other_idx];
                            // tx counts only what the socket accepted; a
                            // failed send is a send_fail drop, not a send
                            match v_other.m_sock.as_ref().unwrap().try_send_to(p_buf, v_peer) {
                                Ok(_) => {
                                    v_other.m_tx.pkts += 1;
                                    v_other.m_tx.bytes += p_buf.len() as u64;
                                    None
                                }
                                Err(_) => {
                                    v_other.m_dropped_send_fail += 1;
                                    Some("send_fail".to_string())
                                }
                            }
                        }
                        _ => Some("no_peer".to_string()),
                    }
                }
            };
            if let Some(r) = v_reject {
                sh.reject(&r);
            }
            (v_changed, v_switch.map(|r| (r, sh.m_owner.clone())), v_attempt.map(|a| (a.0, a.1, sh.m_owner.clone())))
        };
        if v_changed {
            self.persist_needed();
        }
        if let Some((v_others, v_until_ms, v_owner)) = v_attempt {
            self.emit(&PairEvent::GcsAttempt {
                account: p_pair.m_account.clone(),
                unit: p_pair.m_unit.clone(),
                owner: v_owner,
                from_ip: p_from.ip().to_string(),
                from_port: p_from.port(),
                others: v_others,
                until_ms: v_until_ms,
            });
        }
        if let Some((v_reason, v_owner)) = v_switch {
            self.emit(&PairEvent::GcsSwitched {
                account: p_pair.m_account.clone(),
                unit: p_pair.m_unit.clone(),
                owner: v_owner,
                from_ip: p_from.ip().to_string(),
                from_port: p_from.port(),
                reason: v_reason,
            });
        }
    }

    /// 1 s windows on the engine clock; 0 limits are disabled.
    fn rate_allow(&self, p_side: &mut Side, p_len: usize, p_now: i64) -> bool {
        let (v_pps, v_bps) = (self.m.m_max_pps, self.m.m_max_bps);
        if v_pps <= 0.0 && v_bps <= 0.0 {
            return true;
        }
        if p_now - p_side.m_win_start >= RATE_WINDOW_MS || p_now < p_side.m_win_start {
            p_side.m_win_start = p_now;
            p_side.m_win_pkts = 0;
            p_side.m_win_bytes = 0;
        }
        if v_pps > 0.0 && (p_side.m_win_pkts + 1) as f64 > v_pps {
            return false;
        }
        if v_bps > 0.0 && (p_side.m_win_bytes + p_len as u64) as f64 > v_bps {
            return false;
        }
        p_side.m_win_pkts += 1;
        p_side.m_win_bytes += p_len as u64;
        true
    }

    fn socket_config(&self, p_side: &Side) -> Value {
        json!({ "address": self.m.m_announce_host, "port": p_side.m_port })
    }

    fn row(&self, p_pair: &Pair) -> Value {
        let sh = shared_lock(p_pair);
        let fn_sum = |f: fn(&Side) -> Counter| {
            let (a, b) = (f(&sh.m_sides[0]), f(&sh.m_sides[1]));
            Counter { pkts: a.pkts + b.pkts, bytes: a.bytes + b.bytes }.to_json()
        };
        let fn_side_row = |i: usize| {
            let s = &sh.m_sides[i];
            json!({
                "address": self.m.m_announce_host,
                "port": s.m_port,
                "peer": peer_json(&sh.m_peers[i]),
                "rx": s.m_rx.to_json(),
                "tx": s.m_tx.to_json(),
                "dropped": { "rate_limit": s.m_dropped_rate_limit, "send_fail": s.m_dropped_send_fail },
            })
        };
        // describe() only reads the peers; it gets a scratch copy
        let mut v_peers = sh.m_peers;
        let v_pinned = sh.m_policy.describe(&PolicyCtx::new(&mut v_peers, self.now()));
        let mut m = Map::new();
        m.insert("account".into(), p_pair.m_account.clone());
        if let Some(g) = &sh.m_group {
            m.insert("group".into(), g.clone());
        }
        m.insert("unit".into(), p_pair.m_unit.clone());
        if let Some(o) = &sh.m_owner {
            m.insert("owner".into(), json!(o));
        }
        m.insert("pair_id".into(), json!(p_pair.m_pair_id));
        m.insert("socket1".into(), fn_side_row(0));
        m.insert("socket2".into(), fn_side_row(1));
        m.insert("ready".into(), json!(sh.m_ready));
        m.insert("blocked".into(), json!(sh.m_blocked));
        m.insert("created".into(), json!(p_pair.m_created));
        m.insert("last_access".into(), json!(sh.last_access()));
        m.insert("online".into(), json!(sh.m_online));
        m.insert("pinned".into(), v_pinned);
        m.insert("rx".into(), fn_sum(|s| s.m_rx));
        m.insert("tx".into(), fn_sum(|s| s.m_tx));
        Value::Object(m)
    }

    // ------------------------------------------------------------------
    // recreate / reaper
    // ------------------------------------------------------------------

    /// Closes both sockets and rebinds the same ports. Ports stay reserved
    /// throughout; peers are re-learned. @returns the new ready state.
    async fn recreate_pair(&self, st: &mut State, p_key: &str, p_reason: &str) -> bool {
        let Some(v_pair) = st.m_pairs.get(p_key).cloned() else {
            return false;
        };
        let v_tasks = {
            let mut sh = shared_lock(&v_pair);
            sh.m_ready = false;
            sh.close_sides()
        };
        join_all(v_tasks).await;
        let mut v_ready = true;
        for i in 0..2 {
            // the guard must be gone before attach_socket re-locks the pair
            let v_port = shared_lock(&v_pair).m_sides[i].m_port;
            let v_ok = match bind_socket(self.m.m_bind_ip, v_port, self.m.m_buffer_bytes) {
                Some(s) => self.attach_socket(&v_pair, i, s),
                None => false,
            };
            v_ready &= v_ok;
        }
        let v_ev = {
            let sh = shared_lock(&v_pair);
            PairEvent::Recreated {
                account: v_pair.m_account.clone(),
                unit: v_pair.m_unit.clone(),
                owner: sh.m_owner.clone(),
                reason: p_reason.to_string(),
                ready: v_ready,
            }
        };
        shared_lock(&v_pair).m_ready = v_ready;
        self.emit(&v_ev);
        v_ready
    }

    async fn reap_locked(&self, st: &mut State) {
        let v_now = self.now();
        let v_gap = v_now - st.m_last_tick;
        let v_suspended = st.m_last_tick != 0 && v_gap > SUSPEND_FACTOR * self.m.m_reaper_interval_ms;
        st.m_last_tick = v_now;

        let v_pairs: Vec<(String, u64)> = st.m_pairs.values().map(|p| (p.m_key.clone(), p.m_serial)).collect();
        if v_suspended {
            self.log(&format!(
                "reaper gap {}s: host was suspended, recreating all pairs",
                (v_gap as f64 / 1000.0).round()
            ));
            for (v_key, _) in &v_pairs {
                self.recreate_pair(st, v_key, "suspend").await;
            }
        }

        for (v_key, v_serial) in &v_pairs {
            let Some(v_pair) = st.m_pairs.get(v_key).filter(|p| p.m_serial == *v_serial).cloned() else {
                continue;
            };
            let (v_ready, v_lost_too_long, v_idle) = {
                let sh = shared_lock(&v_pair);
                (
                    sh.m_ready,
                    st.m_lost_owners.get(&sh.m_owner).map(|t| v_now - *t > self.m.m_owner_grace_ms).unwrap_or(false),
                    !sh.m_online && v_now - sh.last_access() > self.m.m_idle_timeout_ms,
                )
            };
            if !v_ready && !self.recreate_pair(st, v_key, "not_ready").await {
                self.close_pair(st, v_key, CLOSE_RECREATE_FAILED).await;
                continue;
            }
            if v_lost_too_long {
                self.close_pair(st, v_key, CLOSE_OWNER_LOST).await;
                continue;
            }
            if v_idle {
                self.close_pair(st, v_key, CLOSE_IDLE).await;
            }
        }

        // forget lost owners whose grace ran out and who have no pairs left
        let v_grace = self.m.m_owner_grace_ms;
        let State { m_lost_owners, m_pairs, .. } = st;
        let v_owners: Vec<Option<String>> = m_pairs.values().map(|p| shared_lock(p).m_owner.clone()).collect();
        m_lost_owners.retain(|v_owner, v_lost_at| {
            v_now - *v_lost_at <= v_grace || v_owners.iter().any(|o| o == v_owner)
        });
    }

    fn start_reaper(&self, st: &mut State) {
        if st.m_reaper.is_some() || self.is_shutdown() {
            return;
        }
        st.m_last_tick = self.now();
        let v_engine = Arc::downgrade(&self.m);
        let v_period = Duration::from_millis(self.m.m_reaper_interval_ms.max(1) as u64);
        st.m_reaper = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(v_period).await;
                let Some(v_engine) = v_engine.upgrade() else { return };
                RelayPairs { m: v_engine }.reap().await;
            }
        }));
    }

    fn stop_reaper(st: &mut State) {
        if let Some(t) = st.m_reaper.take() {
            t.abort();
        }
        st.m_last_tick = 0;
    }
}

async fn recv_loop(
    p_engine: Weak<Engine>,
    p_pair: Arc<Pair>,
    p_sock: Arc<UdpSocket>,
    p_idx: usize,
    p_gen: u64,
    p_port: u16,
) {
    let mut v_buf = vec![0u8; 65536];
    loop {
        let v_res = p_sock.recv_from(&mut v_buf).await;
        let Some(v_engine) = p_engine.upgrade() else { return };
        let v_pairs = RelayPairs { m: v_engine };
        match v_res {
            Ok((n, v_from)) => {
                v_pairs.on_datagram(&p_pair, p_idx, p_gen, &v_buf[..n], v_from);
            }
            Err(e) => {
                // ICMP port-unreachable from an earlier send shows up here; keep receiving
                if !matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) {
                    v_pairs.log(&format!("udp socket error {}: {}", p_port, e));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_config() -> Config {
        Config::from_value(
            json!({
                "udp_bind_ip": "127.0.0.1",
                "public_host": "127.0.0.1",
                "udp_port_range": [45000, 45010],
                "allow_fixed_port": true,
                "udp_buffer_bytes": 0,
                "idle_timeout_s": 300,
                "reaper_interval_s": 60,
                "gcs_peer_policy": "open",
                "max_pps_per_socket": 0,
                "max_bps_per_socket": 0
            }),
            ".",
        )
    }

    /// A broadcast peer without SO_BROADCAST makes try_send_to fail
    /// deterministically (EACCES) — a full/failing send must not count as tx.
    #[tokio::test]
    async fn a_failed_send_counts_send_fail_and_not_tx() {
        let v_cfg = test_config();
        let v_engine = RelayPairs::new(&v_cfg, EngineDeps::default()).unwrap();
        let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
        assert_eq!(v_r["en"], true);
        let v_pair = {
            let st = v_engine.m.m_state.lock().await;
            st.m_pairs.values().next().unwrap().clone()
        };
        let v_gen = shared_lock(&v_pair).m_sides[0].m_gen;
        shared_lock(&v_pair).m_peers[1] = Some("255.255.255.255:4000".parse().unwrap());
        v_engine.on_datagram(&v_pair, 0, v_gen, b"x", "127.0.0.1:5000".parse().unwrap());
        {
            let sh = shared_lock(&v_pair);
            assert_eq!(sh.m_sides[1].m_tx.pkts, 0, "a failed send must not count as tx");
            assert_eq!(sh.m_sides[1].m_dropped_send_fail, 1);
            assert!(sh.m_rejected.iter().any(|(k, v)| k == "send_fail" && *v == 1));
        }
        let v_stats = v_engine.stats().await;
        assert_eq!(v_stats["rejected"]["send_fail"], 1);
        let v_row = &v_engine.list(None).await[0];
        assert_eq!(v_row["socket2"]["dropped"]["send_fail"], 1);
        v_engine.shutdown().await;
    }

    /// The re-check after open() takes m_state: a re-open of an existing pair
    /// that queued on m_state while shutdown ran must be refused — reusing
    /// the pair would answer en:true for a pair about to close.
    #[tokio::test]
    async fn an_open_waiting_on_m_state_when_shutdown_starts_is_refused() {
        let v_cfg = test_config();
        let v_engine = RelayPairs::new(&v_cfg, EngineDeps::default()).unwrap();
        let v_r = v_engine.open(OpenParams::new("A", "u1")).await;
        assert_eq!(v_r["en"], true);

        // hold m_state: the second open passes the first shutdown check and
        // queues on the lock; shutdown sets its flag and queues behind it
        let st = v_engine.m.m_state.lock().await;
        let v_open = tokio::spawn({
            let v_engine = v_engine.clone();
            async move { v_engine.open(OpenParams::new("A", "u1")).await }
        });
        tokio::task::yield_now().await;
        let v_down = tokio::spawn({
            let v_engine = v_engine.clone();
            async move { v_engine.shutdown().await }
        });
        tokio::task::yield_now().await;
        drop(st);

        let v_reply = v_open.await.unwrap();
        v_down.await.unwrap();
        assert_eq!(v_reply, json!({ "en": false, "error": "shutdown" }));
        assert!(v_engine.list(None).await.is_empty(), "the table ends empty");
    }
}

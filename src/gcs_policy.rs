//! Default per-pair policy, design droneengage_server/wiki/UdpRelayServer.md §5.2:
//! GCS-side (socket2) peer pinning and the unit-side (socket1) token.
//!
//! gcs_peer_policy:
//!   open                 today's behaviour: the last sender is socket2's peer
//!   allowlist            only sources whose IP is allowlisted (open.gcs_ips,
//!                        peer_allow) reach the drone; others are dropped
//!                        as gcs_not_allowed
//!   tofu                 the first source (ip:port) pins socket2; others are
//!                        dropped as gcs_unpinned until peer_reset. The pin
//!                        also moves by itself: a source with the pinned IP
//!                        and a new port takes it at once (reason same_ip),
//!                        and after gcs_idle_release_s of GCS silence the
//!                        next source takes it (reason idle). Both push
//!                        gcs_switched and set the heard-now clock.
//!   allowlist_then_tofu  allowlist when it has entries, tofu otherwise (default)
//!
//! Unit side (socket1): when `open` advertises cap ['tk'], the pair gets a
//! token tk (16 random bytes, returned base64url in the open reply). A
//! datagram "DEU1" + the 16 raw token bytes is a hello: it is never forwarded
//! and pins socket1's peer to its source; a hello from a new source re-pins
//! (NAT rebinding). Other socket1 datagrams are forwarded only from the pinned
//! source (else unit_unpinned); a DEU1 datagram with a wrong token or length
//! is unit_bad_hello and never re-pins. MAVLink frames start with 0xFD/0xFE,
//! so 'DEU1' (0x44...) can't collide. Without cap 'tk' socket1 keeps today's
//! last-sender behaviour (require_unit_token is enforced by RelayPairs::open).

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine as _;
use rand::RngCore;
use serde_json::{json, Map, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use subtle::ConstantTimeEq;

use crate::relay_pairs::{PairPolicy, PolicyCtx, Verdict, SIDE_GCS, SIDE_UNIT};

pub const POLICY_OPEN: &str = "open";
pub const POLICY_TOFU: &str = "tofu";
pub const POLICY_ALLOWLIST: &str = "allowlist";
pub const POLICY_ALLOWLIST_THEN_TOFU: &str = "allowlist_then_tofu";
const POLICIES: [&str; 4] = [POLICY_OPEN, POLICY_TOFU, POLICY_ALLOWLIST, POLICY_ALLOWLIST_THEN_TOFU];
pub const DEFAULT_POLICY: &str = POLICY_ALLOWLIST_THEN_TOFU;

pub const DROP_NOT_ALLOWED: &str = "gcs_not_allowed";
pub const DROP_UNPINNED: &str = "gcs_unpinned";
/// gcs_switched reasons: the pinned GCS restarted on a new port / was silent
/// for gcs_idle_release_s
pub const SWITCH_SAME_IP: &str = "same_ip";
pub const SWITCH_IDLE: &str = "idle";
pub const DROP_UNIT_UNPINNED: &str = "unit_unpinned";
pub const DROP_UNIT_BAD_HELLO: &str = "unit_bad_hello";

const CAP_TOKEN: &str = "tk";
pub const HELLO_MAGIC: &[u8; 4] = b"DEU1";
pub const TOKEN_BYTES: usize = 16;

const MAX_ALLOWLIST: usize = 64;

/// base64url decoding that, like Node's Buffer, accepts padded and unpadded input.
const URL_SAFE_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// True when the open request's `cap` contains "tk".
pub fn wants_token(p_opts: &Value) -> bool {
    match p_opts.get("cap") {
        Some(Value::Array(a)) => a.iter().any(|v| v == CAP_TOKEN),
        _ => false,
    }
}

fn is_hello(p_buf: &[u8]) -> bool {
    p_buf.len() >= HELLO_MAGIC.len() && &p_buf[..HELLO_MAGIC.len()] == HELLO_MAGIC
}

fn policy_name(p_value: Option<&str>) -> &'static str {
    p_value.and_then(|v| POLICIES.iter().copied().find(|p| *p == v)).unwrap_or(DEFAULT_POLICY)
}

/// Keeps the valid IP strings of p_ips (IPv4-mapped IPv6 is reduced to IPv4,
/// since relay sockets are udp4).
pub fn clean_ips(p_ips: Option<&Value>) -> Vec<String> {
    let Some(Value::Array(v_ips)) = p_ips else {
        return Vec::new();
    };
    let mut v_out = Vec::new();
    for v_ip in v_ips {
        let Value::String(s) = v_ip else { continue };
        let mut v_ip = s.trim();
        if v_ip.len() > 7 && v_ip[..7].eq_ignore_ascii_case("::ffff:") && v_ip[7..].parse::<Ipv4Addr>().is_ok() {
            v_ip = &v_ip[7..];
        }
        if v_ip.parse::<IpAddr>().is_ok() {
            v_out.push(v_ip.to_string());
        }
    }
    v_out
}

fn pin_json(p_pin: &Option<SocketAddr>) -> Value {
    match p_pin {
        Some(a) => json!({ "address": a.ip().to_string(), "port": a.port() }),
        None => Value::Null,
    }
}

fn pin_from_json(p_value: Option<&Value>) -> Option<SocketAddr> {
    let v = p_value?;
    let v_address = v.get("address")?.as_str()?;
    let v_port = v.get("port")?.as_u64().filter(|p| *p <= u16::MAX as u64)?;
    let v_ip: IpAddr = v_address.parse().ok()?;
    Some(SocketAddr::new(v_ip, v_port as u16))
}

/// GCS pinning + unit token, one per pair.
pub struct GcsPolicy {
    m_policy: &'static str,
    m_allowlist: Vec<String>,
    /// gcs tofu pin
    m_pin: Option<SocketAddr>,
    /// gcs_idle_release_s in ms; <= 0: the pin never idles out
    m_gcs_idle_release_ms: i64,
    /// engine ms of the last datagram from the pinned GCS (GCS traffic only —
    /// unit-side datagrams never keep a pin alive). Not persisted: after an
    /// import the pin counts as heard just now.
    m_gcs_last_heard_ms: i64,
    /// set when the unit advertised cap 'tk'
    m_token: Option<[u8; TOKEN_BYTES]>,
    /// source of the last valid hello
    m_unit_pin: Option<SocketAddr>,
}

impl GcsPolicy {
    /// @param p_opts   the open request's ms (gcs_ips seeds the allowlist)
    /// @param p_policy gcs_peer_policy from the configuration
    /// @param p_gcs_idle_release_ms gcs_idle_release_s in ms
    pub fn new(p_opts: &Value, p_policy: Option<&str>, p_gcs_idle_release_ms: i64) -> GcsPolicy {
        let mut v_policy = GcsPolicy {
            m_policy: policy_name(p_policy),
            m_allowlist: Vec::new(),
            m_pin: None,
            m_gcs_idle_release_ms: p_gcs_idle_release_ms,
            m_gcs_last_heard_ms: 0,
            m_token: None,
            m_unit_pin: None,
        };
        if wants_token(p_opts) {
            v_policy.issue_token();
        }
        v_policy.add_ips(&clean_ips(p_opts.get("gcs_ips")));
        v_policy
    }

    fn issue_token(&mut self) -> bool {
        if self.m_token.is_some() {
            return false;
        }
        let mut v_tk = [0u8; TOKEN_BYTES];
        rand::thread_rng().fill_bytes(&mut v_tk);
        self.m_token = Some(v_tk);
        true
    }

    /// @returns true when the allowlist grew
    fn add_ips(&mut self, p_ips: &[String]) -> bool {
        let v_before = self.m_allowlist.len();
        for v_ip in p_ips {
            if self.m_allowlist.len() < MAX_ALLOWLIST && !self.m_allowlist.contains(v_ip) {
                self.m_allowlist.push(v_ip.clone());
            }
        }
        self.m_allowlist.len() != v_before
    }

    fn mode(&self) -> &'static str {
        if self.m_policy == POLICY_ALLOWLIST_THEN_TOFU {
            return if self.m_allowlist.is_empty() { POLICY_TOFU } else { POLICY_ALLOWLIST };
        }
        self.m_policy
    }

    fn unit_hook(&mut self, p_from: SocketAddr, p_buf: &[u8], p_ctx: &mut PolicyCtx) -> Verdict {
        let Some(v_token) = self.m_token else {
            p_ctx.set_peer(SIDE_UNIT, Some(p_from));
            return Verdict::Forward;
        };
        if is_hello(p_buf) {
            let v_tk = &p_buf[HELLO_MAGIC.len()..];
            if v_tk.len() != TOKEN_BYTES || !bool::from(v_tk.ct_eq(&v_token)) {
                return Verdict::drop(DROP_UNIT_BAD_HELLO);
            }
            if self.m_unit_pin != Some(p_from) {
                self.m_unit_pin = Some(p_from);
                p_ctx.notify_change();
            }
            p_ctx.set_peer(SIDE_UNIT, Some(p_from));
            return Verdict::Consume;
        }
        if self.m_unit_pin != Some(p_from) {
            return Verdict::drop(DROP_UNIT_UNPINNED);
        }
        p_ctx.set_peer(SIDE_UNIT, Some(p_from));
        Verdict::Forward
    }
}

impl PairPolicy for GcsPolicy {
    fn hook(&mut self, p_side: u8, p_from: SocketAddr, p_buf: &[u8], p_ctx: &mut PolicyCtx) -> Verdict {
        if p_side == SIDE_UNIT {
            return self.unit_hook(p_from, p_buf, p_ctx);
        }
        match self.mode() {
            POLICY_ALLOWLIST => {
                let v_ip = p_from.ip().to_string();
                if !self.m_allowlist.contains(&v_ip) {
                    return Verdict::drop(DROP_NOT_ALLOWED);
                }
                p_ctx.set_peer(p_side, Some(p_from));
                Verdict::Forward
            }
            POLICY_TOFU => {
                match self.m_pin {
                    None => {
                        self.m_pin = Some(p_from);
                        self.m_gcs_last_heard_ms = p_ctx.now_ms();
                        p_ctx.notify_change();
                    }
                    Some(v_pin) if v_pin != p_from => {
                        let v_reason = if v_pin.ip() == p_from.ip() {
                            // QGC restarted: the pinned IP with a new port
                            // takes the lock at once
                            Some(SWITCH_SAME_IP)
                        } else if self.m_gcs_idle_release_ms > 0
                            && p_ctx.now_ms() - self.m_gcs_last_heard_ms >= self.m_gcs_idle_release_ms
                        {
                            Some(SWITCH_IDLE)
                        } else {
                            None
                        };
                        match v_reason {
                            Some(v_reason) => {
                                self.m_pin = Some(p_from);
                                self.m_gcs_last_heard_ms = p_ctx.now_ms();
                                p_ctx.notify_change();
                                p_ctx.notify_gcs_switch(v_reason);
                            }
                            None => return Verdict::drop(DROP_UNPINNED),
                        }
                    }
                    Some(_) => self.m_gcs_last_heard_ms = p_ctx.now_ms(),
                }
                p_ctx.set_peer(p_side, Some(p_from));
                Verdict::Forward
            }
            _ => {
                p_ctx.set_peer(p_side, Some(p_from));
                Verdict::Forward
            }
        }
    }

    fn reply(&self) -> Map<String, Value> {
        let mut v_reply = Map::new();
        if let Some(v_tk) = &self.m_token {
            v_reply.insert("tk".into(), Value::String(URL_SAFE_NO_PAD.encode(v_tk)));
        }
        v_reply
    }

    /// peer_allow: adds IPs to the allowlist.
    fn allow(&mut self, p_ips: &Value, p_ctx: &mut PolicyCtx) -> bool {
        let v_ips = clean_ips(Some(p_ips));
        if self.add_ips(&v_ips) {
            p_ctx.notify_change();
        }
        !v_ips.is_empty()
    }

    /// peer_reset: unpins a side. gcs -> clears the TOFU pin and socket2's
    /// peer, so the next source pins (or, in allowlist mode, the next
    /// allowed source becomes the peer). unit -> clears socket1's pin and
    /// peer; with a token the next valid hello pins again.
    fn reset(&mut self, p_side: &str, p_ctx: &mut PolicyCtx) -> bool {
        match p_side {
            "gcs" => {
                self.m_pin = None;
                p_ctx.set_peer(SIDE_GCS, None);
                p_ctx.notify_change();
                true
            }
            "unit" => {
                self.m_unit_pin = None;
                p_ctx.set_peer(SIDE_UNIT, None);
                p_ctx.notify_change();
                true
            }
            _ => false,
        }
    }

    /// A later open for the same pair may bring more GCS IPs, or advertise
    /// cap 'tk' for the first time (de_mavlink updated): the token, once
    /// issued, stays for the pair's life and is returned again.
    fn reopen(&mut self, p_opts: &Value, p_ctx: &mut PolicyCtx) {
        if self.add_ips(&clean_ips(p_opts.get("gcs_ips"))) {
            p_ctx.notify_change();
        }
        if wants_token(p_opts) && self.issue_token() {
            p_ctx.notify_change();
        }
    }

    /// state_file: what must survive a relay restart (allowlist, pins and
    /// the unit token, so de_mavlink's hellos keep working).
    fn export(&self) -> Value {
        json!({
            "allowlist": self.m_allowlist,
            "gcs_pin": pin_json(&self.m_pin),
            "tk": self.m_token.map(|t| URL_SAFE_NO_PAD.encode(t)),
            "unit_pin": pin_json(&self.m_unit_pin),
        })
    }

    fn import(&mut self, p_state: &Value, p_ctx: &mut PolicyCtx) {
        for v_ip in clean_ips(p_state.get("allowlist")) {
            if self.m_allowlist.len() < MAX_ALLOWLIST && !self.m_allowlist.contains(&v_ip) {
                self.m_allowlist.push(v_ip);
            }
        }
        self.m_pin = pin_from_json(p_state.get("gcs_pin"));
        self.m_unit_pin = pin_from_json(p_state.get("unit_pin"));
        if let Some(Value::String(v_tk)) = p_state.get("tk") {
            if let Ok(v_bytes) = URL_SAFE_LENIENT.decode(v_tk) {
                if let Ok(v_arr) = <[u8; TOKEN_BYTES]>::try_from(v_bytes.as_slice()) {
                    self.m_token = Some(v_arr);
                }
            }
        }
        // A pin is the only source that side accepts, so it is also the
        // peer: traffic toward it flows right after a restart. Peers
        // learned without a pin (open/allowlist) come back with the next datagram.
        if self.m_pin.is_some() {
            p_ctx.set_peer(SIDE_GCS, self.m_pin);
            // the idle clock is not persisted: a restored pin counts as
            // heard just now, so a restart can never make a lock look idle
            self.m_gcs_last_heard_ms = p_ctx.now_ms();
        }
        if self.m_unit_pin.is_some() && self.m_token.is_some() {
            p_ctx.set_peer(SIDE_UNIT, self.m_unit_pin);
        }
    }

    /// list rows: pinned{gcs: {policy, mode, ip?, port?, allowlist?}, unit: {mode, ip?, port?}}
    fn describe(&self, p_ctx: &PolicyCtx) -> Value {
        let v_mode = self.mode();
        let mut v_gcs = Map::new();
        v_gcs.insert("policy".into(), json!(self.m_policy));
        v_gcs.insert("mode".into(), json!(v_mode));
        if v_mode == POLICY_TOFU {
            if let Some(v_pin) = self.m_pin {
                v_gcs.insert("ip".into(), json!(v_pin.ip().to_string()));
                v_gcs.insert("port".into(), json!(v_pin.port()));
            }
        }
        if v_mode == POLICY_ALLOWLIST {
            v_gcs.insert("allowlist".into(), json!(self.m_allowlist));
            if let Some(v_peer) = p_ctx.get_peer(SIDE_GCS) {
                v_gcs.insert("ip".into(), json!(v_peer.ip().to_string()));
            }
        }
        let mut v_unit = Map::new();
        v_unit.insert("mode".into(), json!(if self.m_token.is_none() { POLICY_OPEN } else { "token" }));
        if let Some(v_pin) = self.m_unit_pin {
            v_unit.insert("ip".into(), json!(v_pin.ip().to_string()));
            v_unit.insert("port".into(), json!(v_pin.port()));
        }
        json!({ "gcs": v_gcs, "unit": v_unit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn clean_ips_keeps_valid_and_unmaps_v4() {
        let v = json!(["127.0.0.1", " 10.0.0.1 ", "::FFFF:1.2.3.4", "::1", "nope", 5]);
        assert_eq!(clean_ips(Some(&v)), ["127.0.0.1", "10.0.0.1", "1.2.3.4", "::1"]);
        assert!(clean_ips(Some(&json!("x"))).is_empty());
    }

    #[test]
    fn token_hello_pins_and_bad_hello_drops() {
        let mut p = GcsPolicy::new(&json!({ "cap": ["tk"] }), Some("open"), 30_000);
        let tk = p.m_token.unwrap();
        let mut peers = [None, None];
        let mut ctx = PolicyCtx::new(&mut peers, 1_000);
        assert_eq!(p.hook(SIDE_UNIT, addr("1.1.1.1:5"), b"\xfdmav", &mut ctx), Verdict::drop(DROP_UNIT_UNPINNED));
        let mut hello = HELLO_MAGIC.to_vec();
        hello.extend_from_slice(&tk);
        assert_eq!(p.hook(SIDE_UNIT, addr("1.1.1.1:5"), &hello, &mut ctx), Verdict::Consume);
        assert!(ctx.changed());
        assert_eq!(p.hook(SIDE_UNIT, addr("1.1.1.1:5"), b"\xfdmav", &mut ctx), Verdict::Forward);
        assert_eq!(p.hook(SIDE_UNIT, addr("2.2.2.2:5"), b"DEU1short", &mut ctx), Verdict::drop(DROP_UNIT_BAD_HELLO));
        assert_eq!(p.reply()["tk"].as_str().unwrap().len(), 22);

        let exported = p.export();
        let mut q = GcsPolicy::new(&json!({}), Some("open"), 30_000);
        let mut peers2 = [None, None];
        let mut ctx2 = PolicyCtx::new(&mut peers2, 1_000);
        q.import(&exported, &mut ctx2);
        assert_eq!(q.m_token, Some(tk));
        assert_eq!(ctx2.get_peer(SIDE_UNIT), Some(addr("1.1.1.1:5")));
    }
}

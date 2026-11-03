//! Loads server.config (JSON with // and block comments), deep-merges
//! server.config.local on top if present, like the other DroneEngage
//! servers. `--config=<file>` on the command line loads that file instead
//! (and `<file>.local` on top if present), e.g. for the simulator or tests.
//!
//! Relative paths inside the configuration (ssl files, key files, the shared
//! secret file, state_file) are resolved against `base_dir`, which is the
//! working directory the relay was started in (scripts/run_relay.sh starts it
//! in the repository root).

use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::{is_true, js_number, js_number_or, js_parse_int, js_to_string};

pub const CONFIG_FILE: &str = "server.config";
pub const LOCAL_CONFIG_FILE: &str = "server.config.local";

/// Removes // and /* */ comments while leaving string contents untouched
/// (so "http://..." values survive).
pub fn strip_comments(p_text: &str) -> String {
    let c: Vec<char> = p_text.chars().collect();
    let mut v_out = String::with_capacity(p_text.len());
    let mut v_in_string = false;
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        let n = c.get(i + 1).copied();
        if v_in_string {
            v_out.push(ch);
            if ch == '\\' {
                if let Some(n) = n {
                    v_out.push(n);
                }
                i += 2;
                continue;
            }
            if ch == '"' {
                v_in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            v_in_string = true;
            v_out.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && n == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && n == Some('*') {
            i += 2;
            while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i += 2;
            continue;
        }
        v_out.push(ch);
        i += 1;
    }
    v_out
}

/// Deep-merges p_override into p_base. Objects merge recursively; arrays and
/// scalars are replaced.
pub fn deep_merge(p_base: &Value, p_override: &Value) -> Value {
    match (p_base, p_override) {
        (Value::Object(b), Value::Object(o)) => {
            let mut v_out: Map<String, Value> = b.clone();
            for (k, v) in o {
                let v_new = match v_out.get(k) {
                    Some(old @ Value::Object(_)) if v.is_object() => deep_merge(old, v),
                    _ => v.clone(),
                };
                v_out.insert(k.clone(), v_new);
            }
            Value::Object(v_out)
        }
        (_, o) => o.clone(),
    }
}

fn parse_file(p_file: &Path) -> Result<Value, String> {
    let v_text =
        fs::read_to_string(p_file).map_err(|e| format!("cannot read config file {}: {}", p_file.display(), e))?;
    serde_json::from_str(&strip_comments(&v_text))
        .map_err(|e| format!("invalid config file {}: {}", p_file.display(), e))
}

/// Loads server.config (+ server.config.local) from p_dir.
pub fn load_config_value(p_dir: &Path) -> Result<Value, String> {
    let mut v_config = parse_file(&p_dir.join(CONFIG_FILE))?;
    let v_local = p_dir.join(LOCAL_CONFIG_FILE);
    if v_local.exists() {
        v_config = deep_merge(&v_config, &parse_file(&v_local)?);
    }
    Ok(v_config)
}

/// Loads an explicit config file (and `<file>.local` if present).
pub fn load_config_file_value(p_file: &Path) -> Result<Value, String> {
    let mut v_config = parse_file(p_file)?;
    let mut v_local = p_file.as_os_str().to_owned();
    v_local.push(".local");
    let v_local = PathBuf::from(v_local);
    if v_local.exists() {
        v_config = deep_merge(&v_config, &parse_file(&v_local)?);
    }
    Ok(v_config)
}

/// `--config=<file>` from p_argv, or None.
pub fn config_arg(p_argv: &[String]) -> Option<String> {
    p_argv.iter().find_map(|a| a.strip_prefix("--config=").map(str::to_string))
}

/// The m_configuration object with typed accessors. `raw` keeps every key.
#[derive(Debug, Clone)]
pub struct Config {
    pub raw: Value,
    pub base_dir: PathBuf,

    pub server_id: String,
    pub server_ip: String,
    pub server_port: u16,

    pub enable_ssl: bool,
    pub ssl_key_file: Option<String>,
    pub ssl_cert_file: Option<String>,
    pub allow_fake_ssl: bool,

    pub s2s_cert_enabled: bool,
    /// server_id -> public key file
    pub s2s_trusted_server_keys: Vec<(String, String)>,
    pub s2s_my_private_key: Option<String>,
    pub s2s_shared_secret_file: Option<String>,

    pub udp_bind_ip: String,
    pub public_host: String,
    /// as configured; validated by RelayPairs
    pub udp_port_range: Value,
    pub allow_fixed_port: bool,
    pub udp_buffer_bytes: u64,

    pub idle_timeout_s: f64,
    pub reaper_interval_s: f64,
    pub owner_grace_s: f64,
    pub state_file: String,

    pub require_unit_token: bool,
    pub gcs_peer_policy: Option<String>,
    /// seconds of GCS silence after which the tofu pin can move to a new
    /// source; 0 = never released
    pub gcs_idle_release_s: f64,
    /// seconds a dropped GCS source's connection attempt waits for an
    /// answer before it counts as a reject
    pub gcs_request_timeout_s: f64,
    /// default reject duration (seconds) when peer_reject omits secs
    pub gcs_reject_default_s: f64,
    /// cap (seconds) on peer_reject's secs
    pub gcs_reject_max_s: f64,
    /// rejected-IP entries kept per pair; the oldest is evicted when full
    pub gcs_max_rejects: i64,
    pub max_pps_per_socket: f64,
    pub max_bps_per_socket: f64,

    pub ignore_log: bool,
    pub debug_logging: bool,
}

fn opt_string(p_value: Option<&Value>) -> Option<String> {
    match p_value {
        None | Some(Value::Null) => None,
        Some(v) => Some(js_to_string(v)),
    }
}

fn string_or(p_value: Option<&Value>, p_default: &str) -> String {
    match opt_string(p_value) {
        Some(s) if !s.is_empty() => s,
        _ => p_default.to_string(),
    }
}

impl Config {
    /// Typed view of a configuration object. Relative paths resolve against p_base_dir.
    pub fn from_value(p_raw: Value, p_base_dir: impl Into<PathBuf>) -> Config {
        let g = |k: &str| p_raw.get(k);
        let v_port = js_number(g("server_port"));
        let v_keys = match g("s2s_trusted_server_keys") {
            Some(Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), js_to_string(v))).collect(),
            _ => Vec::new(),
        };
        Config {
            base_dir: p_base_dir.into(),
            server_id: opt_string(g("server_id")).unwrap_or_default(),
            server_ip: string_or(g("server_ip"), "0.0.0.0"),
            server_port: if v_port.is_finite() && (0.0..65536.0).contains(&v_port) { v_port as u16 } else { 0 },
            enable_ssl: is_true(g("enable_SSL")),
            ssl_key_file: opt_string(g("ssl_key_file")).filter(|s| !s.is_empty()),
            ssl_cert_file: opt_string(g("ssl_cert_file")).filter(|s| !s.is_empty()),
            allow_fake_ssl: is_true(g("allow_fake_SSL")),
            s2s_cert_enabled: is_true(g("s2s_cert_enabled")),
            s2s_trusted_server_keys: v_keys,
            s2s_my_private_key: opt_string(g("s2s_my_private_key")),
            s2s_shared_secret_file: opt_string(g("s2s_shared_secret_file")),
            udp_bind_ip: string_or(g("udp_bind_ip"), "0.0.0.0"),
            public_host: string_or(g("public_host"), "127.0.0.1"),
            udp_port_range: g("udp_port_range").cloned().unwrap_or(Value::Null),
            allow_fixed_port: !matches!(g("allow_fixed_port"), Some(Value::Bool(false))),
            udp_buffer_bytes: js_parse_int(g("udp_buffer_bytes")).filter(|v| *v > 0).unwrap_or(0) as u64,
            idle_timeout_s: js_number_or(g("idle_timeout_s"), 300.0),
            reaper_interval_s: js_number_or(g("reaper_interval_s"), 60.0),
            owner_grace_s: js_number_or(g("owner_grace_s"), 120.0),
            state_file: match g("state_file") {
                Some(Value::String(s)) => s.clone(),
                _ => String::new(),
            },
            require_unit_token: is_true(g("require_unit_token")),
            gcs_peer_policy: opt_string(g("gcs_peer_policy")),
            gcs_idle_release_s: js_number_or(g("gcs_idle_release_s"), 30.0),
            gcs_request_timeout_s: js_number_or(g("gcs_request_timeout_s"), 15.0),
            gcs_reject_default_s: js_number_or(g("gcs_reject_default_s"), 10.0),
            gcs_reject_max_s: js_number_or(g("gcs_reject_max_s"), 3600.0),
            gcs_max_rejects: js_parse_int(g("gcs_max_rejects")).filter(|v| *v > 0).unwrap_or(32),
            max_pps_per_socket: js_number_or(g("max_pps_per_socket"), 0.0),
            max_bps_per_socket: js_number_or(g("max_bps_per_socket"), 0.0),
            ignore_log: is_true(g("ignoreLog")),
            debug_logging: is_true(g("debug_logging")),
            raw: p_raw,
        }
    }

    /// Loads `server.config` (+ `.local`) from p_dir; paths resolve against p_dir.
    pub fn load(p_dir: &Path) -> Result<Config, String> {
        Ok(Config::from_value(load_config_value(p_dir)?, p_dir))
    }

    /// Loads an explicit file (+ `<file>.local`); paths resolve against p_base_dir.
    pub fn load_file(p_file: &Path, p_base_dir: &Path) -> Result<Config, String> {
        Ok(Config::from_value(load_config_file_value(p_file)?, p_base_dir))
    }

    /// p_path relative to base_dir (absolute paths stay as they are).
    pub fn resolve(&self, p_path: &str) -> PathBuf {
        self.base_dir.join(p_path).components().filter(|c| !matches!(c, std::path::Component::CurDir)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shipped_config_parses_and_local_deep_merges() {
        let v_shipped = load_config_value(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap();
        assert_eq!(v_shipped["server_id"], json!("DE_UdpRelay_1"));
        assert_eq!(v_shipped["udp_port_range"], json!([40000, 40999]));
        let v_cfg = Config::from_value(v_shipped, ".");
        assert_eq!(v_cfg.server_port, 9100);
        assert!(v_cfg.enable_ssl);
        assert_eq!(v_cfg.gcs_peer_policy.as_deref(), Some("tofu"));

        let v_dir = tempfile::tempdir().unwrap();
        fs::write(
            v_dir.path().join("server.config"),
            "{ // comment\n \"a\": {\"b\": 1, \"c\": 2}, \"url\": \"http://x//y\", /* block */ \"r\": [1, 2] }",
        )
        .unwrap();
        fs::write(v_dir.path().join("server.config.local"), "{ \"a\": {\"c\": 3}, \"r\": [9] }").unwrap();
        let v_cfg = load_config_value(v_dir.path()).unwrap();
        assert_eq!(v_cfg, json!({ "a": { "b": 1, "c": 3 }, "url": "http://x//y", "r": [9] }));
    }

    #[test]
    fn config_file_arg_and_local() {
        let v_dir = tempfile::tempdir().unwrap();
        let v_file = v_dir.path().join("relay.config");
        fs::write(&v_file, "// test\n{\"server_id\": \"S\", \"idle_timeout_s\": 0}").unwrap();
        fs::write(v_dir.path().join("relay.config.local"), "{\"server_id\": \"L\"}").unwrap();
        let v_cfg = Config::load_file(&v_file, v_dir.path()).unwrap();
        assert_eq!(v_cfg.server_id, "L");
        assert_eq!(v_cfg.idle_timeout_s, 300.0);
        let v_args = vec!["-x".to_string(), "--config=/a/b".to_string()];
        assert_eq!(config_arg(&v_args).as_deref(), Some("/a/b"));
        assert!(load_config_file_value(&v_dir.path().join("missing")).is_err());
        fs::write(&v_file, "{ nope").unwrap();
        assert!(load_config_file_value(&v_file).unwrap_err().contains("invalid config file"));
    }
}

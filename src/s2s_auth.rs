//! Server-to-Server (S2S) authentication helper.
//!
//! Secures S2S WebSocket channels with a challenge-response handshake:
//!   1- The ACCEPTING side sends a random nonce challenge.
//!   2- The CONNECTING side answers with an Ed25519 signature of the nonce
//!      (s2s_cert_enabled) or HMAC-SHA256(nonce, shared secret).
//!   3- The ACCEPTING side verifies the answer before trusting the peer.
//!
//! Ported from droneengage_storage_server/src/js_s2s_auth.js; the wire
//! protocol is identical so the comm server's existing client code works.
//!
//! Config keys:
//!   s2s_cert_enabled       : true  -> Ed25519 challenge against s2s_trusted_server_keys
//!                            false -> shared-secret HMAC (s2s_shared_secret_file or env de_s2s_shared_secret)
//!   s2s_my_private_key     : PEM path - used when this node CONNECTS out (tests only here).
//!   s2s_trusted_server_keys: server_id -> public key file path (when ACCEPTING peers).
//!                            Example: { "DE_CommSrv": "./ssl_local/DE_ServerComm_public.pem" }
//!
//! Key file paths are resolved against the configuration's base directory.

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use base64::engine::DecodePaddingMode;
use base64::Engine as _;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use subtle::ConstantTimeEq;

use crate::colors;
use crate::config::Config;
use crate::util::js_to_string;

pub const S2S_AUTH_CHALLENGE: &str = "challenge";
pub const S2S_AUTH_RESPONSE: &str = "response";
/// ms to complete the handshake before the connection is dropped
pub const S2S_AUTH_HANDSHAKE_TIMEOUT_MS: u64 = 8000;

/// Auth methods carried in the challenge envelope 'method' field.
pub const S2S_AUTH_METHOD_ED25519: &str = "ed25519";
pub const S2S_AUTH_METHOD_HMAC: &str = "hmac-sha256";

/// Env var alternative to s2s_shared_secret_file.
pub const S2S_SHARED_SECRET_ENV: &str = "de_s2s_shared_secret";
pub const S2S_SHARED_SECRET_MIN_LENGTH: usize = 16;

/// Like Node's Buffer.from(x, 'base64'): padding optional.
const STANDARD_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// True when the string looks like a shipped placeholder rather than a real
/// secret. A placeholder value in config must fail closed — a shipped default
/// is a public credential.
pub fn is_placeholder_secret(p_value: Option<&str>) -> bool {
    let Some(v) = p_value else { return true };
    let v = v.trim().to_lowercase();
    if v.is_empty() {
        return true;
    }
    const PLACEHOLDERS: [&str; 10] = [
        "change_me",
        "changeme",
        "change-me",
        "change this",
        "placeholder",
        "your-secret",
        "your_secret",
        "todo",
        "secret",
        "xxx",
    ];
    PLACEHOLDERS.contains(&v.as_str())
}

/// Loads the shared secret used in HMAC mode (s2s_cert_enabled == false).
/// The secret is never stored in server.config: it comes from the
/// de_s2s_shared_secret env var (p_env_secret) or from the file named by
/// s2s_shared_secret_file (chmod 600). When p_auto_generate is true a missing
/// secret file is created with a random 32-byte hex secret on first boot.
/// Errors on missing/placeholder/weak secrets — callers must fail closed.
pub fn load_shared_secret(
    p_config: &Config,
    p_env_secret: Option<&str>,
    p_auto_generate: bool,
) -> Result<String, String> {
    let v_secret = if let Some(v_env) = p_env_secret {
        v_env.trim().to_string()
    } else {
        let Some(v_file) = &p_config.s2s_shared_secret_file else {
            return Err(format!(
                "S2S shared-secret mode is active (s2s_cert_enabled=false) but no secret is configured. \
                 Set {} or s2s_shared_secret_file.",
                S2S_SHARED_SECRET_ENV
            ));
        };
        let v_path = p_config.resolve(v_file);
        if v_path.exists() {
            fs::read_to_string(&v_path)
                .map_err(|e| format!("S2S shared secret file unreadable: {}: {}", v_path.display(), e))?
                .trim()
                .to_string()
        } else if p_auto_generate {
            let mut v_bytes = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut v_bytes);
            let v_new: String = v_bytes.iter().map(|b| format!("{:02x}", b)).collect();
            let mut v_opts = fs::OpenOptions::new();
            v_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                v_opts.mode(0o600);
            }
            v_opts
                .open(&v_path)
                .and_then(|mut f| f.write_all(format!("{}\n", v_new).as_bytes()))
                .map_err(|e| format!("cannot write S2S shared secret file {}: {}", v_path.display(), e))?;
            println!("{}S2S shared secret auto-generated at {}{}", colors::FG_YELLOW, v_path.display(), colors::RESET);
            v_new
        } else {
            return Err(format!("S2S shared secret file not found: {}", v_path.display()));
        }
    };

    if is_placeholder_secret(Some(&v_secret)) {
        return Err(
            "S2S shared secret is missing or a placeholder value — refusing to run insecurely (fail closed)".into()
        );
    }
    if v_secret.chars().count() < S2S_SHARED_SECRET_MIN_LENGTH {
        return Err(format!(
            "S2S shared secret too short (min {} chars) — refusing to run insecurely (fail closed)",
            S2S_SHARED_SECRET_MIN_LENGTH
        ));
    }
    Ok(v_secret)
}

/// Loads the Ed25519 public keys used to verify responses (server_id -> key).
pub fn load_public_keys(p_config: &Config) -> Result<HashMap<String, VerifyingKey>, String> {
    let mut v_keys = HashMap::new();
    for (v_id, v_file) in &p_config.s2s_trusted_server_keys {
        let v_path = p_config.resolve(v_file);
        let v_pem = fs::read_to_string(&v_path).map_err(|e| format!("cannot read {}: {}", v_path.display(), e))?;
        let v_key = VerifyingKey::from_public_key_pem(&v_pem)
            .map_err(|e| format!("invalid Ed25519 public key {}: {}", v_path.display(), e))?;
        v_keys.insert(v_id.clone(), v_key);
    }
    Ok(v_keys)
}

/// Loads the Ed25519 PRIVATE key (s2s_my_private_key) used to sign challenges.
pub fn load_private_key(p_config: &Config) -> Result<SigningKey, String> {
    let Some(v_file) = &p_config.s2s_my_private_key else {
        return Err("s2s_my_private_key is not configured".into());
    };
    let v_path = p_config.resolve(v_file);
    let v_pem = fs::read_to_string(&v_path).map_err(|e| format!("cannot read {}: {}", v_path.display(), e))?;
    SigningKey::from_pkcs8_pem(&v_pem).map_err(|e| format!("invalid Ed25519 private key {}: {}", v_path.display(), e))
}

/// Generates a random nonce (challenge).
pub fn generate_nonce() -> String {
    let mut v_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut v_bytes);
    v_bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Answers a nonce challenge with base64 HMAC-SHA256(nonce, shared_secret).
/// The secret itself is never sent on the wire.
pub fn hmac_sign(p_secret: &str, p_nonce: &str) -> String {
    let mut v_mac = Hmac::<Sha256>::new_from_slice(p_secret.as_bytes()).expect("HMAC accepts any key length");
    v_mac.update(p_nonce.as_bytes());
    STANDARD.encode(v_mac.finalize().into_bytes())
}

/// Signs a nonce with the private key; base64 signature.
pub fn sign(p_key: &SigningKey, p_nonce: &str) -> String {
    STANDARD.encode(p_key.sign(p_nonce.as_bytes()).to_bytes())
}

/// Builds the challenge envelope (sent by the accepting side). p_method tells
/// the peer which credential to answer with.
pub fn build_challenge(p_nonce: &str, p_method: Option<&str>) -> String {
    let mut v_obj = json!({ "s2s_auth": S2S_AUTH_CHALLENGE, "nonce": p_nonce });
    if let Some(m) = p_method {
        v_obj["method"] = json!(m);
    }
    v_obj.to_string()
}

/// Builds the response envelope (sent by the connecting side); p_sig is a
/// sign() or hmac_sign() result, p_id this server's id.
pub fn build_response(p_sig: &str, p_id: &str) -> String {
    json!({ "s2s_auth": S2S_AUTH_RESPONSE, "sig": p_sig, "id": p_id }).to_string()
}

/// Parses a raw WS message into an S2S auth envelope. None if the message is
/// not an S2S auth message (e.g. normal traffic).
pub fn parse_envelope(p_msg: &[u8]) -> Option<Value> {
    // binary chat payloads are never auth envelopes.
    if p_msg.first() != Some(&b'{') {
        return None;
    }
    let v_obj: Value = serde_json::from_slice(p_msg).ok()?;
    match v_obj.get("s2s_auth") {
        None | Some(Value::Null) => None,
        Some(_) => Some(v_obj),
    }
}

/// The accepting side's verifier, built once at start (fail closed).
pub enum S2sVerifier {
    Ed25519(HashMap<String, VerifyingKey>),
    Hmac(String),
}

impl S2sVerifier {
    /// Validates the S2S mode of p_config. Errors mean "refuse to start".
    /// p_env_secret: the de_s2s_shared_secret env var, if set.
    pub fn from_config(
        p_config: &Config,
        p_env_secret: Option<&str>,
        p_log: &dyn Fn(&str),
    ) -> Result<S2sVerifier, String> {
        if p_config.s2s_cert_enabled {
            if p_config.s2s_trusted_server_keys.is_empty() {
                p_log("WARNING: s2s_cert_enabled=true but s2s_trusted_server_keys is empty — EVERY connection will be rejected.");
                return Ok(S2sVerifier::Ed25519(HashMap::new()));
            }
            // load now so a bad key path fails at start, not on first connect
            return Ok(S2sVerifier::Ed25519(load_public_keys(p_config)?));
        }
        // errors on a missing / placeholder / short secret
        Ok(S2sVerifier::Hmac(load_shared_secret(p_config, p_env_secret, true)?))
    }

    pub fn method(&self) -> &'static str {
        match self {
            S2sVerifier::Ed25519(_) => S2S_AUTH_METHOD_ED25519,
            S2sVerifier::Hmac(_) => S2S_AUTH_METHOD_HMAC,
        }
    }

    /// Verifies a response envelope's sig (and id, in Ed25519 mode) against p_nonce.
    pub fn verify(&self, p_nonce: &str, p_sig: Option<&Value>, p_id: Option<&Value>) -> bool {
        let Some(v_sig) = p_sig.filter(|s| !s.is_null()) else {
            return false;
        };
        let v_sig = js_to_string(v_sig);
        match self {
            S2sVerifier::Hmac(v_secret) => verify_hmac(v_secret, p_nonce, &v_sig),
            S2sVerifier::Ed25519(v_keys) => {
                let Some(v_id) = p_id.filter(|s| !s.is_null()) else {
                    return false;
                };
                let v_id = js_to_string(v_id);
                let Some(v_key) = v_keys.get(&v_id) else {
                    println!("{}S2S verify error: unknown server_id {}{}", colors::ERROR, v_id, colors::RESET);
                    return false;
                };
                verify_ed25519(v_key, p_nonce, &v_sig)
            }
        }
    }
}

/// Verifies a base64 HMAC-SHA256 response against the nonce in constant time.
pub fn verify_hmac(p_secret: &str, p_nonce: &str, p_hmac: &str) -> bool {
    let v_expected = hmac_sign(p_secret, p_nonce);
    let (a, b) = (v_expected.as_bytes(), p_hmac.as_bytes());
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Verifies a base64 Ed25519 signature of the nonce.
pub fn verify_ed25519(p_key: &VerifyingKey, p_nonce: &str, p_signature: &str) -> bool {
    let Ok(v_bytes) = STANDARD_LENIENT.decode(p_signature.trim()) else {
        return false;
    };
    let Ok(v_sig) = Signature::from_slice(&v_bytes) else {
        return false;
    };
    p_key.verify_strict(p_nonce.as_bytes(), &v_sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::pkcs8::EncodePublicKey;

    fn cfg(p_raw: Value, p_dir: &std::path::Path) -> Config {
        Config::from_value(p_raw, p_dir)
    }

    #[test]
    fn hmac_roundtrip_wrong_secret_tampered_rejected() {
        let v_secret = "test-shared-secret-0123456789";
        let v_nonce = generate_nonce();
        assert_eq!(v_nonce.len(), 64);
        assert!(verify_hmac(v_secret, &v_nonce, &hmac_sign(v_secret, &v_nonce)));
        assert!(!verify_hmac(v_secret, &v_nonce, &hmac_sign("a-different-secret-9876543210", &v_nonce)));
        assert!(!verify_hmac(v_secret, &v_nonce, "AAAA"));
        let v = S2sVerifier::Hmac(v_secret.into());
        assert!(!v.verify(&v_nonce, None, None));
        assert!(!v.verify(&v_nonce, Some(&Value::Null), None));
        assert!(v.verify(&v_nonce, Some(&json!(hmac_sign(v_secret, &v_nonce))), None));
    }

    #[test]
    fn ed25519_right_key_accepted_other_key_and_unknown_id_rejected() {
        let v_dir = tempfile::tempdir().unwrap();
        let v_good = SigningKey::generate(&mut rand::rngs::OsRng);
        let v_other = SigningKey::generate(&mut rand::rngs::OsRng);
        let v_pub = v_dir.path().join("X_public.pem");
        fs::write(&v_pub, v_good.verifying_key().to_public_key_pem(Default::default()).unwrap()).unwrap();
        let v_cfg =
            cfg(json!({ "s2s_cert_enabled": true, "s2s_trusted_server_keys": { "X": "X_public.pem" } }), v_dir.path());
        let v = S2sVerifier::from_config(&v_cfg, None, &|_| {}).unwrap();
        assert_eq!(v.method(), S2S_AUTH_METHOD_ED25519);
        let v_nonce = generate_nonce();
        assert!(v.verify(&v_nonce, Some(&json!(sign(&v_good, &v_nonce))), Some(&json!("X"))));
        assert!(!v.verify(&v_nonce, Some(&json!(sign(&v_other, &v_nonce))), Some(&json!("X"))));
        assert!(!v.verify(&v_nonce, Some(&json!(sign(&v_good, &v_nonce))), Some(&json!("Z"))));
        assert!(!v.verify(&v_nonce, Some(&json!("garbage!")), Some(&json!("X"))));
    }

    #[test]
    fn secret_mode_refuses_missing_placeholder_short() {
        let v_dir = tempfile::tempdir().unwrap();
        let fn_start = |raw: Value, env: Option<&str>| S2sVerifier::from_config(&cfg(raw, v_dir.path()), env, &|_| {});
        let e = fn_start(json!({}), None).err().unwrap();
        assert!(e.contains("no secret is configured"), "{}", e);
        fs::write(v_dir.path().join("s.key"), "CHANGE_ME\n").unwrap();
        let e = fn_start(json!({ "s2s_shared_secret_file": "s.key" }), None).err().unwrap();
        assert!(e.contains("placeholder"), "{}", e);
        fs::write(v_dir.path().join("s.key"), "tiny\n").unwrap();
        let e = fn_start(json!({ "s2s_shared_secret_file": "s.key" }), None).err().unwrap();
        assert!(e.contains("too short"), "{}", e);
        let e = fn_start(json!({}), Some("secret")).err().unwrap();
        assert!(e.contains("placeholder"), "{}", e);
        assert!(fn_start(json!({}), Some("  long-enough-secret-123  ")).is_ok());
    }

    #[test]
    fn secret_file_generated_with_mode_600() {
        let v_dir = tempfile::tempdir().unwrap();
        let v_cfg = cfg(json!({ "s2s_shared_secret_file": "./gen.key" }), v_dir.path());
        let v = S2sVerifier::from_config(&v_cfg, None, &|_| {}).unwrap();
        let v_secret = fs::read_to_string(v_dir.path().join("gen.key")).unwrap();
        assert!(v_secret.trim().len() >= 32);
        assert!(matches!(v, S2sVerifier::Hmac(s) if s == v_secret.trim()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let v_mode = fs::metadata(v_dir.path().join("gen.key")).unwrap().permissions().mode();
            assert_eq!(v_mode & 0o777, 0o600);
        }
    }

    #[test]
    fn envelopes() {
        assert!(parse_envelope(b"\x01binary").is_none());
        assert!(parse_envelope(br#"{"mt":"open"}"#).is_none());
        assert!(parse_envelope(br#"{"s2s_auth":"response","sig":"x"}"#).is_some());
        let c: Value = serde_json::from_str(&build_challenge("n", Some(S2S_AUTH_METHOD_HMAC))).unwrap();
        assert_eq!(c, json!({ "s2s_auth": "challenge", "nonce": "n", "method": "hmac-sha256" }));
    }
}

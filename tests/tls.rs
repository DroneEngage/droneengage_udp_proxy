//! wss: the control API over TLS with a throwaway self-signed certificate
//! (made with the openssl command; skipped when it is not installed).

mod common;

use common::*;
use droneengage_udp_proxy::s2s_auth;
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::Message;

/// Accepts the relay's self-signed certificate (like allow_fake_SSL peers).
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn next_json<S>(p_ws: &mut S) -> Value
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        if let Message::Text(t) = p_ws.next().await.unwrap().unwrap() {
            return serde_json::from_str(t.as_str()).unwrap();
        }
    }
}

#[tokio::test]
async fn wss_handshake_and_request_over_tls() {
    let v_dir = tempfile::tempdir().unwrap();
    let (v_key, v_crt) = (v_dir.path().join("domain.key"), v_dir.path().join("domain.crt"));
    let v_made = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"])
        .args(["-subj", "/CN=localhost", "-keyout"])
        .arg(&v_key)
        .arg("-out")
        .arg(&v_crt)
        .output();
    if !v_made.map(|o| o.status.success()).unwrap_or(false) {
        eprintln!("openssl not available, skipping");
        return;
    }
    let v_relay = start_relay(
        json!({ "enable_SSL": true, "ssl_key_file": v_key.to_str().unwrap(), "ssl_cert_file": v_crt.to_str().unwrap() }),
        RelayDeps::default(),
    )
    .await;

    let v_provider = Arc::new(ring::default_provider());
    let v_client_cfg = rustls::ClientConfig::builder_with_provider(v_provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(v_provider)))
        .with_no_client_auth();
    let v_tcp = tokio::net::TcpStream::connect((HOST, v_relay.port)).await.unwrap();
    let v_tls = tokio_rustls::TlsConnector::from(Arc::new(v_client_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), v_tcp)
        .await
        .unwrap();
    let (mut v_ws, _) =
        tokio_tungstenite::client_async(format!("wss://localhost:{}", v_relay.port), v_tls).await.unwrap();

    let v_challenge = next_json(&mut v_ws).await;
    assert_eq!(v_challenge["method"], s2s_auth::S2S_AUTH_METHOD_HMAC);
    let v_sig = s2s_auth::hmac_sign(SECRET, v_challenge["nonce"].as_str().unwrap());
    v_ws.send(Message::text(s2s_auth::build_response(&v_sig, "X"))).await.unwrap();
    let v_auth = next_json(&mut v_ws).await;
    assert_eq!(v_auth["type"], "auth_success");
    assert_eq!(v_auth["relay_id"], "DE_UdpRelay_test");

    v_ws.send(Message::text(json!({ "mt": "stats", "ms": {}, "rid": 1 }).to_string())).await.unwrap();
    let v_stats = next_json(&mut v_ws).await;
    assert_eq!(v_stats["rid"], 1);
    assert_eq!(v_stats["success"], true);
    assert_eq!(v_stats["ms"]["pairs"], 0);
    let _ = v_ws.close(None).await;
    v_relay.stop().await;
}

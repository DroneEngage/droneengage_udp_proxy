# Changelog

Major changes to the DroneEngage UDP relay server, newest first.

## [0.2.0] - Unreleased

The server is rewritten in Rust (tokio, tokio-tungstenite, rustls). It is a
drop-in replacement for the Node.js version:

- **Unchanged:** the control API messages, the S2S handshake (HMAC and
  Ed25519), `server.config` and `server.config.local`, `--config=<file>`, and
  the `state_file` format. Leases saved by 0.1.0 are restored by 0.2.0.
- **Build and run:** `cargo build --release` builds
  `target/release/droneengage-udp-proxy`. `scripts/run_relay.sh` builds it when
  it's missing and runs it. Node.js and `npm install` are no longer needed.
- **Paths:** relative paths in the configuration resolve against the working
  directory. `run_relay.sh` and the systemd unit use the checkout root, which
  is where 0.1.0 resolved them.
- **Tests:** the Node test suites are ported to `cargo test`. There is a new
  wss (TLS) end-to-end test.

## [0.1.0] - Unreleased

First version: the UDP proxy split out of droneengage_server
(design: droneengage_server/wiki/UdpRelayServer.md).

- **Pair engine (TASK-50):**
  - Pairs are keyed by (account, unit) and allocated only from
    `udp_port_range`.
  - Each pair has per-socket counters and pps/bps limits, an admin block,
    and a reaper that handles idle pairs, not-ready pairs and resume after
    suspend.
- **Control API (TASK-51):**
  - S2S-authenticated wss (Ed25519 or shared-secret HMAC, fail closed).
  - Requests: `open`, `close`, `unit_offline`, `unit_online`, `sync`,
    `block`, `list` and `stats`, plus `closed`/`changed` pushes.
  - Pairs are owned by the comm server that opened them, which has
    `owner_grace_s` to come back.
- **GCS-side pinning (TASK-53):** `gcs_peer_policy` is one of `open`,
  `allowlist`, `tofu` or `allowlist_then_tofu`, managed with `peer_allow` and
  `peer_reset`.
- **Unit token (TASK-55):** `cap: ["tk"]` makes `open` return a token.
  `DEU1` hello datagrams pin socket1, and `require_unit_token` refuses units
  without one.
- **Leases across restarts (TASK-56):** `state_file` persists leases, so
  ports, pins and tokens survive a restart. Moved ports are announced with
  `changed`. `--config=<file>` is new.
- **Deployment:** `scripts/run_relay.sh` and an example systemd unit,
  `scripts/de_udp_relay.service`.

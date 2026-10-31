# AGENTS.md — droneengage_udp_proxy

Standalone MAVLink UDP relay (binary `droneengage-udp-proxy`). Relays
MAVLink between a drone's `de_mavlink` module and third-party GCSs
(QGroundControl, Mission Planner). It replaces the UDP proxy that used to
be built into the comm server; the comm server acts as broker and drives
it over an S2S-authenticated wss control link. **Rust (tokio)**; the Node
original is on `pr_nodejs_last_version`. Wire protocol, `server.config`
and state-file format unchanged. Design:
`../droneengage_server/wiki/UdpRelayServer.md` (epic GL-0059). See
`../../AGENTS.md`.

## Build / test / run

    cargo build --release     # -> target/release/droneengage-udp-proxy
    cargo test                # unit + integration tests (tests/)

Config: `server.config` + `server.config.local`, or `--config=<file>`.
`../sh_start_servers.sh` starts it with the other servers.

## Source layout

`src/` — `main.rs` (config, kernel-buffer check, engine, control
server), `relay_pairs.rs` (pair engine `RelayPairs` + `PairPolicy`
hook), `control_server.rs` (wss control API), `gcs_policy.rs` (GCS-side
peer pinning, unit token), `s2s_auth.rs` (S2S handshake),
`state_store.rs` (atomic lease persistence), `config.rs`,
`kernel_buffers.rs`, `util.rs`, `colors.rs`. `tests/` — integration
tests. `scripts/` — helpers.

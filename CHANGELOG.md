# Changelog

Major changes to the DroneEngage UDP relay server, newest first.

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

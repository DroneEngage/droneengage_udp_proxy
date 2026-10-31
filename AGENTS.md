# AGENTS.md — droneengage_udp_proxy

Standalone MAVLink UDP relay (binary `droneengage-udp-proxy`) between a
unit's `de_mavlink` and third-party GCSs (QGC/Mission Planner), driven
by the comm server over an S2S-authenticated wss link. **Rust (tokio)**;
Node original on `pr_nodejs_last_version`.

## Quickstart

    cargo build --release     # -> target/release/droneengage-udp-proxy
    cargo test                # unit + integration tests

## Index — `.agents/wiki/`

| File | What it covers |
|---|---|
| [`agents_overview.md`](.agents/wiki/agents_overview.md) | pair engine + policy hooks, config, source layout, design doc pointer |

See `../../AGENTS.md` for the workspace and shared server conventions.

# tests/bench — UDP relay load bench (GL-0089)

A kept load tool for `droneengage-udp-proxy`. It spawns the real relay
binary, opens pairs over the S2S control API exactly like the comm server
does, learns the GCS/unit pins through the real `GcsPolicy` path (TOFU pin
and the `DEU1` unit-token hello), then drives N drone/GCS socket pairs
with blocking sender and receiver threads and reports delivered rate,
loss and client CPU.

It is a manual tool, not a test: a bare `cargo test` runs the target with
no arguments, which prints usage and exits green. `cargo test <filter>` and
`cargo test -- --nocapture` also pass through it untouched: a bare first word
or a libtest flag means cargo is running the suite, not the bench.

The trigger is the first word: anything without a leading `-` is read as a
`cargo test <filter>`. A mistyped bench command therefore does nothing and
still exits green — every bench option starts with `--`.

## Running

    cargo build --release
    cargo test --release --test bench -- [options]

    # unpaced baseline, 10 pairs split 7 + 3 across two accounts
    cargo test --release --test bench -- \
        --fleet benchA:7,benchB:3 --mode airgap --unpaced --duration 5

    # paced sweep: doubles --pps-min to --pps-max, stops at >= 1% loss
    cargo test --release --test bench -- \
        --fleet benchA:10 --mode public --sweep

## Options

| option | default | meaning |
|---|---|---|
| `--fleet A:3,B:7` | `fleet:1` | pairs per account |
| `--mode public\|airgap` | `airgap` | presets below |
| `--direction up\|down\|both` | `up` | up = drone→GCS (the high-rate path) |
| `--bytes N` | `300` | datagram size |
| `--unpaced` | on when no `--pps`/`--sweep` | send as fast as possible |
| `--pps R` | — | paced, R datagrams/s per sender |
| `--sweep` | off | paced levels doubling `--pps-min`→`--pps-max` (500→200000), stops at `--loss-stop` % (1.0) |
| `--duration S` | 5 | measured window per run |
| `--warmup S` | 1 | warm-up before the window |
| `--port-range LO:HI` | `40000:40999` | relay `udp_port_range` |
| `--buffer N` | `4194304` | relay `udp_buffer_bytes` |
| `--relay-bin PATH` | `target/release/droneengage-udp-proxy` | relay binary |
| `--max-pps` / `--max-bps` | mode preset | per-socket limit overrides |
| `--policy` / `--require-token` | mode preset | policy overrides |
| `--out FILE` | — | write the JSON report to FILE too |
| `--verbose` | off | show the relay child's output |

## Mode presets

- **public** — `gcs_peer_policy: tofu`, `require_unit_token: true`, and the
  shipped limits `max_pps_per_socket: 2000`, `max_bps_per_socket: 4000000`.
- **airgap** — the policy shipped in `server.config` (`open`, no unit
  token) with both limits off.

These are presets, not a definition of what deployments should run — the
human settles the real limits in GL-0091. Overrides (`--max-pps`, ...)
let you measure any candidate value.

## Report

JSON to stdout and to `--out`: the mode/limit/policy/fleet echo, kernel
buffer facts (`rmem_max`, `wmem_max`, what `SO_RCVBUF`/`SO_SNDBUF`
actually granted — Linux reports ~2x the capped value), then per run:
sent, delivered, send/delivered rate, window and end-to-end loss %,
client CPU and relay CPU in cores, engine `rx`/`tx` and `rejected.*`
deltas. The sweep adds `max_paced_clean_per_sender`: the highest paced
rate under `--loss-stop` % loss, i.e. the usable rate for a fleet.

Notes on reading the numbers:

- Unpaced senders on loopback overstate loss — the sender kernel drops
  before the relay is the bottleneck. Paced runs are the usable-rate
  number; unpaced shows the ceiling.
- `loss_pct_window` counts inside the measured window; `loss_pct_total`
  lets late datagrams drain and is the one compared against
  `--loss-stop`. `rejected.*` says where drops happened
  (`rate_limit`, `no_peer`, `gcs_unpinned`, ...).
- Client CPU is the bench process only (`/proc/self/stat`); relay CPU is
  the spawned child's — a paced run is meaningful only while the client
  is not itself saturated.
- The shipped `udp_buffer_bytes` 4 MB request is silently clamped by
  `net.core.rmem_max`/`wmem_max` (212992 on the review laptop): the report
  prints the granted size so baselines stay honest.

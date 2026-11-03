# droneengage-udp-proxy

Standalone UDP relay server for DroneEngage. It relays MAVLink between a
drone's `de_mavlink` module and a third-party GCS (QGroundControl, Mission
Planner). It replaces the UDP proxy built into the comm server
(`droneengage_server/src/comm_server/js_udp_proxy.js`), the same way
`droneengage_storage_server` was split out. The comm server acts as a broker
and drives this server over an S2S-authenticated wss link.

Design: `droneengage_server/wiki/UdpRelayServer.md` (epic GL-0059).

**Status:** the data plane (pair engine, TASK-50), the S2S-authenticated wss
control API with owner lifecycle (TASK-51), GCS-side peer pinning (TASK-53),
the unit-side token (TASK-55) and lease persistence (TASK-56) are in.

The server is written in Rust (tokio). It was ported from the original
Node.js implementation and keeps its wire protocol, configuration file and
state file format, so comm servers and existing deployments work unchanged.

| File | Role |
|---|---|
| `src/main.rs` | entry point: config, kernel buffer check, engine, control server |
| `src/relay_pairs.rs` | pair engine (`RelayPairs`) and the policy hook interface (`PairPolicy`) |
| `src/control_server.rs` | wss control API (`ControlServer`) |
| `src/gcs_policy.rs` | default per-pair policy: GCS-side pinning (`gcs_peer_policy`) and the unit token |
| `src/s2s_auth.rs` | S2S handshake, ported from droneengage_storage_server |
| `src/state_store.rs` | atomic lease persistence (`state_file`) |
| `src/config.rs` | `server.config` + `server.config.local` loader, or `--config=<file>` |
| `src/kernel_buffers.rs` | `check_and_fix_kernel_buffers` |
| `src/util.rs`, `src/colors.rs` | JavaScript-compatible value coercion, timestamps, console colors |

## How it works

A **pair** is two UDP sockets bound inside `udp_port_range`, keyed by
`(account, unit)`. A datagram that arrives on socket1 goes out of socket2 to
socket2's peer, and the other way round. A socket's peer is the last sender
it heard from. Until a peer is known, datagrams to it are dropped.

- **Policy hook:** each pair has a policy (`PairPolicy`) whose
  `hook(side, from, buf, ctx)` is called on every inbound datagram. It returns
  `Verdict::Forward`, `Verdict::Consume` (handled, not forwarded and not
  counted, e.g. a hello), or `Verdict::Drop(reason)`, counted in
  `rejected.<reason>` (plain `"drop"` counts as `policy`). A custom
  `HookFactory` can also add fields to the `open` reply. The default is the
  GCS pinning and unit token policy (next sections).
- **Rate limits:** inbound traffic above `max_pps_per_socket` or
  `max_bps_per_socket`, counted in 1 s windows, is dropped and counted as
  `rejected.rate_limit`.
- **Block:** an admin block keeps both sockets receiving but drops traffic in
  both directions.
- **Reaper** (every `reaper_interval_s`, timer unref'd):
  - A gap of more than 3× the interval means the host was suspended, so every
    pair is recreated on the same ports.
  - A pair that isn't ready is recreated. If that fails, it closes with
    `recreate_failed`.
  - An idle pair closes with `idle` only when its unit is marked offline.

```rust
use droneengage_udp_proxy::{Config, EngineDeps, OpenParams, PairEvent, RelayPairs};
let pairs = RelayPairs::new(&config, EngineDeps::default())?;
pairs.open(OpenParams::new("A", "u1").owner("S1").ports(0, 0).opts(json!({}))).await;
//  -> {en:true, socket1:{address,port}, socket2:{address,port}, pair_id, ...hook reply}
//  -> {en:false, error:"no_ports"}
pairs.close(&account, &unit, None).await;       // {en:false}, emits Closed/admin_close
pairs.block(&account, &unit, true).await;       // {applied}
pairs.mark_offline(&account, &unit).await;  pairs.mark_online(&account, &unit).await;
pairs.recreate(&account, &unit).await;          // same ports, keeps the block
pairs.peer_change_port(&account, &unit).await;  // new random socket2 port, emits Changed
pairs.peer_reject(&account, &unit, "10.1.2.3", None).await;  // ban a GCS IP (secs caps via config)
pairs.peer_switch(&account, &unit, "10.1.2.3", Some(&json!(5050))).await;  // approve a waiting attempt
pairs.peer_kick(&account, &unit, None).await;               // reject the pinned GCS's IP, free the lock
pairs.list(None).await;  pairs.stats().await;  pairs.shutdown().await;
pairs.on(|ev| match ev {
    PairEvent::Closed { reason, .. } => {}      // idle | recreate_failed | admin_close | owner_lost
    PairEvent::Recreated { ready, .. } => {}
    PairEvent::Changed { .. } => {}
    PairEvent::GcsSwitched { reason, .. } => {} // same_ip | idle
});
```

### GCS-side pinning (socket2)

Anyone who can reach socket2 can send MAVLink to the flight controller, so
socket2 only accepts the GCS that `gcs_peer_policy` allows.

| `gcs_peer_policy` | socket2 accepts | Others are counted as |
|---|---|---|
| `open` | every source; the last sender gets the telemetry (today's built-in proxy) | — |
| `allowlist` | sources whose IP is in the pair's allowlist (`open.gcs_ips`, `peer_allow`) | `gcs_not_allowed` |
| `tofu` | the first source (ip:port) only, until `peer_reset {side:'gcs'}` — plus the two automatic moves below | `gcs_unpinned` |
| `allowlist_then_tofu` (default when unset) | `allowlist` once the allowlist has entries, `tofu` before that | either |

In plain words: `open` is the old free-for-all for closed networks.
`allowlist` admits only IPs the owner named — for private setups where
every GCS is known ahead of time. `tofu` trusts whoever speaks first and
locks to them, with the operator deciding every later claimant.
`allowlist_then_tofu` does `tofu` until the first `peer_allow` lands,
then `allowlist` forever after.

**Public servers ship `tofu`, not `allowlist_then_tofu`.** The comm
server sends `peer_allow` for every GCS that joins the unit's group, so
under `allowlist_then_tofu` the pair flips into `allowlist` as soon as
one browser session exists — and a *locked* tofu GCS that is not itself
allowlisted gets cut off mid-flight. Pure `tofu` ignores the allowlist
entirely, so the lock-holder keeps the link and every stranger becomes
a reported attempt instead. Private deployments that want a hard list
can still pick `allowlist`.

Note the `DEU1` unit token protects the **drone side only** — it stops
strangers from opening socket1 and reading telemetry. Socket2 has no
token (a stock QGC can't carry one); `gcs_peer_policy` is the only
GCS-side defense, which is why `open` must not be used publicly.

Dropped datagrams don't change socket2's peer, so an attacker can't redirect
the telemetry either. `list` rows show the state in
`pinned.gcs = {policy, mode, ip?, port?, allowlist?}`.

In `tofu` the pin also moves without an operator, because UDP cannot detect
a disconnect (a QGC restart changes only the source port, and a dead GCS
goes silent):

- **Same-IP return:** a source with the pinned IP on a new port takes the
  lock at once — that is QGC restarting, not an attacker.
- **Idle release:** the relay remembers when the pinned GCS last sent a
  datagram. After `gcs_idle_release_s` (default 30 s, `0` disables) of
  silence the next source takes the lock. Only traffic *from the GCS*
  counts — the unit's telemetry does not keep the pin alive.

Either move pushes `gcs_switched` with the new source and the reason
(`same_ip` or `idle`), so the owner learns where the lock went. Pins are
kept in the state file across restarts, but the idle clock is not: a
restored pin counts as heard at the restart, so a restart can never make a
lock look idle.

A source dropped as `gcs_unpinned` does not just raise a counter: the
pair keeps one *waiting request* and pushes `gcs_attempt` with the
source's address — that is how the operator learns a GCS is knocking.
Further packets from the same source do not push again, and other
sources only raise the `others` count (faked addresses can look like
endless new sources), with the push rate-limited to at most one every
three seconds per pair. If nobody answers, the request expires after
`gcs_request_timeout_s` (default 15 s) and the source is rejected for
`gcs_reject_default_s` (default 10 s). Rejected sources are matched by
IP — a new port cannot escape — drop under `gcs_rejected`, and raise no
new attempt until they expire. `peer_reject {account, unit, ip, secs}`
bans an IP outright (`secs` optional, default `gcs_reject_default_s`,
capped at `gcs_reject_max_s`). `peer_switch {account, unit, ip, port}`
*approves* the waiting request: pin and socket2 peer move to that
address in one step, so no third source can take the lock in between;
it only applies to the exact waiting address, so a stale approval is
refused and changes nothing. `peer_kick {account, unit, secs?}` drops
the current GCS — it rejects its IP and frees the lock, so the next
*other* source can take it. Both push `gcs_switched` with reason
`approved` or `kicked`. The reject list holds at most
`gcs_max_rejects` entries per pair (the oldest is evicted) and is never
saved to the state file. A pin landing or a `peer_reset` clears a
waiting attempt; `list` rows show the waiting `attempt` and the live
`rejected` list under `pinned.gcs`, and `stats` counts
`rejected.gcs_rejected`.

`peer_change_port` is the operator's escape hatch when a forgotten or
misconfigured GCS keeps sending to the port: socket2 is rebound on a new
random port and its lock is cleared — the first source there pins. It
stops a stray source, **not** a real scanner, which finds the new port
inside the range soon enough.

### Unit token (socket1)

socket1 is our own code (de_mavlink), so it can carry a secret:

- An `open` whose `cap` contains `"tk"` gets `tk` in the reply: 16 random
  bytes, base64url (22 characters). The token stays for the pair's life. A
  later open with `cap: ["tk"]` returns it again, or issues one for a pair
  opened without it.
- The unit sends a **hello** datagram, `"DEU1"` followed by the 16 raw token
  bytes, when it opens the socket and every 5 s. Hellos are never forwarded.
  A valid hello pins socket1's peer to its source. A hello from a new source
  re-pins, which handles NAT rebinding.
- With a token, other socket1 datagrams are forwarded only from the pinned
  source. Others count as `unit_unpinned`, including everything before the
  first hello. A `DEU1` datagram with a wrong token or length counts as
  `unit_bad_hello` and never re-pins. MAVLink frames start with `0xFD`/`0xFE`,
  so `DEU1` can't collide with them.
- Without `cap: ["tk"]` (today's de_mavlink), socket1 keeps the last-sender
  behaviour. With `require_unit_token: true`, such requests are refused with
  `en:false` and error `token_required`.
- `peer_reset {side: 'unit'}` clears the pin until the next valid hello.
- `list` rows show it in `pinned.unit = {mode: 'token'|'open', ip?, port?}`.

### Leases across restarts (`state_file`)

With `state_file` set (for example `./data/leases.json`; empty means
in-memory only), every change to a pair is saved. That covers open, close,
block, owner, the GCS allowlist and pins, and the unit token and pin. The
file is written atomically (temp file, fsync, rename), so a crash mid-write
leaves the previous complete file. It is mode 600, because it holds unit
tokens.

On start the relay re-binds every saved lease:

- **Same ports:** each lease gets its saved ports when they are free and in
  range. Its pins come back as the pinned peers, so traffic flows right away,
  and its token keeps working for de_mavlink's hellos.
- **Awaiting its owner:** each lease then waits up to `owner_grace_s` for its
  owner comm server to reconnect and `sync`, and closes with `owner_lost`
  otherwise.
- **Moved ports:** a lease whose port was taken gets a new one. Its owner
  receives a `changed` push with the new sockets right after it
  re-authenticates, and the comm server sends the unit an unsolicited 9008.

A stopped relay keeps the file, so the next start restores from it.

### Open semantics

- Requested ports are honoured only when `allow_fixed_port` is on, the port
  is inside `udp_port_range`, and it is free. Otherwise a free in-range port
  is picked **at random** — a moving cursor would make the next port easy to
  guess for a stray source shaken off by `peer_change_port`.
- Same key with compatible ports (0 or equal) reuses the existing pair,
  recreating it first if it isn't ready.
- Different ports close the old pair and open a new one.

## Control API

Comm servers connect over wss to `server_ip:server_port`. The protocol is the
storage server's.

**Handshake.** Every connection has to authenticate first, including ones
from localhost:

1. The relay sends `{s2s_auth:"challenge", nonce, method}`.
2. The peer answers `{s2s_auth:"response", id:<server_id>, sig}`. With
   `s2s_cert_enabled: true`, `sig` is an Ed25519 signature of the nonce,
   checked against `s2s_trusted_server_keys[id]`. Otherwise it's
   `HMAC-SHA256(nonce, shared secret)`.
3. The relay replies `{type:"auth_success", relay_id}`.

A bad answer, a request sent before authenticating, or no answer within 8 s
closes the connection with code 1008.

**Messages.** A request is `{mt, ms, rid}`. A reply is
`{mt, ms, success, rid, error?, timestamp}`. Pushes have no `rid`.

| `mt` | `ms` | Reply `ms` | Who |
|---|---|---|---|
| `open` | `account, group, unit, req{p1,p2}`, plus any extra fields (`cap`, `gcs_ips`, …), which are passed to the pair policy hook; `gcs_ips` seeds (or, on reuse, extends) the allowlist; `cap: ["tk"]` asks for a unit token | `{en, socket1, socket2, pair_id, relay_id, ...hook fields (e.g. tk)}`; errors `no_ports`, `not_owner`, `token_required`, `bad_request` | any peer; the opener becomes the owner |
| `close` | `account, unit` | `{en:false}` (idempotent) | owner only |
| `unit_offline` / `unit_online` | `account, unit` | `{applied}` | owner only |
| `sync` | `units: [{account, unit}]` or bare unit names | `{kept[], dropped[]}` | the owner's own pairs |
| `peer_allow` | `account, unit, ips[]` | `{applied}`; adds IPs to the GCS allowlist | owner only |
| `peer_reset` | `account, unit, side: 'gcs'\|'unit'` | `{applied}`; `gcs` clears the TOFU pin so the next source pins, `unit` clears the hello pin | owner only |
| `peer_change_port` | `account, unit` | `{applied}` (`no_ports` when the range is full); rebinds socket2 on a new random free port inside `udp_port_range` and clears its lock, so a stray source that keeps sending to the old port is shaken off — the next source on the new port pins (allowlist: the next allowed source). socket1 stays put, so the drone needs no new address. A `changed` push follows, carrying the new port | owner only |
| `peer_reject` | `account, unit, ip, secs?` | `{applied}`; rejects the IP for `secs` (default `gcs_reject_default_s`, capped at `gcs_reject_max_s`) — the source drops under `gcs_rejected`, matched by IP so a new port cannot escape | owner only |
| `peer_switch` | `account, unit, ip, port` | `{applied}`; approves the waiting `gcs_attempt` — pin and socket2 peer move to that address in one step. Only the exact waiting address applies, so a stale approval is refused | owner only |
| `peer_kick` | `account, unit, secs?` | `{applied}` (`false` with no pin); rejects the current GCS's IP for `secs` (default `gcs_reject_default_s`, capped at `gcs_reject_max_s`) and frees the lock | owner only |
| `block` | `account, unit, blocked` | `{applied}` | any peer |
| `list` | `account?` | `{relay_id, pairs[]}` | any peer |
| `stats` | — | `{relay_id, pairs, ports_free, rejected{...}}` | any peer |

| Push | `ms` |
|---|---|
| `closed` | `{account, unit, owner, reason}`, where `reason` is `idle`, `recreate_failed`, `admin_close` or `owner_lost` |
| `changed` | `{account, unit, owner, socket1, socket2}`, for when a pair's ports change (a moved lease at restore, `peer_change_port`) |
| `gcs_switched` | `{account, unit, owner, from_ip, from_port, reason}` — the tofu pin moved; `reason` is `same_ip` or `idle` (moved by itself to `from_ip:from_port`), `approved` (moved by `peer_switch`) or `kicked` (`peer_kick` freed it — `from_ip:from_port` is the kicked GCS) |
| `gcs_attempt` | `{account, unit, owner, from_ip, from_port, others}` — a new source knocked on a locked tofu pair and is waiting; `others` counts the distinct other sources seen meanwhile |

Pushes go to every authenticated peer and carry `owner`. Each comm server
acts on its own pairs.

**Ownership and lifecycle:**

- The authenticated `server_id` that opens a pair owns it. Errors from
  owner-only requests by anyone else are `not_owner`.
- Another peer can take a unit over only once the owner's link is gone or
  the unit is offline.
- When the owner's last link drops, its pairs keep forwarding for
  `owner_grace_s`, then close with `owner_lost`.
- After reconnecting, the owner sends `sync` with its online units.
  Listed units stay online. Its other pairs are marked offline and idle out
  after `idle_timeout_s`.

**Secrets and certificates:**

- **Shared-secret mode** (the default): the secret comes from the env var
  `de_s2s_shared_secret`, or from the `s2s_shared_secret_file` file, which is
  generated on first start with mode 600. The relay refuses to start when no
  secret is configured, or when the secret is a placeholder or shorter than
  16 characters. Comm servers need the same secret.
- **TLS:** with `enable_SSL`, the cert and key files must exist, or the relay
  refuses to start. For development, copy
  `droneengage_storage_server/ssl_local/ssl_airgap/` to `./ssl_local/`, which
  is gitignored.

## Configuration

`server.config` is JSON with comments and holds the shipped defaults. Put
local overrides in `server.config.local` (gitignored). It is deep-merged on
top: objects merge, while arrays and scalars are replaced.

Without `--config`, the relay reads `server.config` from its working
directory. Relative paths in the configuration (`ssl_*`, key files,
`s2s_shared_secret_file`, `state_file`) resolve against the working directory
as well. `scripts/run_relay.sh` and the systemd unit start the relay in the
checkout root, so the shipped `./...` paths work as before.

| Key | Default | Meaning |
|---|---|---|
| `server_id` | `"DE_UdpRelay_1"` | identity; stored as the pair `owner` by the broker |
| `server_ip`, `server_port` | `"0.0.0.0"`, `9100` | control API bind |
| `enable_SSL`, `ssl_key_file`, `ssl_cert_file` | `true`, `./ssl_local/ssl_airgap/domain.{key,crt}` | control API TLS (wss); missing files = refuse to start |
| `ca_cert_path`, `allow_fake_SSL` | `./ssl_local/ssl_airgap/root.crt`, `true` | kept for parity with the other servers; the relay only accepts connections |
| `s2s_cert_enabled` | `false` | `true`: Ed25519 challenge; `false`: shared-secret HMAC |
| `s2s_trusted_server_keys` | `{}` | cert mode: `{ "<server_id>": "./ssl_local/<id>_public.pem" }` |
| `s2s_shared_secret_file` | `"./s2s_shared_secret.key"` | secret mode; or env `de_s2s_shared_secret`; min 16 chars |
| `udp_bind_ip` | `"0.0.0.0"` | relay sockets bind address |
| `public_host` | `"127.0.0.1"` | address announced to clients when `udp_bind_ip` is `0.0.0.0` |
| `udp_port_range` | `[40000, 40999]` | inclusive; relay sockets are bound only inside it |
| `allow_fixed_port` | `true` | honour requested in-range ports |
| `udp_buffer_bytes` | `4194304` | SO_RCVBUF/SO_SNDBUF per socket; also checked against `rmem_max`/`wmem_max` at start |
| `idle_timeout_s` | `300` | idle time after which an offline unit's pair is closed |
| `reaper_interval_s` | `60` | reaper period |
| `owner_grace_s` | `120` | how long an owner's pairs keep forwarding after its control link drops |
| `state_file` | `""` | lease file (e.g. `./data/leases.json`, relative to the working directory); empty = in-memory only |
| `gcs_peer_policy` | `"tofu"` in the shipped file; `allowlist_then_tofu` when unset | GCS-side pinning, see above |
| `gcs_idle_release_s` | `30` | GCS silence after which a tofu pin is released to the next source; `0` = never |
| `gcs_request_timeout_s` | `15` | how long a dropped GCS source's attempt waits before counting as a reject |
| `gcs_reject_default_s` | `10` | reject duration when an attempt times out or `peer_reject` omits `secs` |
| `gcs_reject_max_s` | `3600` | cap on `peer_reject`'s `secs` |
| `gcs_max_rejects` | `32` | rejected-IP entries kept per pair; the oldest is evicted when full |
| `require_unit_token` | `false` | `true`: refuse units that don't advertise `cap: ["tk"]` (`token_required`) |
| `max_pps_per_socket`, `max_bps_per_socket` | `2000`, `4000000` | inbound rate limits per socket, 0 = off |
| `ignoreLog`, `log_directory`, `debug_logging`, `dashboard_enable` | `false`, `"./logs/"`, `false`, `false` | logging / dashboard |

### Kernel buffers

At start-up on Linux the server reads `/proc/sys/net/core/rmem_max` and
`wmem_max`. If either is below `udp_buffer_bytes`, it tries to raise it, which
needs root. If that fails, it logs the exact `echo N > /proc/...` command and
the `/etc/sysctl.conf` line to apply.

Note that a request above the kernel max is **silently clamped**, not
rejected: the common default `rmem_max = wmem_max = 212992` turns a 4 MB
`udp_buffer_bytes` request into ~426 KB granted (Linux reports roughly 2x the
capped value via `getsockopt`). Decide the buffer you actually need, then set
the sysctl to at least that:

```
udp_buffer_bytes  ≈  datagram_size × peak_datagrams_per_second × stall_seconds
```

e.g. 300-byte MAVLink datagrams at 5000/s with 2 s of allowed stall asks for
~3 MB, so raise `rmem_max`/`wmem_max` above that (the shipped default asks
4 MB, which needs sysctl ≥ 4194304 to take full effect).

### Sizing the rate limits

`max_pps_per_socket` and `max_bps_per_socket` are inbound limits **per relay
socket** in 1 s windows; excess datagrams are dropped and counted as
`rejected.rate_limit`, visible in `stats` and per-pair `list` rows. `0`
disables a limit. They are an abuse protection, not a throughput feature —
set them above what a legitimate unit may produce, not at what you hope the
fleet will do:

- A unit's forward rate is `its message rate`; the shipped `2000` pps per
  socket caps any drone above ~2000 messages/s (~600 KB/s at 300 B — far
  below the shipped 4 MB/s `max_bps_per_socket`, so `pps` binds first at
  MAVLink sizes). Measure your real units with `tests/bench` before choosing:
  `cargo test --release --test bench -- --fleet accA:7,accB:3 --sweep`.
- **Airgap / trusted networks:** limits can stay off (`0`) — the relay then
  forwards at whatever the machine sustains (~64k+ datagrams/s per pair on
  the GL-0090 review laptop; a 10-pair fleet delivers ~160k/s paced-clean and
  ~368k/s unpaced in total).
- **Public internet-facing:** keep a cap so one unit can't starve the rest —
  the per-socket limit bounds each direction of each pair independently.
  Choose `max_pps_per_socket` above your fastest legitimate drone and
  `max_bps_per_socket` above `pps × largest datagram`, and prefer setting
  them in a deployment's `server.config.local` so the shipped file keeps
  safe, documented defaults for every installation.
- Failed sends (a full socket send buffer, etc.) are **not** counted in `tx`;
  they appear as `rejected.send_fail` in `stats` and `dropped.send_fail` in
  list rows — watch those before blaming limits.

## Deployment

```bash
git clone <this repo> droneengage_udp_relay_server && cd droneengage_udp_relay_server
cargo build --release
mkdir -p ssl_local && cp -r ../droneengage_storage_server/ssl_local/ssl_airgap ssl_local/   # or your own certs
cp server.config server.config.local   # then edit: public_host, udp_port_range, server_id, ...
scripts/run_relay.sh
```

- On first start the relay writes `s2s_shared_secret.key` (mode 600). Give
  the same secret to every comm server that uses this relay, either in its
  `s2s_shared_secret_file` or as `de_s2s_shared_secret`. With
  `s2s_cert_enabled: true`, list each comm server's public key in
  `s2s_trusted_server_keys` instead.
- Point the comm server at the relay:
  `"udp_relay": [{ "host": "<relay host>", "port": 9100, "id": "DE_UdpRelay_1" }]`.
  See droneengage_server's README section "UDP Relay Server".
- `scripts/de_udp_relay.service` is an example systemd unit. Adjust its
  paths and user.

**Firewall:**

- Open the **UDP** `udp_port_range` (default 40000-40999) to drones and GCSes.
  These are the only ports QGroundControl or Mission Planner and de_mavlink
  talk to.
- Open the **control port** `server_port` (TCP, default 9100) **only to your
  comm servers**, and the authenticator if it connects. Nothing else needs it.
- Size the range at two ports per proxied unit.

## Run / test

Requires a Rust toolchain (stable) and a C compiler, which the `ring` crypto
crate needs to build. TLS uses rustls, so OpenSSL isn't needed.

```bash
cargo build --release
```

```bash
target/release/droneengage-udp-proxy
```

To run with a config file other than `server.config` (for example from the
simulator), pass `--config=<file>`. A `<file>.local` next to it is merged on
top. `-h` prints help and `-v` the version.

```bash
target/release/droneengage-udp-proxy --config=/path/to/relay.config
```

```bash
cargo test
```

The unit tests live next to the code. The integration tests use real UDP and
WebSocket sockets on 127.0.0.1 (and 127.0.0.2), with an injected fake clock:

- `tests/pairs.rs`: the pair engine.
- `tests/control.rs`: the control API, the S2S handshake, GCS pinning and the
  unit token.
- `tests/state_file.rs`: restarts of the real binary, and crash safety of the
  state file.
- `tests/tls.rs`: wss with a throwaway self-signed certificate. It is skipped
  when the `openssl` command isn't installed.

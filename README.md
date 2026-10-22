# droneengage-udp-proxy

Standalone UDP relay server for DroneEngage. It relays MAVLink between a
drone's `de_mavlink` module and a third-party GCS (QGroundControl, Mission
Planner). It replaces the UDP proxy built into the comm server
(`droneengage_server/src/comm_server/js_udp_proxy.js`), the same way
`droneengage_storage_server` was split out. The comm server acts as a broker
and drives this server over an S2S-authenticated wss link.

Design: `droneengage_server/wiki/UdpRelayServer.md` (epic GL-0059).

**Status:** this repo has the data plane (pair engine) only. The wss control
API and S2S auth come in TASK-51. They will plug in at the `TODO(TASK-51)` in
`src/server.js`.

## How it works

A **pair** is two UDP sockets bound inside `udp_port_range`, keyed by
`(account, unit)`. A datagram that arrives on socket1 goes out of socket2 to
socket2's peer, and the other way round. A socket's peer is the last sender
it heard from. Until a peer is known, datagrams to it are dropped.

- **Policy hook:** each pair has a hook, `hook(side, rinfo, buf) → 'forward' | 'drop'`,
  called on every inbound datagram. The default learns the sender as the peer.
  A custom `hookFactory(ctx, opts)` can also add fields to the `open` reply.
  GCS pinning and the unit token will plug in here later.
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

```js
const { RelayPairs } = require('./src/relay_pairs.js');
const pairs = new RelayPairs(config, { now: Date.now });
await pairs.open({ account, group, unit, owner, req: { p1: 0, p2: 0 }, opts: {} });
//  -> { en:true, socket1:{address,port}, socket2:{address,port}, pair_id, ...hookReply }
//  -> { en:false, error:'no_ports' }
pairs.close(account, unit);            // { en:false }, emits closed/admin_close
pairs.block(account, unit, true);      // { applied }
pairs.markOffline(account, unit); pairs.markOnline(account, unit);
await pairs.recreate(account, unit);   // same ports, keeps the block
pairs.list(account?);  pairs.stats();  pairs.shutdown();
pairs.on('closed', ({ account, unit, owner, reason }) => {});  // idle | recreate_failed | admin_close
pairs.on('recreated', ({ account, unit, owner, reason, ready }) => {});
```

### Open semantics

- Requested ports are honoured only when `allow_fixed_port` is on, the port
  is inside `udp_port_range`, and it is free. Otherwise any free in-range port
  is used.
- Same key with compatible ports (0 or equal) reuses the existing pair,
  recreating it first if it isn't ready.
- Different ports close the old pair and open a new one.

## Configuration

`server.config` is JSON with comments and holds the shipped defaults. Put
local overrides in `server.config.local` (gitignored). It is deep-merged on
top: objects merge, while arrays and scalars are replaced. The result is
exposed as `global.m_serverconfig.m_configuration`.

| Key | Default | Meaning |
|---|---|---|
| `server_id` | `"DE_UdpRelay_1"` | identity; stored as the pair `owner` by the broker |
| `server_ip`, `server_port` | `"0.0.0.0"`, `9100` | control API (TASK-51) |
| `enable_SSL`, `ssl_key_file`, `ssl_cert_file`, `ca_cert_path`, `allow_fake_SSL` | `true`, `./ssl_local/ssl_airgap/…`, `true` | control API TLS (TASK-51) |
| `s2s_cert_enabled`, `s2s_trusted_server_keys`, `s2s_shared_secret_file` | `false`, `{}`, `"./s2s_shared_secret.key"` | S2S auth (TASK-51) |
| `udp_bind_ip` | `"0.0.0.0"` | relay sockets bind address |
| `public_host` | `"127.0.0.1"` | address announced to clients when `udp_bind_ip` is `0.0.0.0` |
| `udp_port_range` | `[40000, 40999]` | inclusive; relay sockets are bound only inside it |
| `allow_fixed_port` | `true` | honour requested in-range ports |
| `udp_buffer_bytes` | `4194304` | SO_RCVBUF/SO_SNDBUF per socket; also checked against `rmem_max`/`wmem_max` at start |
| `idle_timeout_s` | `300` | idle time after which an offline unit's pair is closed |
| `reaper_interval_s` | `60` | reaper period |
| `owner_grace_s` | `120` | reserved (owner reconnect grace, later task) |
| `state_file` | `""` | reserved |
| `require_unit_token`, `gcs_peer_policy` | `false`, `"open"` | reserved (policy hook, later tasks) |
| `max_pps_per_socket`, `max_bps_per_socket` | `2000`, `4000000` | inbound rate limits per socket, 0 = off |
| `ignoreLog`, `log_directory`, `debug_logging`, `dashboard_enable` | `false`, `"./logs/"`, `false`, `false` | logging / dashboard |

### Kernel buffers

At start-up on Linux the server reads `/proc/sys/net/core/rmem_max` and
`wmem_max`. If either is below `udp_buffer_bytes`, it tries to raise it, which
needs root. If that fails, it logs the exact `echo N > /proc/...` command and
the `/etc/sysctl.conf` line to apply.

## Run / test

Requires Node.js ≥ 18. There are no npm dependencies.

```bash
npm start
```

```bash
npm test
```

The tests use `node:test` with real UDP sockets on 127.0.0.1 and an injected
fake clock.

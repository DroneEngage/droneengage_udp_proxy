# Security and State Persistence in UDP Proxy

This document explains the security and persistence architecture of `droneengage_udp_proxy` in simple terms: the problems they solve, how they work, and why they matter.

---

## 1. GCS Peer Pinning (Preventing Telemetry Hijacking)

### The Problem Before
In earlier implementations, the UDP proxy operated on a simple "last sender wins" rule for the ground control station (GCS) port. If any host on the network sent a packet to that port, the proxy immediately assumed it was the intended ground station. It would start forwarding the vehicle's telemetry stream to that new sender and accept incoming commands from them. This made the link vulnerable to accidental misdirection or deliberate telemetry hijacking.

### How It Works Now
The proxy restricts communication on the GCS port (`socket2`) using configurable peer pinning policies:

* **Allowlists:** The proxy can be given an explicit list of trusted IP addresses. Packets from any source not in the allowlist are rejected (`gcs_not_allowed`).
* **TOFU (Trust On First Use):** When an explicit allowlist is not pre-configured, the proxy "pins" the port to the very first IP address and port that transmits valid data. Once pinned, packets from any other source address are rejected (`gcs_unpinned`).
* **Same-IP Return:** UDP cannot detect that a client program closed. When a ground station restarts (for example QGroundControl), it reconnects from the same IP address but a new source port. A packet from the pinned IP on a new port therefore takes the lock immediately, so the operator's own restart does not strand the link.
* **Idle Release (`gcs_idle_release_s`):** The proxy tracks when the pinned GCS last sent a datagram. If the GCS goes silent for longer than `gcs_idle_release_s` (default 30 seconds; `0` disables the release), the next source to transmit takes the lock. Only packets from the GCS itself reset this timer — the drone's continuous telemetry cannot keep a dead lock alive.
* **`gcs_switched` Notification:** Whenever the lock moves on its own (same-IP return or idle release), the proxy pushes a `gcs_switched` message to the comm servers naming the account, unit, owner, the new source (`from_ip`/`from_port`) and the reason (`same_ip` or `idle`), so the operator is told where the lock went.
* **Restart-Safe Idle Clock:** The pin survives a relay restart via `leases.json`, but the last-heard time does not — a restored pin counts as heard at the restart, so a proxy restart can never make a healthy lock look abandoned.
* **Immunity to Spoofing:** Rejected datagrams never overwrite or modify an active pin. An outside observer or attacker cannot steal the telemetry stream simply by sending uninvited packets to the port.
* **Controlled Pin Reset:** When an authorized operator switches networks or devices, the communication server can issue a control message (`peer_reset`) to clear the pin and allow re-pinning.

The shipped `server.config` uses pure `tofu` for public deployments. `allowlist_then_tofu` is unsuitable there: the comm server allowlists every joining GCS, which flips the pair to allowlist mode and would cut off a locked tofu GCS that is not itself listed. `allowlist` remains for private setups, `open` for closed networks only. The `DEU1` unit token protects the drone side (socket1) independently — it does not guard socket2.

---

## 2. Unit-Side Token Authentication (`DEU1` Hello Packets)

### The Problem Before
The vehicle port (`socket1`) previously had no mechanism to authenticate that incoming datagrams originated from the genuine drone software rather than another entity. Furthermore, when drones operate over cellular connections (LTE/5G), carrier NAT gateways frequently change the external source IP and port during flight (NAT rebinding), which could disrupt or hijack communication.

### How It Works Now
The proxy supports cryptographically random token authentication for the vehicle port:

* **Token Issuance:** When a pair is allocated with token capability enabled (`cap: ["tk"]`), the relay generates a unique 16-byte random token (encoded as a 22-character base64url string).
* **`DEU1` Handshake:** The drone software (`de_mavlink`) sends an initial hello datagram containing the 4-byte magic prefix `"DEU1"` followed by the 16 raw token bytes. It repeats this handshake periodically (every 5 seconds). These packets are consumed internally by the proxy and never forwarded to the GCS.
* **Seamless NAT Rebinding:** A valid hello pins the vehicle port to the sender's current IP and port. If the vehicle moves to a new cell tower and its network address changes, the next `"DEU1"` packet immediately updates the pin without interrupting telemetry or dropping the link.
* **Unauthorized Traffic Rejection:** Any packet arriving without prior verification by a valid token handshake is dropped and counted as `unit_unpinned`.

---

## 3. Crash-Safe State Persistence (`leases.json`)

### The Problem Before
Proxy leases and port assignments previously resided solely in volatile memory. If the relay process crashed, restarted, or underwent maintenance, all active port bindings, tokens, and ground station pins were lost. Connected drones and ground stations had to negotiate new port pairs through the communication server before telemetry could resume.

### How It Works Now
With state persistence configured (`state_file`), every operational change is stored reliably on disk:

* **Atomic File Updates:** Updates are written to a temporary file first, flushed to persistent physical storage via `fsync`, and atomically renamed to the target filename. If power is interrupted mid-write, the existing file remains valid and uncorrupted.
* **Immediate Restoration:** When the relay starts, it reads `leases.json` and immediately rebinds the exact same ports with their saved tokens, GCS pins, and allowlists.
* **Graceful Ownership Handshake:** Reopened pairs resume forwarding right away while waiting up to `owner_grace_s` for the owning communication server to reconnect and synchronize. This ensures zero data loss during server restarts.

---

## 4. Fine-Grained Per-Socket Rate Limiting (`max_pps_per_socket`)

### The Problem Before
If a single drone encountered a software loop bug, or if an attacker targeted a proxy port with a denial-of-service (DoS) packet flood, the flood could saturate the server's CPU, exhaust network buffers, and degrade performance for all other drones sharing the host.

### How It Works Now
The proxy applies independent sliding-window rate limiters to each individual socket:

* **Dual Thresholds:** Sockets are constrained by both packet rate (`max_pps_per_socket`, default 2,000 pps) and bandwidth (`max_bps_per_socket`, default 4 MB/s), measured in 1-second intervals.
* **Isolated Enforcement:** Only excess packets exceeding the threshold on a specific offending socket are dropped (`rejected.rate_limit`).
* **Fair-Share Guarantee:** A high-volume flood on one port cannot starve or impact other relay pairs running on the same server.
* **Telemetry Visibility:** Rate-limited drops are tracked in server-wide metrics and per-pair status lists, providing operators with immediate insight into abnormal traffic patterns.

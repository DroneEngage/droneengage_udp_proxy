//! UDP relay load bench (GL-0089).
//!
//! Spawns the real droneengage-udp-proxy binary, opens pairs over the S2S
//! control API like the comm server does, learns the GCS/unit pins through
//! the real GcsPolicy path (TOFU pin + DEU1 unit-token hello), then drives N
//! drone/GCS socket pairs with std-thread senders and receivers.
//!
//! Run (this is a manual tool, not a test — a bare `cargo test` only prints
//! usage and exits):
//!
//!   cargo build --release
//!   cargo test --release --test bench -- --fleet benchA:7,benchB:3 \
//!        --mode airgap --unpaced --duration 5
//!   cargo test --release --test bench -- --fleet benchA:10 \
//!        --mode public --sweep --pps-min 500 --pps-max 60000
//!
//! Reports delivered rate, loss and client CPU per run as JSON (--out).
//! See tests/bench/README.md.

#[path = "../common/mod.rs"]
mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use common::*;
use droneengage_udp_proxy::gcs_policy::{HELLO_MAGIC, TOKEN_BYTES};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const VERSION: &str = "udp-relay-bench/1";
const DEFAULT_BYTES: usize = 300;
const DEFAULT_DURATION_S: f64 = 5.0;
const DEFAULT_WARMUP_S: f64 = 1.0;
const DEFAULT_DRAIN_MS: u64 = 300;
const DEFAULT_PORT_RANGE: (u16, u16) = (40000, 40999);
const DEFAULT_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const CLIENT_ID: &str = "DE_CommBench";
/// Linux USER_HZ (CLK_TCK): /proc/*/stat utime/stime are in these ticks.
const CLOCK_TICKS_PER_S: f64 = 100.0;

// ----------------------------------------------------------------------
// arguments
// ----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Public,
    Airgap,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Direction {
    Up,
    Down,
    Both,
}

struct Args {
    m_relay_bin: String,
    m_mode: Mode,
    m_fleet: Vec<(String, u32)>,
    m_bytes: usize,
    m_direction: Direction,
    /// per-sender paced rate; None = unpaced
    m_pps: Option<f64>,
    m_unpaced: bool,
    m_sweep: bool,
    m_pps_min: f64,
    m_pps_max: f64,
    m_loss_stop_pct: f64,
    m_duration_s: f64,
    m_warmup_s: f64,
    m_port_range: (u16, u16),
    m_buffer_bytes: usize,
    m_max_pps: Option<f64>,
    m_max_bps: Option<f64>,
    m_policy: Option<String>,
    m_require_token: Option<bool>,
    m_out: Option<String>,
    m_verbose: bool,
}

fn usage() -> String {
    "udp-relay-bench — load tool for droneengage-udp-proxy (GL-0089)

USAGE
  cargo test --release --test bench -- [OPTIONS]

OPTIONS
  --fleet A:3,B:7        pairs per account (default fleet:1)
  --mode public|airgap   public: tofu pin + unit token + shipped limits;
                         airgap: shipped 'open' policy, limits off (default)
  --direction up|down|both   traffic direction (default up)
  --bytes N              datagram size (default 300)
  --unpaced              send as fast as possible (default)
  --pps R                paced, R datagrams/s per sender
  --sweep                paced levels doubling --pps-min (500) to --pps-max
                         (200000), stopping at loss >= --loss-stop % (1.0)
  --duration S           measured window per run (default 5)
  --warmup S             warm-up before the window (default 1)
  --port-range LO:HI     relay udp_port_range (default 40000:40999)
  --buffer N             relay udp_buffer_bytes (default shipped 4194304)
  --relay-bin PATH       relay binary (default target/release/…)
  --max-pps R            override per-socket pps limit of the mode
  --max-bps R            override per-socket bps limit of the mode
  --policy NAME          override gcs_peer_policy of the mode
  --require-token 0|1    override require_unit_token of the mode
  --out FILE             also write the JSON report to FILE
  --verbose              show the relay child's output

Run with no options to print this text (so `cargo test` stays harmless)."
        .to_string()
}

fn parse_args(p_argv: &[String]) -> Result<Args, String> {
    let mut v_args = Args {
        m_relay_bin: format!("{}/target/release/droneengage-udp-proxy", env!("CARGO_MANIFEST_DIR")),
        m_mode: Mode::Airgap,
        m_fleet: vec![("fleet".to_string(), 1)],
        m_bytes: DEFAULT_BYTES,
        m_direction: Direction::Up,
        m_pps: None,
        m_unpaced: false,
        m_sweep: false,
        m_pps_min: 500.0,
        m_pps_max: 200_000.0,
        m_loss_stop_pct: 1.0,
        m_duration_s: DEFAULT_DURATION_S,
        m_warmup_s: DEFAULT_WARMUP_S,
        m_port_range: DEFAULT_PORT_RANGE,
        m_buffer_bytes: DEFAULT_BUFFER_BYTES,
        m_max_pps: None,
        m_max_bps: None,
        m_policy: None,
        m_require_token: None,
        m_out: None,
        m_verbose: false,
    };
    let mut i = 0;
    let fn_next = |i: &mut usize| -> Result<String, String> {
        *i += 1;
        p_argv.get(*i).cloned().ok_or_else(|| format!("{} needs a value", p_argv[*i - 1]))
    };
    while i < p_argv.len() {
        let v_arg = p_argv[i].as_str();
        match v_arg {
            "--fleet" => {
                let v_spec = fn_next(&mut i)?;
                v_args.m_fleet = Vec::new();
                for v_part in v_spec.split(',') {
                    let (v_acc, v_n) = v_part
                        .split_once(':')
                        .ok_or_else(|| format!("--fleet entry {:?} must be account:count", v_part))?;
                    let v_n: u32 =
                        v_n.parse().map_err(|_| format!("--fleet count {:?} is not a number", v_part))?;
                    v_args.m_fleet.push((v_acc.trim().to_string(), v_n));
                }
            }
            "--mode" => {
                v_args.m_mode = match fn_next(&mut i)?.as_str() {
                    "public" => Mode::Public,
                    "airgap" => Mode::Airgap,
                    v => return Err(format!("--mode {:?} unknown (public|airgap)", v)),
                }
            }
            "--direction" => {
                v_args.m_direction = match fn_next(&mut i)?.as_str() {
                    "up" => Direction::Up,
                    "down" => Direction::Down,
                    "both" => Direction::Both,
                    v => return Err(format!("--direction {:?} unknown (up|down|both)", v)),
                }
            }
            "--bytes" => v_args.m_bytes = fn_next(&mut i)?.parse().map_err(|_| "--bytes not a number")?,
            "--pps" => v_args.m_pps = Some(fn_next(&mut i)?.parse().map_err(|_| "--pps not a number")?),
            "--unpaced" => v_args.m_unpaced = true,
            "--sweep" => v_args.m_sweep = true,
            "--pps-min" => v_args.m_pps_min = fn_next(&mut i)?.parse().map_err(|_| "--pps-min not a number")?,
            "--pps-max" => v_args.m_pps_max = fn_next(&mut i)?.parse().map_err(|_| "--pps-max not a number")?,
            "--loss-stop" => {
                v_args.m_loss_stop_pct = fn_next(&mut i)?.parse().map_err(|_| "--loss-stop not a number")?
            }
            "--duration" => {
                v_args.m_duration_s = fn_next(&mut i)?.parse().map_err(|_| "--duration not a number")?
            }
            "--warmup" => v_args.m_warmup_s = fn_next(&mut i)?.parse().map_err(|_| "--warmup not a number")?,
            "--port-range" => {
                let v_spec = fn_next(&mut i)?;
                let (v_lo, v_hi) =
                    v_spec.split_once(':').ok_or("--port-range must be LO:HI".to_string())?;
                v_args.m_port_range = (
                    v_lo.parse().map_err(|_| "--port-range bad LO")?,
                    v_hi.parse().map_err(|_| "--port-range bad HI")?,
                );
            }
            "--buffer" => v_args.m_buffer_bytes = fn_next(&mut i)?.parse().map_err(|_| "--buffer not a number")?,
            "--relay-bin" => v_args.m_relay_bin = fn_next(&mut i)?,
            "--max-pps" => v_args.m_max_pps = Some(fn_next(&mut i)?.parse().map_err(|_| "--max-pps bad")?),
            "--max-bps" => v_args.m_max_bps = Some(fn_next(&mut i)?.parse().map_err(|_| "--max-bps bad")?),
            "--policy" => v_args.m_policy = Some(fn_next(&mut i)?),
            "--require-token" => {
                v_args.m_require_token = Some(match fn_next(&mut i)?.as_str() {
                    "1" | "true" => true,
                    "0" | "false" => false,
                    v => return Err(format!("--require-token {:?} unknown (0|1)", v)),
                })
            }
            "--out" => v_args.m_out = Some(fn_next(&mut i)?),
            "--verbose" | "-v" => v_args.m_verbose = true,
            v => return Err(format!("unknown option {:?}", v)),
        }
        i += 1;
    }
    if v_args.m_fleet.iter().map(|(_, n)| *n as u64).sum::<u64>() == 0 {
        return Err("--fleet needs at least one pair".to_string());
    }
    if !v_args.m_sweep && v_args.m_pps.is_none() {
        v_args.m_unpaced = true;
    }
    Ok(v_args)
}

// ----------------------------------------------------------------------
// relay child process
// ----------------------------------------------------------------------

struct RelayProc {
    m_child: Child,
    m_lines: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Drop for RelayProc {
    fn drop(&mut self) {
        let _ = self.m_child.kill();
        let _ = self.m_child.wait();
    }
}

/// A free TCP port on loopback, as a suggestion for the control API.
fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind((HOST, 0)).unwrap().local_addr().unwrap().port()
}

/// Polls until p_port accepts TCP, so connect_authed does not race the
/// child's startup.
fn wait_tcp(p_port: u16, p_timeout: Duration) -> bool {
    let v_end = Instant::now() + p_timeout;
    while Instant::now() < v_end {
        if std::net::TcpStream::connect_timeout(
            &SocketAddr::from((HOST.parse::<std::net::Ipv4Addr>().unwrap(), p_port)),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Spawns the relay binary with a generated config file.
fn spawn_relay(p_args: &Args, p_cfg: &Value) -> Result<RelayProc, String> {
    let v_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let v_file = v_dir.path().join("bench.config");
    std::fs::write(&v_file, serde_json::to_string_pretty(p_cfg).unwrap()).map_err(|e| e.to_string())?;
    let mut v_child = Command::new(&p_args.m_relay_bin)
        .arg(format!("--config={}", v_file.display()))
        .env("de_s2s_shared_secret", SECRET)
        .current_dir(v_dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot spawn {}: {}", p_args.m_relay_bin, e))?;
    let v_lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    if let Some(v_out) = v_child.stdout.take() {
        let v_lines2 = v_lines.clone();
        let v_verbose = p_args.m_verbose;
        std::thread::spawn(move || {
            for v_line in BufReader::new(v_out).lines().map_while(Result::ok) {
                if v_verbose {
                    eprintln!("relay> {}", v_line);
                }
                v_lines2.lock().unwrap().push(v_line);
            }
        });
    }
    // keep the temp dir alive for the child's life by leaking the handle —
    // it is small, and the config must exist while the child reads it
    std::mem::forget(v_dir);
    Ok(RelayProc { m_child: v_child, m_lines: v_lines })
}

// ----------------------------------------------------------------------
// procfs helpers (linux)
// ----------------------------------------------------------------------

fn read_sysctl(p_name: &str) -> Option<i64> {
    std::fs::read_to_string(format!("/proc/sys/net/core/{}", p_name))
        .ok()
        .and_then(|t| t.trim().parse().ok())
}

/// utime+stime of a process in clock ticks (/proc/<pid>/stat fields 14+15).
fn proc_ticks(p_pid: u32) -> Option<u64> {
    let v_text = std::fs::read_to_string(format!("/proc/{}/stat", p_pid)).ok()?;
    let v_tail = v_tail_after(&v_text)?;
    let v_utime: u64 = v_tail.get(11)?.parse().ok()?;
    let v_stime: u64 = v_tail.get(12)?.parse().ok()?;
    Some(v_utime + v_stime)
}

fn v_tail_after(p_stat: &str) -> Option<Vec<String>> {
    let v_pos = p_stat.rfind(')')?;
    Some(p_stat[v_pos + 2..].split_whitespace().map(str::to_string).collect())
}

/// Effective socket buffers: set p_bytes on a probe socket, read back what
/// the kernel granted (Linux reports roughly 2x via getsockopt).
fn effective_buffers(p_bytes: usize) -> Value {
    let mut v_out = Map::new();
    v_out.insert("rmem_max".into(), json!(read_sysctl("rmem_max")));
    v_out.insert("wmem_max".into(), json!(read_sysctl("wmem_max")));
    if let Ok(v_sock) = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None) {
        let _ = v_sock.set_recv_buffer_size(p_bytes);
        let _ = v_sock.set_send_buffer_size(p_bytes);
        v_out.insert("rcvbuf_granted".into(), json!(v_sock.recv_buffer_size().unwrap_or(0)));
        v_out.insert("sndbuf_granted".into(), json!(v_sock.send_buffer_size().unwrap_or(0)));
    }
    Value::Object(v_out)
}

// ----------------------------------------------------------------------
// data plane
// ----------------------------------------------------------------------

struct Channel {
    m_sender: std::net::UdpSocket,
    m_dst: SocketAddr,
    m_receiver: std::net::UdpSocket,
    m_dir: &'static str,
}

struct Counters {
    m_sent: AtomicU64,
    m_recv: AtomicU64,
    m_recv_bytes: AtomicU64,
}

/// Payload: 0xFD (MAVLink v2 marker — never 'DEU1') + u64 sequence + fill.
fn fill_payload(p_buf: &mut [u8], p_seq: u64) {
    p_buf[0] = 0xFD;
    p_buf[1..9].copy_from_slice(&p_seq.to_le_bytes());
}

fn sender_loop(
    p_sock: std::net::UdpSocket,
    p_dst: SocketAddr,
    p_bytes: usize,
    p_pps: Option<f64>,
    p_ct: Arc<Counters>,
    p_stop: Arc<AtomicBool>,
) {
    let mut v_buf = vec![0u8; p_bytes.max(16)];
    let v_start = Instant::now();
    let mut v_seq = 0u64;
    loop {
        let v_due = match p_pps {
            Some(v_pps) => (v_start.elapsed().as_secs_f64() * v_pps) as u64,
            None => u64::MAX,
        };
        while v_seq < v_due {
            if p_stop.load(Ordering::Relaxed) {
                return;
            }
            fill_payload(&mut v_buf, v_seq);
            if p_sock.send_to(&v_buf, p_dst).is_ok() {
                p_ct.m_sent.fetch_add(1, Ordering::Relaxed);
            }
            v_seq += 1;
        }
        if p_stop.load(Ordering::Relaxed) {
            return;
        }
        // sleep off the bulk of the gap, spin the remainder
        if let Some(v_pps) = p_pps {
            let v_next_at = Duration::from_secs_f64((v_seq + 1) as f64 / v_pps);
            if let Some(v_wait) = v_next_at.checked_sub(v_start.elapsed()) {
                if v_wait > Duration::from_millis(1) {
                    std::thread::sleep(v_wait - Duration::from_micros(200));
                } else {
                    std::thread::yield_now();
                }
            }
        }
    }
}

fn receiver_loop(p_sock: std::net::UdpSocket, p_ct: Arc<Counters>, p_quit: Arc<AtomicBool>) {
    let _ = p_sock.set_read_timeout(Some(Duration::from_millis(50)));
    let mut v_buf = vec![0u8; 65536];
    loop {
        match p_sock.recv_from(&mut v_buf) {
            Ok((v_n, _)) => {
                p_ct.m_recv.fetch_add(1, Ordering::Relaxed);
                p_ct.m_recv_bytes.fetch_add(v_n as u64, Ordering::Relaxed);
            }
            Err(_) => {
                if p_quit.load(Ordering::Relaxed) {
                    return;
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Snapshot {
    m_at: Instant,
    m_sent: u64,
    m_recv: u64,
    m_client_ticks: u64,
    m_relay_ticks: u64,
}

fn snapshot(p_ct: &[Arc<Counters>], p_relay_pid: u32) -> Snapshot {
    Snapshot {
        m_at: Instant::now(),
        m_sent: p_ct.iter().map(|c| c.m_sent.load(Ordering::Relaxed)).sum(),
        m_recv: p_ct.iter().map(|c| c.m_recv.load(Ordering::Relaxed)).sum(),
        m_client_ticks: proc_ticks(std::process::id()).unwrap_or(0),
        m_relay_ticks: proc_ticks(p_relay_pid).unwrap_or(0),
    }
}

fn rate(p_a: u64, p_b: u64, p_dt: f64) -> f64 {
    (p_b - p_a) as f64 / p_dt
}

// ----------------------------------------------------------------------
// run
// ----------------------------------------------------------------------

fn open_ms(p_account: &str, p_unit: &str, p_token: bool) -> Value {
    let mut v_ms = json!({ "account": p_account, "unit": p_unit });
    if p_token {
        v_ms["cap"] = json!(["tk"]);
    }
    v_ms
}

async fn wait_peers(p_client: &Client, p_pairs: usize) -> bool {
    wait_for(
        || async {
            let Some(v_res) = p_client.request("list", json!({})).await else { return false };
            let v_rows = v_res["ms"]["pairs"].as_array().cloned().unwrap_or_default();
            v_rows.len() == p_pairs
                && v_rows.iter().all(|r| !r["socket1"]["peer"].is_null() && !r["socket2"]["peer"].is_null())
        },
        5000,
    )
    .await
}

/// Engine counters snapshot through the control API (stats + list sums).
async fn engine_snapshot(p_client: &Client) -> Value {
    let v_stats = p_client.request("stats", json!({})).await.unwrap_or(Value::Null);
    let v_list = p_client.request("list", json!({})).await.unwrap_or(Value::Null);
    let (mut v_rx, mut v_tx) = (0u64, 0u64);
    if let Some(v_rows) = v_list["ms"]["pairs"].as_array() {
        for v_row in v_rows {
            v_rx += v_row["rx"]["pkts"].as_u64().unwrap_or(0);
            v_tx += v_row["tx"]["pkts"].as_u64().unwrap_or(0);
        }
    }
    json!({ "rejected": v_stats["ms"]["rejected"], "rx_pkts": v_rx, "tx_pkts": v_tx })
}

fn diff_rejected(p_before: &Value, p_after: &Value) -> Value {
    let mut v_out = Map::new();
    if let (Some(b), Some(a)) = (p_before["rejected"].as_object(), p_after["rejected"].as_object()) {
        for (k, v) in a {
            let v_d = v.as_u64().unwrap_or(0) - b[k].as_u64().unwrap_or(0);
            if v_d > 0 {
                v_out.insert(k.clone(), json!(v_d));
            }
        }
    }
    Value::Object(v_out)
}

fn run_one(
    p_label: &str,
    p_pps: Option<f64>,
    p_args: &Args,
    p_channels: &[Channel],
    p_ct: &[Arc<Counters>],
    p_client: &Client,
    p_relay_pid: u32,
    p_rt: &tokio::runtime::Runtime,
) -> Value {
    let v_stop = Arc::new(AtomicBool::new(false));
    let v_senders: Vec<std::thread::JoinHandle<()>> = p_channels
        .iter()
        .enumerate()
        .map(|(i, ch)| {
            let v_sock = ch.m_sender.try_clone().unwrap();
            let v_dst = ch.m_dst;
            let v_bytes = p_args.m_bytes;
            let v_ct = p_ct[i].clone();
            let v_stop = v_stop.clone();
            std::thread::spawn(move || sender_loop(v_sock, v_dst, v_bytes, p_pps, v_ct, v_stop))
        })
        .collect();

    let v_engine0 = p_rt.block_on(engine_snapshot(p_client));
    std::thread::sleep(Duration::from_secs_f64(p_args.m_warmup_s));
    let v_s0 = snapshot(p_ct, p_relay_pid);
    std::thread::sleep(Duration::from_secs_f64(p_args.m_duration_s));
    let v_s1 = snapshot(p_ct, p_relay_pid);
    v_stop.store(true, Ordering::Relaxed);
    for v_t in v_senders {
        let _ = v_t.join();
    }
    // drain: wait until receivers go quiet
    let v_drain_end = Instant::now() + Duration::from_secs(3);
    loop {
        let v_before = p_ct.iter().map(|c| c.m_recv.load(Ordering::Relaxed)).sum::<u64>();
        std::thread::sleep(Duration::from_millis(DEFAULT_DRAIN_MS));
        let v_after = p_ct.iter().map(|c| c.m_recv.load(Ordering::Relaxed)).sum::<u64>();
        if v_after == v_before || Instant::now() > v_drain_end {
            break;
        }
    }
    let v_s2 = snapshot(p_ct, p_relay_pid);
    let v_engine1 = p_rt.block_on(engine_snapshot(p_client));

    let v_dt = (v_s1.m_at - v_s0.m_at).as_secs_f64();
    let v_sent_win = v_s1.m_sent - v_s0.m_sent;
    let v_recv_win = v_s1.m_recv - v_s0.m_recv;
    let v_sent_tot = v_s2.m_sent - v_s0.m_sent;
    let v_recv_tot = v_s2.m_recv - v_s0.m_recv;
    let v_loss_win =
        if v_sent_win > 0 { (100.0 * (1.0 - v_recv_win as f64 / v_sent_win as f64)).max(0.0) } else { 0.0 };
    let v_loss_tot =
        if v_sent_tot > 0 { (100.0 * (1.0 - v_recv_tot as f64 / v_sent_tot as f64)).max(0.0) } else { 0.0 };
    let v_result = json!({
        "label": p_label,
        "pps_per_sender": p_pps,
        "window_s": v_dt,
        "sent": v_sent_win,
        "delivered": v_recv_win,
        "send_rate": rate(v_s0.m_sent, v_s1.m_sent, v_dt).round(),
        "delivered_rate": rate(v_s0.m_recv, v_s1.m_recv, v_dt).round(),
        "loss_pct_window": (v_loss_win * 100.0).round() / 100.0,
        "sent_total": v_sent_tot,
        "delivered_total": v_recv_tot,
        "loss_pct_total": (v_loss_tot * 100.0).round() / 100.0,
        "client_cpu_cores": ((v_s1.m_client_ticks - v_s0.m_client_ticks) as f64 / CLOCK_TICKS_PER_S / v_dt * 100.0).round() / 100.0,
        "relay_cpu_cores": ((v_s1.m_relay_ticks - v_s0.m_relay_ticks) as f64 / CLOCK_TICKS_PER_S / v_dt * 100.0).round() / 100.0,
        "engine_rx": v_engine1["rx_pkts"].as_u64().unwrap_or(0) - v_engine0["rx_pkts"].as_u64().unwrap_or(0),
        "engine_tx": v_engine1["tx_pkts"].as_u64().unwrap_or(0) - v_engine0["tx_pkts"].as_u64().unwrap_or(0),
        "rejected": diff_rejected(&v_engine0, &v_engine1),
    });
    println!(
        "  {}: sent {} delivered {}/s loss {:.2}% (client cpu {:.2}, relay cpu {:.2}) rejected {}",
        p_label,
        v_result["send_rate"],
        v_result["delivered_rate"],
        v_result["loss_pct_total"],
        v_result["client_cpu_cores"],
        v_result["relay_cpu_cores"],
        v_result["rejected"]
    );
    v_result
}

// ----------------------------------------------------------------------
// main
// ----------------------------------------------------------------------

/// `cargo test <filter>` and `cargo test -- --nocapture` hand their arguments
/// to every test target, this one included. The bench's own command line
/// always starts with an option, so a bare first word or a libtest flag means
/// cargo is running the suite: nothing to do here, and it must not fail.
fn is_libtest_call(p_argv: &[String]) -> bool {
    const C_LIBTEST_FLAGS: [&str; 10] = [
        "--nocapture",
        "--no-capture",
        "--show-output",
        "--ignored",
        "--include-ignored",
        "--exact",
        "--list",
        "--quiet",
        "-q",
        "--skip",
    ];
    p_argv.first().is_some_and(|a| !a.starts_with('-'))
        || p_argv.iter().any(|a| {
            C_LIBTEST_FLAGS.contains(&a.as_str())
                || a.starts_with("--test-threads")
                || a.starts_with("--format")
                || a == "--color"
                || a.starts_with("--color=")
        })
}

fn main() {
    let v_argv: Vec<String> = std::env::args().skip(1).collect();
    if is_libtest_call(&v_argv) {
        return;
    }
    if v_argv.is_empty() || v_argv.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return;
    }
    let v_args = match parse_args(&v_argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}\n\n{}", e, usage());
            std::process::exit(2);
        }
    };
    if let Err(e) = bench(&v_args) {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

fn bench(p_args: &Args) -> Result<(), String> {
    if !std::path::Path::new(&p_args.m_relay_bin).is_file() {
        return Err(format!("relay binary {} not found — run `cargo build --release` first", p_args.m_relay_bin));
    }
    let v_pairs_total: u32 = p_args.m_fleet.iter().map(|(_, n)| *n).sum();
    // mode presets (GL-0089): public = pinning + unit token + shipped limits;
    // airgap = the policy shipped in server.config with limits off
    let v_policy = p_args.m_policy.clone().unwrap_or_else(|| match p_args.m_mode {
        Mode::Public => "tofu".to_string(),
        Mode::Airgap => "open".to_string(),
    });
    let v_require_token = p_args.m_require_token.unwrap_or(p_args.m_mode == Mode::Public);
    let v_max_pps = p_args.m_max_pps.unwrap_or(if p_args.m_mode == Mode::Public { 2000.0 } else { 0.0 });
    let v_max_bps = p_args.m_max_bps.unwrap_or(if p_args.m_mode == Mode::Public { 4_000_000.0 } else { 0.0 });
    let v_control_port = free_tcp_port();
    let v_cfg = json!({
        "server_id": "DE_UdpRelay_bench",
        "server_ip": HOST,
        "server_port": v_control_port,
        "enable_SSL": false,
        "s2s_cert_enabled": false,
        "s2s_trusted_server_keys": {},
        "udp_bind_ip": HOST,
        "public_host": HOST,
        "udp_port_range": [p_args.m_port_range.0, p_args.m_port_range.1],
        "allow_fixed_port": true,
        "udp_buffer_bytes": p_args.m_buffer_bytes,
        "idle_timeout_s": 3600,
        "reaper_interval_s": 60,
        "owner_grace_s": 3600,
        "state_file": "",
        "require_unit_token": v_require_token,
        "gcs_peer_policy": v_policy,
        "max_pps_per_socket": v_max_pps,
        "max_bps_per_socket": v_max_bps,
        "ignoreLog": true,
        "debug_logging": false
    });
    let v_relay = spawn_relay(p_args, &v_cfg)?;
    if !wait_tcp(v_control_port, Duration::from_secs(10)) {
        let v_log = v_relay.m_lines.lock().unwrap().join("\n");
        return Err(format!("control API did not come up on :{}\nrelay output:\n{}", v_control_port, v_log));
    }

    let v_rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let v_client = v_rt.block_on(connect_authed(v_control_port, ClientOpts::id(CLIENT_ID)));

    // open every pair and learn its pins through the real policy path
    let mut v_channels = Vec::<Channel>::new();
    let mut v_counters = Vec::<Arc<Counters>>::new();
    let mut v_pair_rows = Vec::<Value>::new();
    let mut v_unit_no = 0u32;
    for (v_account, v_n) in &p_args.m_fleet {
        for _ in 0..*v_n {
            v_unit_no += 1;
            let v_unit = format!("bench-u{:02}", v_unit_no);
            let v_ms = open_ms(v_account, &v_unit, v_require_token);
            let v_res = v_rt
                .block_on(v_client.request("open", v_ms))
                .ok_or("open: connection lost")?;
            if v_res["success"] != true || v_res["ms"]["en"] != true {
                return Err(format!("open {}/{} failed: {}", v_account, v_unit, v_res));
            }
            let v_port1 = v_res["ms"]["socket1"]["port"].as_u64().unwrap() as u16;
            let v_port2 = v_res["ms"]["socket2"]["port"].as_u64().unwrap() as u16;
            v_pair_rows.push(json!({
                "account": v_account, "unit": v_unit,
                "pair_id": v_res["ms"]["pair_id"], "socket1": v_port1, "socket2": v_port2,
            }));

            let v_drone = std::net::UdpSocket::bind((HOST, 0)).map_err(|e| e.to_string())?;
            let v_gcs = std::net::UdpSocket::bind((HOST, 0)).map_err(|e| e.to_string())?;
            let fn_bigbuf = |s: &std::net::UdpSocket| {
                let r = socket2::SockRef::from(s);
                let _ = r.set_recv_buffer_size(8 * 1024 * 1024);
                let _ = r.set_send_buffer_size(8 * 1024 * 1024);
            };
            fn_bigbuf(&v_drone);
            fn_bigbuf(&v_gcs);

            // learn the pins like a real de_mavlink + GCS would
            if v_require_token {
                let v_tk = URL_SAFE_NO_PAD
                    .decode(v_res["ms"]["tk"].as_str().unwrap_or(""))
                    .map_err(|e| format!("bad tk: {}", e))?;
                if v_tk.len() != TOKEN_BYTES {
                    return Err(format!("tk decoded to {} bytes", v_tk.len()));
                }
                // the GCS speaks first: TOFU pin (the no_peer drop pre-dates the run)
                v_gcs.send_to(&[0xFD], (HOST, v_port2)).map_err(|e| e.to_string())?;
                let mut v_hello = HELLO_MAGIC.to_vec();
                v_hello.extend_from_slice(&v_tk);
                v_drone.send_to(&v_hello, (HOST, v_port1)).map_err(|e| e.to_string())?;
            } else {
                v_gcs.send_to(&[0xFD], (HOST, v_port2)).map_err(|e| e.to_string())?;
                v_drone.send_to(&[0xFD], (HOST, v_port1)).map_err(|e| e.to_string())?;
            }

            let v_up = Channel {
                m_sender: v_drone.try_clone().map_err(|e| e.to_string())?,
                m_dst: SocketAddr::from((v_drone.local_addr().unwrap().ip(), v_port1)),
                m_receiver: v_gcs.try_clone().map_err(|e| e.to_string())?,
                m_dir: "up",
            };
            v_channels.push(v_up);
            v_counters.push(Arc::new(Counters {
                m_sent: AtomicU64::new(0),
                m_recv: AtomicU64::new(0),
                m_recv_bytes: AtomicU64::new(0),
            }));
            if p_args.m_direction != Direction::Up {
                v_channels.push(Channel {
                    m_sender: v_gcs.try_clone().map_err(|e| e.to_string())?,
                    m_dst: SocketAddr::from((v_gcs.local_addr().unwrap().ip(), v_port2)),
                    m_receiver: v_drone,
                    m_dir: "down",
                });
                v_counters.push(Arc::new(Counters {
                    m_sent: AtomicU64::new(0),
                    m_recv: AtomicU64::new(0),
                    m_recv_bytes: AtomicU64::new(0),
                }));
            }
        }
    }
    if !v_rt.block_on(wait_peers(&v_client, v_pair_rows.len())) {
        return Err("peers were not learned within 5 s".to_string());
    }

    // receivers run for the whole session
    let v_quit = Arc::new(AtomicBool::new(false));
    let v_receivers: Vec<std::thread::JoinHandle<()>> = v_channels
        .iter()
        .enumerate()
        .map(|(i, ch)| {
            let v_sock = ch.m_receiver.try_clone().unwrap();
            let v_ct = v_counters[i].clone();
            let v_quit = v_quit.clone();
            std::thread::spawn(move || receiver_loop(v_sock, v_ct, v_quit))
        })
        .collect();

    let v_dirs: Vec<&str> = v_channels.iter().map(|c| c.m_dir).collect();
    let mut v_report_meta = json!({
        "tool": VERSION,
        "ts_ms": droneengage_udp_proxy::util::now_ms(),
        "mode": if p_args.m_mode == Mode::Public { "public" } else { "airgap" },
        "limits": { "max_pps_per_socket": v_max_pps, "max_bps_per_socket": v_max_bps },
        "policy": { "gcs_peer_policy": v_policy, "require_unit_token": v_require_token },
        "fleet": p_args.m_fleet.iter().map(|(a, n)| json!({ "account": a, "pairs": n })).collect::<Vec<_>>(),
        "pair_rows": v_pair_rows,
        "pairs": v_pairs_total,
        "channels": v_dirs,
        "direction": format!("{:?}", p_args.m_direction).to_lowercase(),
        "bytes": p_args.m_bytes,
        "kernel_buffers": effective_buffers(p_args.m_buffer_bytes),
        "relay_udp_port_range": [p_args.m_port_range.0, p_args.m_port_range.1],
        "relay_udp_buffer_bytes": p_args.m_buffer_bytes,
    });

    let mut v_runs = Vec::new();
    if p_args.m_sweep {
        let mut v_pps = p_args.m_pps_min;
        let mut v_clean = 0.0;
        loop {
            let v_label = format!("pps={:.0}/sender ({} total)", v_pps, v_pps * v_channels.len() as f64);
            let v_res = run_one(
                &v_label,
                Some(v_pps),
                p_args,
                &v_channels,
                &v_counters,
                &v_client,
                v_relay.m_child.id(),
                &v_rt,
            );
            let v_loss = v_res["loss_pct_total"].as_f64().unwrap_or(100.0);
            v_runs.push(v_res);
            if v_loss < p_args.m_loss_stop_pct {
                v_clean = v_pps;
            } else {
                break;
            }
            v_pps *= 2.0;
            if v_pps > p_args.m_pps_max {
                break;
            }
        }
        println!(
            "  => highest paced rate/sender under {:.1}% loss: {}",
            p_args.m_loss_stop_pct,
            if v_clean > 0.0 { format!("{:.0} pps ({} total)", v_clean, v_clean * v_channels.len() as f64) } else { "none".to_string() }
        );
        v_report_meta["max_paced_clean_per_sender"] = json!(v_clean);
    } else {
        let v_label = match p_args.m_pps {
            Some(v_pps) => format!("pps={:.0}/sender ({} total)", v_pps, v_pps * v_channels.len() as f64),
            None => "unpaced".to_string(),
        };
        v_runs.push(run_one(
            &v_label,
            p_args.m_pps,
            p_args,
            &v_channels,
            &v_counters,
            &v_client,
            v_relay.m_child.id(),
            &v_rt,
        ));
    }
    v_quit.store(true, Ordering::Relaxed);
    for v_t in v_receivers {
        let _ = v_t.join();
    }

    let mut v_report = v_report_meta.clone();
    v_report["runs"] = Value::Array(v_runs);
    let v_json = serde_json::to_string_pretty(&v_report).unwrap();
    if let Some(v_file) = &p_args.m_out {
        std::fs::write(v_file, &v_json).map_err(|e| format!("cannot write {}: {}", v_file, e))?;
        println!("report written to {}", v_file);
    } else {
        println!("{}", v_json);
    }
    drop(v_client);
    v_rt.shutdown_background();

    Ok(())
}

//! DroneEngage UDP relay server entry point.
//!
//! Loads the configuration, checks kernel UDP buffer limits, creates the pair
//! engine and starts the S2S-authenticated wss control API that comm servers
//! use to open and manage pairs.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use droneengage_udp_proxy::colors as c;
use droneengage_udp_proxy::config::{config_arg, Config};
use droneengage_udp_proxy::kernel_buffers::check_and_fix_kernel_buffers;
use droneengage_udp_proxy::relay_pairs::{EngineDeps, PairEvent, RelayPairs};
use droneengage_udp_proxy::s2s_auth::S2S_SHARED_SECRET_ENV;
use droneengage_udp_proxy::util::{iso_time, js_to_string, now_ms};
use droneengage_udp_proxy::{null_log, ControlDeps, ControlServer, LogFn};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn display_help() {
    println!("==================================");
    println!("{}DroneEngage UDP Relay Server version \"{}\"{}", c::BRIGHT, VERSION, c::RESET);
    println!("----------------------------------");
    println!("--config=config_filename config file ");
    println!("-h help ");
    println!("-v version");
    println!("==================================");
}

fn display_info(p_config: &Config) {
    println!("=============================================");
    println!("{}DE UDP Relay Server version \"{}\"{}", c::BRIGHT, VERSION, c::RESET);
    println!("---------------------------------------------");
    println!("Server Name  {}{}{}", c::B_SUCCESS, p_config.server_id, c::RESET);
    println!(
        "listening on ip: {}{}{} port: {}{}{}",
        c::B_SUCCESS,
        p_config.server_ip,
        c::RESET,
        c::B_SUCCESS,
        p_config.server_port,
        c::RESET
    );
    println!(
        "UDP bind ip: {g}{}{r} public host: {g}{}{r} port range: {g}{}{r}",
        p_config.udp_bind_ip,
        p_config.public_host,
        p_config.udp_port_range,
        g = c::B_SUCCESS,
        r = c::RESET
    );
    if p_config.enable_ssl {
        println!(
            "control API SSL: {}enabled{}{}",
            c::B_SUCCESS,
            c::RESET,
            if p_config.allow_fake_ssl {
                format!("{} (self-signed certificates allowed){}", c::B_FG_YELLOW, c::RESET)
            } else {
                String::new()
            }
        );
    }
    println!("logging is {}{}{}", c::B_FG_YELLOW, if p_config.ignore_log { "disabled" } else { "enabled" }, c::RESET);
    println!("Datetime: {}", iso_time(now_ms()));
    println!("=====================================================================");
}

/// -h/--help and -v/--version.
fn parse_args(p_argv: &[String]) {
    if p_argv.iter().any(|a| a == "-h" || a == "--help") {
        display_help();
        std::process::exit(0);
    }
    if p_argv.iter().any(|a| a == "-v" || a == "--version") {
        println!("DroneEngage UDP Relay Server version: \"{}\"", VERSION);
        std::process::exit(0);
    }
}

/// Single log channel shared with the engine modules. A leading
/// 'WARNING:'/'ATTENTION:'/'ERROR:' in the message selects the level so the
/// modules' plain log calls still produce leveled, colored output.
fn make_log(p_ignore: bool) -> LogFn {
    Arc::new(move |p_text: &str| {
        if p_ignore {
            return;
        }
        let mut v_tag = format!("{}[INFO]{}", c::B_SUCCESS, c::RESET);
        let mut v_text = p_text.to_string();
        if let Some(v_colon) = p_text.find(':') {
            let v_head = &p_text[..v_colon];
            if v_head == "WARNING" || v_head == "ATTENTION" {
                v_tag = format!("{}[WARN]{}", c::FG_YELLOW, c::RESET);
                v_text = p_text[v_colon + 1..].trim().to_string();
            } else if v_head == "ERROR" {
                v_tag = format!("{}[ERROR]{}", c::ERROR, c::RESET);
                v_text = p_text[v_colon + 1..].trim().to_string();
            }
        }
        println!("{} {} {}", iso_time(now_ms()), v_tag, v_text);
    })
}

fn fail(p_text: &str) -> ! {
    eprintln!("{}[ERROR]{} {}", c::ERROR, c::RESET, p_text);
    std::process::exit(1);
}

async fn wait_for_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut v_term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = v_term.recv() => "SIGTERM",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}

#[tokio::main]
async fn main() {
    let v_argv: Vec<String> = std::env::args().skip(1).collect();
    parse_args(&v_argv);
    let v_cwd: PathBuf = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let v_config = match config_arg(&v_argv) {
        Some(v_file) => Config::load_file(Path::new(&v_file), &v_cwd),
        None => Config::load(&v_cwd),
    }
    .unwrap_or_else(|e| fail(&e));

    display_info(&v_config);
    let fn_log = make_log(v_config.ignore_log);
    check_and_fix_kernel_buffers(v_config.udp_buffer_bytes, &*fn_log);

    let v_pairs = RelayPairs::new(
        &v_config,
        EngineDeps {
            log: Some(if v_config.debug_logging { fn_log.clone() } else { null_log() }),
            ..Default::default()
        },
    )
    .unwrap_or_else(|e| fail(&e));
    let v_log = fn_log.clone();
    v_pairs.on(move |p_ev| match p_ev {
        PairEvent::Closed { account, unit, owner, reason } => v_log(&format!(
            "pair closed {}/{} owner {} reason {}",
            js_to_string(account),
            js_to_string(unit),
            owner.as_deref().unwrap_or("undefined"),
            reason
        )),
        PairEvent::Recreated { account, unit, reason, ready, .. } => v_log(&format!(
            "pair recreated {}/{} reason {} ready {}",
            js_to_string(account),
            js_to_string(unit),
            reason,
            ready
        )),
        PairEvent::Changed { .. } => {}
        PairEvent::GcsSwitched { account, unit, from_ip, from_port, reason, .. } => v_log(&format!(
            "gcs lock of {}/{} switched to {}:{} reason {}",
            js_to_string(account),
            js_to_string(unit),
            from_ip,
            from_port,
            reason
        )),
        PairEvent::GcsAttempt { account, unit, from_ip, from_port, others, .. } => v_log(&format!(
            "gcs attempt on {}/{} from {}:{} others {}",
            js_to_string(account),
            js_to_string(unit),
            from_ip,
            from_port,
            others
        )),
    });

    if v_config.allow_fake_ssl {
        fn_log("WARNING: allow_fake_SSL is true — use self-signed certificates only on trusted networks");
    }

    if !v_config.state_file.is_empty() {
        let v_res = v_pairs.restore().await;
        fn_log(&format!(
            "state_file {}: restored {} lease(s), {} moved to new ports, {} dropped",
            v_config.state_file, v_res.restored, v_res.moved, v_res.dropped
        ));
    }

    let v_control = ControlServer::new(
        &v_config,
        v_pairs.clone(),
        ControlDeps {
            log: Some(fn_log.clone()),
            handshake_timeout_ms: None,
            env_secret: std::env::var(S2S_SHARED_SECRET_ENV).ok(),
        },
    );
    let v_port = match v_control.start().await {
        Ok(p) => p,
        Err(e) => {
            fn_log(&format!("ERROR: control server cannot start (fail closed): {}", e));
            v_pairs.shutdown().await;
            std::process::exit(1);
        }
    };
    println!(
        "{}[OK]{} control API {}://{}{}:{}{} (S2S {})",
        c::SUCCESS,
        c::RESET,
        if v_config.enable_ssl { "wss" } else { "ws" },
        c::B_SUCCESS,
        v_config.server_ip,
        v_port,
        c::RESET,
        if v_config.s2s_cert_enabled { "Ed25519" } else { "shared-secret HMAC" }
    );

    let v_signal = wait_for_signal().await;
    fn_log(&format!("received {}, shutting down", v_signal));
    v_pairs.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), v_control.stop()).await;
    std::process::exit(0);
}

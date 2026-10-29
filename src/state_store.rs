//! Lease persistence for the UDP relay (state_file), so pairs keep their ports
//! across a relay restart (droneengage_server/wiki/UdpRelayServer.md §2.5).
//!
//! The file is written atomically: the new content goes to a temp file in the
//! same directory, is fsync'ed, and then renamed over the old file. A crash
//! at any point leaves either the previous or the new complete file, never a
//! partial one. Leases hold unit tokens, so the file is mode 600.
//!
//! Format: {v: 1, saved, leases: [{account, group, unit, owner, p1, p2,
//!          blocked, created, pair_id, policy}]}

use serde_json::{json, Value};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::util::now_ms;
use crate::LogFn;

const VERSION: u64 = 1;

pub struct StateStore {
    m_file: PathBuf,
    m_log: LogFn,
    m_writes: AtomicU64,
}

impl StateStore {
    /// @param p_file path of the state file
    /// @param p_log  optional logger
    pub fn new(p_file: impl Into<PathBuf>, p_log: Option<LogFn>) -> Self {
        StateStore { m_file: p_file.into(), m_log: p_log.unwrap_or_else(crate::null_log), m_writes: AtomicU64::new(0) }
    }

    pub fn path(&self) -> &Path {
        &self.m_file
    }

    pub fn writes(&self) -> u64 {
        self.m_writes.load(Ordering::Relaxed)
    }

    /// @returns the stored leases, or [] when there is no (readable) file.
    pub fn load(&self) -> Vec<Value> {
        let v_text = match fs::read_to_string(&self.m_file) {
            Ok(t) => t,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    (self.m_log)(&format!("state file unreadable ({}), starting empty", e));
                }
                return Vec::new();
            }
        };
        match serde_json::from_str::<Value>(&v_text) {
            Ok(Value::Object(mut v_obj)) => match v_obj.remove("leases") {
                Some(Value::Array(v_leases)) => v_leases,
                _ => {
                    (self.m_log)("state file has no leases array, starting empty");
                    Vec::new()
                }
            },
            Ok(_) => {
                (self.m_log)("state file has no leases array, starting empty");
                Vec::new()
            }
            Err(e) => {
                (self.m_log)(&format!("state file is not valid JSON ({}), starting empty", e));
                Vec::new()
            }
        }
    }

    /// Atomically replaces the state file with p_leases.
    pub fn save(&self, p_leases: &[Value]) -> io::Result<()> {
        let v_dir = match self.m_file.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        fs::create_dir_all(&v_dir)?;
        let v_base = self.m_file.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let v_tmp = v_dir.join(format!(".{}.{}.tmp", v_base, std::process::id()));
        let v_text = serde_json::to_string(&json!({ "v": VERSION, "saved": now_ms(), "leases": p_leases }))
            .map_err(io::Error::other)?;
        {
            let mut v_opts = fs::OpenOptions::new();
            v_opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                v_opts.mode(0o600);
            }
            let mut v_fd = v_opts.open(&v_tmp)?;
            v_fd.write_all(v_text.as_bytes())?;
            v_fd.sync_all()?;
        }
        fs::rename(&v_tmp, &self.m_file)?;
        self.m_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

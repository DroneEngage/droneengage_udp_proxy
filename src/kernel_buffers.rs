//! Makes sure the kernel lets each relay socket get udp_buffer_bytes of
//! receive/send buffer. On Linux, raises net.core.rmem_max / wmem_max when
//! running as root, otherwise logs the exact commands to run. Other
//! platforms are skipped.

use std::io;

const SYSCTL_FILES: [(&str, &str); 2] =
    [("net.core.rmem_max", "/proc/sys/net/core/rmem_max"), ("net.core.wmem_max", "/proc/sys/net/core/wmem_max")];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferCheck {
    pub name: String,
    pub path: String,
    pub current: Option<i64>,
    /// ok | fixed | needs_root | unreadable
    pub status: &'static str,
}

/// Injectable platform/file access, for tests.
pub struct KernelDeps<'a> {
    pub platform: &'a str,
    pub read_file: &'a dyn Fn(&str) -> io::Result<String>,
    pub write_file: &'a dyn Fn(&str, &str) -> io::Result<()>,
    pub log: &'a dyn Fn(&str),
}

fn errno_name(p_err: &io::Error) -> String {
    match p_err.kind() {
        io::ErrorKind::PermissionDenied => "EACCES".to_string(),
        io::ErrorKind::NotFound => "ENOENT".to_string(),
        io::ErrorKind::ReadOnlyFilesystem => "EROFS".to_string(),
        _ => p_err.to_string(),
    }
}

/// Checks (and raises, when allowed) the kernel limits on the real system.
pub fn check_and_fix_kernel_buffers(p_bytes: u64, p_log: &dyn Fn(&str)) -> Vec<BufferCheck> {
    let fn_read = |p: &str| std::fs::read_to_string(p);
    let fn_write = |p: &str, d: &str| std::fs::write(p, d);
    check_and_fix_kernel_buffers_with(
        p_bytes as i64,
        &KernelDeps { platform: std::env::consts::OS, read_file: &fn_read, write_file: &fn_write, log: p_log },
    )
}

/// @returns one entry per sysctl, or [] when skipped.
pub fn check_and_fix_kernel_buffers_with(p_bytes: i64, p_deps: &KernelDeps) -> Vec<BufferCheck> {
    let fn_log = p_deps.log;
    if p_deps.platform != "linux" {
        fn_log(&format!("kernel buffer check skipped on {}", p_deps.platform));
        return Vec::new();
    }
    let v_wanted = p_bytes;
    if v_wanted <= 0 {
        return Vec::new();
    }

    let mut v_results = Vec::new();
    for (v_name, v_path) in SYSCTL_FILES {
        let fn_entry = |current: Option<i64>, status: &'static str| BufferCheck {
            name: v_name.to_string(),
            path: v_path.to_string(),
            current,
            status,
        };
        let v_current = match (p_deps.read_file)(v_path) {
            Ok(t) => t.trim().parse::<i64>().unwrap_or(0),
            Err(e) => {
                fn_log(&format!("cannot read {}: {}", v_path, e));
                v_results.push(fn_entry(None, "unreadable"));
                continue;
            }
        };
        if v_current >= v_wanted {
            v_results.push(fn_entry(Some(v_current), "ok"));
            continue;
        }
        match (p_deps.write_file)(v_path, &v_wanted.to_string()) {
            Ok(()) => {
                fn_log(&format!("{} raised from {} to {}", v_name, v_current, v_wanted));
                v_results.push(fn_entry(Some(v_wanted), "fixed"));
            }
            Err(e) => {
                fn_log(&format!(
                    "WARNING: {} is {} (< udp_buffer_bytes {}) and could not be raised ({}). Run as root:",
                    v_name,
                    v_current,
                    v_wanted,
                    errno_name(&e)
                ));
                fn_log(&format!("    echo {} > {}", v_wanted, v_path));
                fn_log("  and to persist add to /etc/sysctl.conf:");
                fn_log(&format!("    {}={}", v_name, v_wanted));
                v_results.push(fn_entry(Some(v_current), "needs_root"));
            }
        }
    }
    v_results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[test]
    fn ok_fixed_needs_root_and_non_linux_skip() {
        let v_logs = RefCell::new(Vec::<String>::new());
        let fn_log = |s: &str| v_logs.borrow_mut().push(s.to_string());
        let v_values = RefCell::new(HashMap::from([
            ("/proc/sys/net/core/rmem_max".to_string(), "8388608\n".to_string()),
            ("/proc/sys/net/core/wmem_max".to_string(), "212992\n".to_string()),
        ]));
        let fn_read = |p: &str| Ok(v_values.borrow()[p].clone());
        let fn_write = |p: &str, d: &str| {
            v_values.borrow_mut().insert(p.to_string(), d.to_string());
            Ok(())
        };
        let v_fixed = check_and_fix_kernel_buffers_with(
            4194304,
            &KernelDeps { platform: "linux", read_file: &fn_read, write_file: &fn_write, log: &fn_log },
        );
        assert_eq!(v_fixed.iter().map(|r| r.status).collect::<Vec<_>>(), ["ok", "fixed"]);
        assert_eq!(v_values.borrow()["/proc/sys/net/core/wmem_max"], "4194304");

        v_logs.borrow_mut().clear();
        let fn_read_low = |_: &str| Ok("212992".to_string());
        let fn_denied = |_: &str, _: &str| Err(io::Error::from(io::ErrorKind::PermissionDenied));
        let v_denied = check_and_fix_kernel_buffers_with(
            4194304,
            &KernelDeps { platform: "linux", read_file: &fn_read_low, write_file: &fn_denied, log: &fn_log },
        );
        assert_eq!(v_denied.iter().map(|r| r.status).collect::<Vec<_>>(), ["needs_root", "needs_root"]);
        assert!(v_logs.borrow().iter().any(|l| l == "    echo 4194304 > /proc/sys/net/core/rmem_max"));
        assert!(v_logs.borrow().iter().any(|l| l == "    net.core.wmem_max=4194304"));
        assert!(v_logs.borrow().iter().any(|l| l.contains("(EACCES)")));

        let v_skipped = check_and_fix_kernel_buffers_with(
            4194304,
            &KernelDeps { platform: "macos", read_file: &fn_read, write_file: &fn_write, log: &fn_log },
        );
        assert!(v_skipped.is_empty());
    }
}

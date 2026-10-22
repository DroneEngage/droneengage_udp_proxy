'use strict';

/**
 * Makes sure the kernel lets each relay socket get udp_buffer_bytes of
 * receive/send buffer. On Linux, raises net.core.rmem_max / wmem_max when
 * running as root, otherwise logs the exact commands to run. Other
 * platforms are skipped.
 */

const fs = require('fs');

const CONST_SYSCTL_FILES = [
    { m_name: 'net.core.rmem_max', m_path: '/proc/sys/net/core/rmem_max' },
    { m_name: 'net.core.wmem_max', m_path: '/proc/sys/net/core/wmem_max' }
];


/**
 * @param p_bytes  wanted buffer size (udp_buffer_bytes)
 * @param p_deps   optional {platform, readFile, writeFile, log} for tests
 * @returns array of {name, path, current, status} where status is
 *          'ok' | 'fixed' | 'needs_root' | 'unreadable', or [] if skipped.
 */
function checkAndFixKernelBuffers(p_bytes, p_deps) {
    const v_deps = p_deps || {};
    const v_platform = v_deps.platform || process.platform;
    const fn_read = v_deps.readFile || function (p) { return fs.readFileSync(p, 'utf8'); };
    const fn_write = v_deps.writeFile || function (p, d) { fs.writeFileSync(p, d); };
    const fn_log = v_deps.log || console.log;

    if (v_platform !== 'linux') {
        fn_log('kernel buffer check skipped on ' + v_platform);
        return [];
    }
    const v_wanted = parseInt(p_bytes, 10);
    if (!(v_wanted > 0)) return [];

    const v_results = [];
    CONST_SYSCTL_FILES.forEach(function (p_file) {
        let v_current;
        try {
            v_current = parseInt(String(fn_read(p_file.m_path)).trim(), 10);
        } catch (e) {
            fn_log('cannot read ' + p_file.m_path + ': ' + e.message);
            v_results.push({ name: p_file.m_name, path: p_file.m_path, current: null, status: 'unreadable' });
            return;
        }
        if (v_current >= v_wanted) {
            v_results.push({ name: p_file.m_name, path: p_file.m_path, current: v_current, status: 'ok' });
            return;
        }
        try {
            fn_write(p_file.m_path, String(v_wanted));
            fn_log(p_file.m_name + ' raised from ' + v_current + ' to ' + v_wanted);
            v_results.push({ name: p_file.m_name, path: p_file.m_path, current: v_wanted, status: 'fixed' });
        } catch (e) {
            fn_log('WARNING: ' + p_file.m_name + ' is ' + v_current + ' (< udp_buffer_bytes ' + v_wanted + ') and could not be raised (' + e.code + '). Run as root:');
            fn_log('    echo ' + v_wanted + ' > ' + p_file.m_path);
            fn_log('  and to persist add to /etc/sysctl.conf:');
            fn_log('    ' + p_file.m_name + '=' + v_wanted);
            v_results.push({ name: p_file.m_name, path: p_file.m_path, current: v_current, status: 'needs_root' });
        }
    });
    return v_results;
}


module.exports = {
    checkAndFixKernelBuffers: checkAndFixKernelBuffers
};

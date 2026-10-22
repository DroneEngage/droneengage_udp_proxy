'use strict';

/**
 * Lease persistence for the UDP relay (state_file), so pairs keep their ports
 * across a relay restart (droneengage_server/wiki/UdpRelayServer.md §2.5).
 *
 * The file is written atomically: the new content goes to a temp file in the
 * same directory, is fsync'ed, and then renamed over the old file. A crash
 * at any point leaves either the previous or the new complete file, never a
 * partial one. Leases hold unit tokens, so the file is mode 600.
 *
 * Format: {v: 1, saved, leases: [{account, group, unit, owner, p1, p2,
 *          blocked, created, pair_id, policy}]}
 */

const fs = require('fs');
const path = require('path');

const CONST_VERSION = 1;


class StateStore {

    /**
     * @param p_file absolute path of the state file
     * @param p_log  optional logger
     */
    constructor(p_file, p_log) {
        this.m_file = p_file;
        this.m_log = p_log || function () {};
        this.m_writes = 0;
    }


    /**
     * @returns the stored leases, or [] when there is no (readable) file.
     */
    load() {
        let v_text;
        try {
            v_text = fs.readFileSync(this.m_file, 'utf8');
        } catch (e) {
            if (e.code !== 'ENOENT') this.m_log('state file unreadable (' + e.message + '), starting empty');
            return [];
        }
        try {
            const v_obj = JSON.parse(v_text);
            if (v_obj === null || typeof v_obj !== 'object' || !Array.isArray(v_obj.leases)) {
                this.m_log('state file has no leases array, starting empty');
                return [];
            }
            return v_obj.leases;
        } catch (e) {
            this.m_log('state file is not valid JSON (' + e.message + '), starting empty');
            return [];
        }
    }


    /**
     * Atomically replaces the state file with p_leases.
     */
    save(p_leases) {
        const v_dir = path.dirname(this.m_file);
        fs.mkdirSync(v_dir, { recursive: true });
        const v_tmp = path.join(v_dir, '.' + path.basename(this.m_file) + '.' + process.pid + '.tmp');
        const v_text = JSON.stringify({ v: CONST_VERSION, saved: Date.now(), leases: p_leases });
        const v_fd = fs.openSync(v_tmp, 'w', 0o600);
        try {
            fs.writeSync(v_fd, v_text);
            fs.fsyncSync(v_fd);
        } finally {
            fs.closeSync(v_fd);
        }
        fs.renameSync(v_tmp, this.m_file);
        this.m_writes += 1;
    }
}


module.exports = {
    StateStore: StateStore
};

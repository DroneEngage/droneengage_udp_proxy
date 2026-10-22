'use strict';

/**
 * Pair engine of the UDP relay server.
 *
 * A pair is two UDP sockets bound inside udp_port_range. A datagram that
 * arrives on socket1 is sent out of socket2 to socket2's peer and the other
 * way round. Peers are learned from inbound traffic by the per-pair policy
 * hook. The default policy (gcs_policy.js) keeps js_udp_proxy.js's
 * last-sender behaviour on socket1 and pins socket2 per gcs_peer_policy.
 *
 * A hook returns 'forward'; 'consume' (handled, e.g. a DEU1 hello: not
 * forwarded, not counted); or anything else to drop, where a string other
 * than 'drop' names the rejected.<reason> counter (e.g. gcs_not_allowed).
 *
 * Pairs are keyed by (account, unit).
 *
 * Events:
 *   'closed'    {account, unit, owner, reason}  reason: idle | recreate_failed | admin_close | owner_lost
 *   'recreated' {account, unit, owner, reason, ready}  reason: suspend | not_ready | manual
 *   'changed'   {account, unit, owner, socket1, socket2}  a restored lease got new ports;
 *               emitted when its owner is back (ownerBack)
 *
 * With a state store (state_file) every change to a pair's lease is saved,
 * and restore() re-binds the saved leases on start (§2.5).
 */

const dgram = require('dgram');
const crypto = require('crypto');
const path = require('path');
const EventEmitter = require('events');
const { StateStore } = require('./state_store.js');
const { fn_createGcsPolicy, fn_wantsToken, CONST_CONSUME } = require('./gcs_policy.js');

const CONST_HOOK_FORWARD = 'forward';
const CONST_HOOK_DROP = 'drop';
const CONST_RATE_WINDOW_MS = 1000;
const CONST_SUSPEND_FACTOR = 3;

const CONST_CLOSE_IDLE = 'idle';
const CONST_CLOSE_RECREATE_FAILED = 'recreate_failed';
const CONST_CLOSE_ADMIN = 'admin_close';
const CONST_CLOSE_OWNER_LOST = 'owner_lost';


function fn_pairKey(p_account, p_unit) {
    return String(p_account) + '\u0000' + String(p_unit);
}


function fn_toPort(p_value) {
    const v_port = parseInt(p_value, 10);
    return (Number.isInteger(v_port) && v_port > 0 && v_port < 65536) ? v_port : 0;
}


/**
 * Binds one udp4 socket. Resolves to the socket, or null on any bind error
 * (the socket is closed, nothing leaks).
 */
function fn_bindSocket(p_ip, p_port, p_bufferBytes) {
    return new Promise(function (resolve) {
        const v_sock = dgram.createSocket({ type: 'udp4' });
        let v_done = false;
        v_sock.once('error', function () {
            if (v_done) return;
            v_done = true;
            try { v_sock.close(); } catch (e) { /* already closed */ }
            resolve(null);
        });
        v_sock.once('listening', function () {
            if (v_done) return;
            v_done = true;
            if (p_bufferBytes > 0) {
                // the kernel silently caps to rmem_max / wmem_max
                try { v_sock.setRecvBufferSize(p_bufferBytes); } catch (e) { /* capped */ }
                try { v_sock.setSendBufferSize(p_bufferBytes); } catch (e) { /* capped */ }
            }
            resolve(v_sock);
        });
        try {
            v_sock.bind({ address: p_ip, port: p_port, exclusive: true });
        } catch (e) {
            v_done = true;
            try { v_sock.close(); } catch (e2) { /* ignore */ }
            resolve(null);
        }
    });
}


/**
 * Plain last-sender hook, used when a custom hookFactory returns no hook.
 */
function fn_defaultHookFactory(p_ctx) {
    return {
        hook: function (p_side, p_rinfo) {
            p_ctx.setPeer(p_side, p_rinfo);
            return CONST_HOOK_FORWARD;
        },
        reply: {}
    };
}


class CRelaySide {
    constructor(p_index, p_port) {
        this.m_index = p_index;
        this.m_port = p_port;
        this.m_sock = null;
        this.m_peer = null;
        this.m_last_access = 0;
        this.m_rx = { pkts: 0, bytes: 0 };
        this.m_tx = { pkts: 0, bytes: 0 };
        this.m_dropped = { rate_limit: 0 };
        this.m_win_start = 0;
        this.m_win_pkts = 0;
        this.m_win_bytes = 0;
    }

    fn_close() {
        if (this.m_sock !== null) {
            const v_sock = this.m_sock;
            this.m_sock = null;
            try { v_sock.close(); } catch (e) { /* already closed */ }
        }
        this.m_peer = null;
    }
}


class RelayPairs extends EventEmitter {

    /**
     * @param p_config  the m_configuration object (see server.config)
     * @param p_deps    {now, hookFactory, log, stateStore}
     *                  now():       ms clock, injectable for tests
     *                  hookFactory(ctx, opts) -> {hook(side, rinfo, buf), reply, export?, import?}
     *                  stateStore:  StateStore; default from config.state_file (empty = none)
     */
    constructor(p_config, p_deps) {
        super();
        const v_deps = p_deps || {};
        const v_cfg = p_config || {};
        this.m_config = v_cfg;
        this.m_now = v_deps.now || Date.now;
        this.m_hookFactory = v_deps.hookFactory
            || ((p_ctx, p_opts) => fn_createGcsPolicy(p_ctx, p_opts, this.m_config));
        this.m_log = v_deps.log || function () {};

        const v_range = Array.isArray(v_cfg.udp_port_range) ? v_cfg.udp_port_range : [40000, 40999];
        this.m_port_lo = fn_toPort(v_range[0]);
        this.m_port_hi = fn_toPort(v_range[1]);
        if (this.m_port_lo === 0 || this.m_port_hi < this.m_port_lo) {
            throw new Error('invalid udp_port_range ' + JSON.stringify(v_range));
        }
        this.m_bind_ip = v_cfg.udp_bind_ip || '0.0.0.0';
        this.m_public_host = v_cfg.public_host || '127.0.0.1';
        this.m_allow_fixed_port = v_cfg.allow_fixed_port !== false;
        this.m_buffer_bytes = parseInt(v_cfg.udp_buffer_bytes, 10) || 0;
        this.m_idle_timeout_ms = (Number(v_cfg.idle_timeout_s) || 300) * 1000;
        this.m_reaper_interval_ms = (Number(v_cfg.reaper_interval_s) || 60) * 1000;
        this.m_owner_grace_ms = (Number(v_cfg.owner_grace_s) || 120) * 1000;
        this.m_max_pps = Number(v_cfg.max_pps_per_socket) || 0;
        this.m_max_bps = Number(v_cfg.max_bps_per_socket) || 0;

        this.m_pairs = new Map();        // key -> pair
        this.m_used_ports = new Set();   // ports owned (bound or reserved) by this engine
        this.m_port_cursor = this.m_port_lo;
        this.m_locks = new Map();        // key -> promise tail, serialises open/recreate per key
        this.m_lost_owners = new Map();  // owner -> time its control link was lost
        this.m_pending_changed = new Map();  // owner -> Set of keys whose ports moved at restore
        this.m_store = v_deps.stateStore || null;
        if (this.m_store === null && typeof v_cfg.state_file === 'string' && v_cfg.state_file.length > 0) {
            this.m_store = new StateStore(path.resolve(__dirname, '..', v_cfg.state_file), this.m_log);
        }
        this.m_rejected = {
            rate_limit: 0, policy: 0, blocked: 0, no_peer: 0, no_ports: 0,
            gcs_not_allowed: 0, gcs_unpinned: 0, unit_unpinned: 0, unit_bad_hello: 0,
            token_required: 0
        };
        this.m_reaper_timer = null;
        this.m_last_tick = 0;
        this.m_reaping = false;
        this.m_restoring = false;
        this.m_shutdown = false;
    }


    // ------------------------------------------------------------------
    // public API
    // ------------------------------------------------------------------

    /**
     * Opens (or reuses) the pair of (account, unit).
     * req.p1 / req.p2: requested ports, 0 = any.
     * @returns Promise of {en:true, socket1, socket2, pair_id, ...hook reply} | {en:false, error}
     */
    open(p_params) {
        const v_p = p_params || {};
        if (v_p.account === undefined || v_p.account === null || v_p.account === ''
            || v_p.unit === undefined || v_p.unit === null || v_p.unit === '') {
            return Promise.resolve({ en: false, error: 'bad_request' });
        }
        if (this.m_shutdown) return Promise.resolve({ en: false, error: 'shutdown' });
        const v_key = fn_pairKey(v_p.account, v_p.unit);
        return this.fn_withLock(v_key, () => this.fn_open(v_key, v_p));
    }


    close(p_account, p_unit, p_reason) {
        const v_pair = this.m_pairs.get(fn_pairKey(p_account, p_unit));
        if (v_pair !== undefined) this.fn_closePair(v_pair, p_reason || CONST_CLOSE_ADMIN);
        return { en: false };
    }


    block(p_account, p_unit, p_blocked) {
        const v_pair = this.m_pairs.get(fn_pairKey(p_account, p_unit));
        if (v_pair === undefined) return { applied: false };
        v_pair.m_blocked = p_blocked === true;
        this.fn_persist();
        return { applied: true };
    }


    markOffline(p_account, p_unit) {
        const v_pair = this.m_pairs.get(fn_pairKey(p_account, p_unit));
        if (v_pair !== undefined) v_pair.m_online = false;
    }


    markOnline(p_account, p_unit) {
        const v_pair = this.m_pairs.get(fn_pairKey(p_account, p_unit));
        if (v_pair !== undefined) {
            v_pair.m_online = true;
            v_pair.m_last_access = this.m_now();
        }
    }


    /**
     * The owner's control link is gone: its pairs keep forwarding for
     * owner_grace_s, then close with reason owner_lost unless ownerBack().
     */
    ownerLost(p_owner) {
        if (!this.m_lost_owners.has(p_owner)) this.m_lost_owners.set(p_owner, this.m_now());
    }


    ownerBack(p_owner) {
        this.m_lost_owners.delete(p_owner);
        const v_moved = this.m_pending_changed.get(p_owner);
        if (v_moved === undefined) return;
        this.m_pending_changed.delete(p_owner);
        v_moved.forEach((p_key) => {
            const v_pair = this.m_pairs.get(p_key);
            if (v_pair === undefined || v_pair.m_owner !== p_owner) return;
            this.emit('changed', {
                account: v_pair.m_account,
                unit: v_pair.m_unit,
                owner: v_pair.m_owner,
                socket1: this.fn_socketConfig(v_pair.m_sides[0]),
                socket2: this.fn_socketConfig(v_pair.m_sides[1])
            });
        });
    }


    isOwnerLost(p_owner) {
        return this.m_lost_owners.has(p_owner);
    }


    /**
     * peer_allow: adds GCS IPs to the pair's allowlist.
     * @returns {applied}
     */
    peerAllow(p_account, p_unit, p_ips) {
        const v_pair = this.m_pairs.get(fn_pairKey(p_account, p_unit));
        if (v_pair === undefined || v_pair.m_policy === null || typeof v_pair.m_policy.allow !== 'function') {
            return { applied: false };
        }
        return { applied: v_pair.m_policy.allow(p_ips) === true };
    }


    /**
     * peer_reset: unpins one side ('gcs'; 'unit' from TASK-55).
     * @returns {applied}
     */
    peerReset(p_account, p_unit, p_side) {
        const v_pair = this.m_pairs.get(fn_pairKey(p_account, p_unit));
        if (v_pair === undefined || v_pair.m_policy === null || typeof v_pair.m_policy.reset !== 'function') {
            return { applied: false };
        }
        return { applied: v_pair.m_policy.reset(p_side) === true };
    }


    /**
     * @returns {owner, online} of the pair, or null.
     */
    getPairInfo(p_account, p_unit) {
        const v_pair = this.m_pairs.get(fn_pairKey(p_account, p_unit));
        if (v_pair === undefined) return null;
        return { owner: v_pair.m_owner, online: v_pair.m_online };
    }


    /**
     * Closes and rebinds the pair on the same ports, keeping the block.
     * @returns Promise of {en, ready}
     */
    recreate(p_account, p_unit) {
        const v_key = fn_pairKey(p_account, p_unit);
        return this.fn_withLock(v_key, async () => {
            const v_pair = this.m_pairs.get(v_key);
            if (v_pair === undefined) return { en: false, error: 'not_found' };
            const v_ready = await this.fn_recreatePair(v_pair, 'manual');
            return { en: true, ready: v_ready };
        });
    }


    list(p_account) {
        const v_rows = [];
        this.m_pairs.forEach((p_pair) => {
            if (p_account !== undefined && p_account !== null && p_pair.m_account !== p_account) return;
            v_rows.push(this.fn_row(p_pair));
        });
        return v_rows;
    }


    stats() {
        const v_size = this.m_port_hi - this.m_port_lo + 1;
        return {
            pairs: this.m_pairs.size,
            ports_free: v_size - this.m_used_ports.size,
            rejected: Object.assign({}, this.m_rejected)
        };
    }


    /**
     * Runs one reaper pass. Called by the timer; public so tests can drive it
     * with a fake clock.
     */
    async reap() {
        if (this.m_reaping || this.m_shutdown) return;
        this.m_reaping = true;
        try {
            await this.fn_reap();
        } finally {
            this.m_reaping = false;
        }
        if (this.m_pairs.size === 0) this.fn_stopReaper();
    }


    shutdown() {
        this.m_shutdown = true;
        this.fn_stopReaper();
        this.m_pairs.forEach((p_pair) => this.fn_releasePair(p_pair));
        this.m_pairs.clear();
    }


    // ------------------------------------------------------------------
    // open / close
    // ------------------------------------------------------------------

    async fn_open(p_key, p_params) {
        const v_req = p_params.req || {};
        const v_p1 = this.fn_normaliseRequestedPort(v_req.p1);
        const v_p2 = this.fn_normaliseRequestedPort(v_req.p2);
        const v_opts = p_params.opts || {};

        // require_unit_token: units that can't carry the token (old de_mavlink) are refused
        if (this.m_config.require_unit_token === true && !fn_wantsToken(v_opts)) {
            this.m_rejected.token_required += 1;
            return { en: false, error: 'token_required' };
        }

        let v_pair = this.m_pairs.get(p_key);
        if (v_pair !== undefined) {
            const v_compatible = (v_p1 === 0 || v_p1 === v_pair.m_sides[0].m_port)
                && (v_p2 === 0 || v_p2 === v_pair.m_sides[1].m_port);
            if (v_compatible) {
                if (!v_pair.m_ready) await this.fn_recreatePair(v_pair, 'not_ready');
                if (!v_pair.m_ready) {
                    this.fn_closePair(v_pair, CONST_CLOSE_RECREATE_FAILED);
                    return { en: false, error: 'recreate_failed' };
                }
                if (v_pair.m_policy !== null && typeof v_pair.m_policy.reopen === 'function') {
                    v_pair.m_policy.reopen(v_opts);
                }
                if (p_params.owner !== undefined) v_pair.m_owner = p_params.owner;
                if (p_params.group !== undefined) v_pair.m_group = p_params.group;
                v_pair.m_online = true;
                v_pair.m_last_access = this.m_now();
                this.fn_persist();
                return this.fn_openReply(v_pair);
            }
            // different ports: replace the pair
            this.m_pairs.delete(p_key);
            this.fn_releasePair(v_pair);
        }

        const v_port1 = await this.fn_allocAndBind(v_p1);
        if (v_port1 === null) {
            this.m_rejected.no_ports += 1;
            return { en: false, error: 'no_ports' };
        }
        const v_port2 = await this.fn_allocAndBind(v_p2);
        if (v_port2 === null) {
            this.fn_releasePort(v_port1.m_port, v_port1.m_sock);
            this.m_rejected.no_ports += 1;
            return { en: false, error: 'no_ports' };
        }
        if (this.m_shutdown) {
            this.fn_releasePort(v_port1.m_port, v_port1.m_sock);
            this.fn_releasePort(v_port2.m_port, v_port2.m_sock);
            return { en: false, error: 'shutdown' };
        }

        v_pair = this.fn_createPair(p_key, p_params, v_port1, v_port2, v_opts, null);
        this.fn_persist();
        this.m_log('pair opened ' + p_params.account + '/' + p_params.unit
            + ' ' + v_port1.m_port + '<->' + v_port2.m_port);
        return this.fn_openReply(v_pair);
    }


    /**
     * Builds, wires and registers a pair on two bound sockets. p_lease
     * (restore) carries the saved pair_id/created/blocked/policy state.
     */
    fn_createPair(p_key, p_params, p_bound1, p_bound2, p_opts, p_lease) {
        const v_now = this.m_now();
        const v_lease = p_lease || {};
        const v_pair = {
            m_key: p_key,
            m_account: p_params.account,
            m_group: p_params.group,
            m_unit: p_params.unit,
            m_owner: p_params.owner,
            m_pair_id: (typeof v_lease.pair_id === 'string') ? v_lease.pair_id : crypto.randomBytes(8).toString('hex'),
            m_created: Number.isFinite(v_lease.created) ? v_lease.created : v_now,
            m_last_access: v_now,
            m_online: true,
            m_blocked: v_lease.blocked === true,
            m_ready: true,
            m_sides: [new CRelaySide(1, p_bound1.m_port), new CRelaySide(2, p_bound2.m_port)],
            m_hook: null,
            m_policy: null,
            m_reply: {}
        };
        const v_policy = this.m_hookFactory(this.fn_hookContext(v_pair), p_opts) || {};
        v_pair.m_hook = typeof v_policy.hook === 'function' ? v_policy.hook : fn_defaultHookFactory(this.fn_hookContext(v_pair)).hook;
        v_pair.m_reply = v_policy.reply || {};
        v_pair.m_policy = v_policy;
        if (v_lease.policy && typeof v_policy.import === 'function') v_policy.import(v_lease.policy);

        this.fn_attachSocket(v_pair, v_pair.m_sides[0], p_bound1.m_sock);
        this.fn_attachSocket(v_pair, v_pair.m_sides[1], p_bound2.m_sock);
        this.m_pairs.set(p_key, v_pair);
        this.fn_startReaper();
        return v_pair;
    }


    // ------------------------------------------------------------------
    // state_file
    // ------------------------------------------------------------------

    fn_leases() {
        const v_leases = [];
        this.m_pairs.forEach(function (p_pair) {
            v_leases.push({
                account: p_pair.m_account,
                group: p_pair.m_group,
                unit: p_pair.m_unit,
                owner: p_pair.m_owner,
                p1: p_pair.m_sides[0].m_port,
                p2: p_pair.m_sides[1].m_port,
                blocked: p_pair.m_blocked,
                created: p_pair.m_created,
                pair_id: p_pair.m_pair_id,
                policy: (p_pair.m_policy && typeof p_pair.m_policy.export === 'function') ? p_pair.m_policy.export() : null
            });
        });
        return v_leases;
    }


    /**
     * Saves every lease (no-op without a state store, while restoring, or
     * after shutdown, which must keep the file for the next start).
     */
    fn_persist() {
        if (this.m_store === null || this.m_restoring === true || this.m_shutdown) return;
        try {
            this.m_store.save(this.fn_leases());
        } catch (e) {
            this.m_log('state file write failed: ' + e.message);
        }
    }


    /**
     * Re-binds the saved leases (state_file) on start. Each lease gets its
     * saved ports when they are free and inside the range, otherwise new
     * ones; its owner then has owner_grace_s to come back and sync, and a
     * lease whose ports moved is announced with 'changed' when it does.
     * @returns Promise of {restored, moved, dropped}
     */
    async restore() {
        const v_result = { restored: 0, moved: 0, dropped: 0 };
        if (this.m_store === null) return v_result;
        const v_leases = this.m_store.load();
        this.m_restoring = true;
        try {
            for (const v_lease of v_leases) {
                if (v_lease === null || typeof v_lease !== 'object'
                    || v_lease.account === undefined || v_lease.unit === undefined) continue;
                const v_key = fn_pairKey(v_lease.account, v_lease.unit);
                if (this.m_pairs.has(v_key)) continue;

                const fn_bindSaved = async (p_port) => {
                    const v_port = fn_toPort(p_port);
                    if (v_port !== 0 && this.fn_inRange(v_port) && !this.m_used_ports.has(v_port)) {
                        const v_res = await this.fn_tryBind(v_port);
                        if (v_res !== null) return v_res;
                    }
                    return this.fn_allocAndBind(0);
                };
                const v_b1 = await fn_bindSaved(v_lease.p1);
                const v_b2 = (v_b1 === null) ? null : await fn_bindSaved(v_lease.p2);
                if (v_b1 === null || v_b2 === null) {
                    if (v_b1 !== null) this.fn_releasePort(v_b1.m_port, v_b1.m_sock);
                    v_result.dropped += 1;
                    this.m_log('lease ' + v_lease.account + '/' + v_lease.unit + ' dropped: no ports');
                    continue;
                }
                const v_params = { account: v_lease.account, group: v_lease.group, unit: v_lease.unit, owner: v_lease.owner };
                this.fn_createPair(v_key, v_params, v_b1, v_b2, {}, v_lease);
                v_result.restored += 1;

                if (v_b1.m_port !== v_lease.p1 || v_b2.m_port !== v_lease.p2) {
                    v_result.moved += 1;
                    if (!this.m_pending_changed.has(v_lease.owner)) this.m_pending_changed.set(v_lease.owner, new Set());
                    this.m_pending_changed.get(v_lease.owner).add(v_key);
                    this.m_log('lease ' + v_lease.account + '/' + v_lease.unit + ' moved to ' + v_b1.m_port + '<->' + v_b2.m_port);
                }
                // awaiting its owner: closes with owner_lost unless the owner syncs in time
                this.ownerLost(v_lease.owner);
            }
        } finally {
            this.m_restoring = false;
        }
        this.fn_persist();
        return v_result;
    }


    fn_openReply(p_pair) {
        return Object.assign({}, p_pair.m_reply, {
            en: true,
            socket1: this.fn_socketConfig(p_pair.m_sides[0]),
            socket2: this.fn_socketConfig(p_pair.m_sides[1]),
            pair_id: p_pair.m_pair_id
        });
    }


    fn_closePair(p_pair, p_reason) {
        if (this.m_pairs.get(p_pair.m_key) !== p_pair) return;
        this.m_pairs.delete(p_pair.m_key);
        this.fn_releasePair(p_pair);
        this.fn_persist();
        this.m_log('pair closed ' + p_pair.m_account + '/' + p_pair.m_unit + ' reason ' + p_reason);
        this.emit('closed', {
            account: p_pair.m_account,
            unit: p_pair.m_unit,
            owner: p_pair.m_owner,
            reason: p_reason
        });
    }


    fn_releasePair(p_pair) {
        p_pair.m_ready = false;
        p_pair.m_sides.forEach((p_side) => {
            p_side.fn_close();
            this.m_used_ports.delete(p_side.m_port);
        });
    }


    // ------------------------------------------------------------------
    // ports
    // ------------------------------------------------------------------

    fn_inRange(p_port) {
        return p_port >= this.m_port_lo && p_port <= this.m_port_hi;
    }


    /**
     * A requested port is honoured only when fixed ports are allowed and it
     * is inside the range; anything else means "any port".
     */
    fn_normaliseRequestedPort(p_value) {
        const v_port = fn_toPort(p_value);
        if (v_port === 0 || !this.m_allow_fixed_port || !this.fn_inRange(v_port)) return 0;
        return v_port;
    }


    fn_releasePort(p_port, p_sock) {
        if (p_sock) {
            try { p_sock.close(); } catch (e) { /* already closed */ }
        }
        this.m_used_ports.delete(p_port);
    }


    /**
     * Reserves and binds a port: the requested one if free, otherwise the
     * next free in-range port. The bind result is the truth (another process
     * may hold a port we think is free).
     * @returns {m_port, m_sock} or null when the range is exhausted.
     */
    async fn_allocAndBind(p_requested) {
        if (p_requested !== 0 && !this.m_used_ports.has(p_requested)) {
            const v_res = await this.fn_tryBind(p_requested);
            if (v_res !== null) return v_res;
        }
        const v_size = this.m_port_hi - this.m_port_lo + 1;
        for (let i = 0; i < v_size; ++i) {
            const v_port = this.m_port_cursor;
            this.m_port_cursor = (v_port >= this.m_port_hi) ? this.m_port_lo : v_port + 1;
            if (this.m_used_ports.has(v_port)) continue;
            const v_res = await this.fn_tryBind(v_port);
            if (v_res !== null) return v_res;
        }
        return null;
    }


    async fn_tryBind(p_port) {
        this.m_used_ports.add(p_port);
        const v_sock = await fn_bindSocket(this.m_bind_ip, p_port, this.m_buffer_bytes);
        if (v_sock === null) {
            this.m_used_ports.delete(p_port);
            return null;
        }
        return { m_port: p_port, m_sock: v_sock };
    }


    // ------------------------------------------------------------------
    // data path
    // ------------------------------------------------------------------

    fn_attachSocket(p_pair, p_side, p_sock) {
        p_side.m_sock = p_sock;
        p_sock.on('error', (p_err) => {
            this.m_log('udp socket error ' + p_side.m_port + ': ' + p_err.message);
        });
        p_sock.on('message', (p_buf, p_rinfo) => {
            if (p_side.m_sock !== p_sock) return;
            this.fn_onDatagram(p_pair, p_side, p_buf, p_rinfo);
        });
    }


    fn_onDatagram(p_pair, p_side, p_buf, p_rinfo) {
        const v_now = this.m_now();
        if (!this.fn_rateAllow(p_side, p_buf.length, v_now)) {
            p_side.m_dropped.rate_limit += 1;
            this.m_rejected.rate_limit += 1;
            return;
        }
        p_side.m_rx.pkts += 1;
        p_side.m_rx.bytes += p_buf.length;
        p_side.m_last_access = v_now;

        let v_verdict;
        try {
            v_verdict = p_pair.m_hook(p_side.m_index, p_rinfo, p_buf);
        } catch (e) {
            this.m_log('policy hook error: ' + e.message);
            v_verdict = CONST_HOOK_DROP;
        }
        if (v_verdict === CONST_CONSUME) return;
        if (v_verdict !== CONST_HOOK_FORWARD) {
            const v_reason = (typeof v_verdict === 'string' && v_verdict !== CONST_HOOK_DROP && v_verdict.length > 0)
                ? v_verdict : 'policy';
            this.m_rejected[v_reason] = (this.m_rejected[v_reason] || 0) + 1;
            return;
        }
        if (p_pair.m_blocked) {
            this.m_rejected.blocked += 1;
            return;
        }
        const v_other = p_pair.m_sides[p_side.m_index === 1 ? 1 : 0];
        if (v_other.m_sock === null || v_other.m_peer === null) {
            this.m_rejected.no_peer += 1;
            return;
        }
        v_other.m_tx.pkts += 1;
        v_other.m_tx.bytes += p_buf.length;
        v_other.m_sock.send(p_buf, v_other.m_peer.port, v_other.m_peer.address, function () {});
    }


    /**
     * 1 s windows on the engine clock; 0 limits are disabled.
     */
    fn_rateAllow(p_side, p_len, p_now) {
        if (this.m_max_pps <= 0 && this.m_max_bps <= 0) return true;
        if (p_now - p_side.m_win_start >= CONST_RATE_WINDOW_MS || p_now < p_side.m_win_start) {
            p_side.m_win_start = p_now;
            p_side.m_win_pkts = 0;
            p_side.m_win_bytes = 0;
        }
        if (this.m_max_pps > 0 && p_side.m_win_pkts + 1 > this.m_max_pps) return false;
        if (this.m_max_bps > 0 && p_side.m_win_bytes + p_len > this.m_max_bps) return false;
        p_side.m_win_pkts += 1;
        p_side.m_win_bytes += p_len;
        return true;
    }


    fn_hookContext(p_pair) {
        return {
            account: p_pair.m_account,
            group: p_pair.m_group,
            unit: p_pair.m_unit,
            pair_id: p_pair.m_pair_id,
            getOwner: function () { return p_pair.m_owner; },
            notifyChange: () => this.fn_persist(),
            getPeer: function (p_side) {
                const v_peer = p_pair.m_sides[p_side - 1].m_peer;
                return v_peer === null ? null : Object.assign({}, v_peer);
            },
            setPeer: function (p_side, p_rinfo) {
                p_pair.m_sides[p_side - 1].m_peer = (p_rinfo === null)
                    ? null
                    : { address: p_rinfo.address, port: p_rinfo.port };
            }
        };
    }


    fn_socketConfig(p_side) {
        const v_address = (this.m_bind_ip === '0.0.0.0') ? this.m_public_host : this.m_bind_ip;
        return { address: v_address, port: p_side.m_port };
    }


    fn_row(p_pair) {
        const fn_sum = function (p_field) {
            return {
                pkts: p_pair.m_sides[0][p_field].pkts + p_pair.m_sides[1][p_field].pkts,
                bytes: p_pair.m_sides[0][p_field].bytes + p_pair.m_sides[1][p_field].bytes
            };
        };
        const fn_sideRow = (p_side) => Object.assign(this.fn_socketConfig(p_side), {
            peer: p_side.m_peer === null ? null : Object.assign({}, p_side.m_peer),
            rx: Object.assign({}, p_side.m_rx),
            tx: Object.assign({}, p_side.m_tx),
            dropped: Object.assign({}, p_side.m_dropped)
        });
        return {
            account: p_pair.m_account,
            group: p_pair.m_group,
            unit: p_pair.m_unit,
            owner: p_pair.m_owner,
            pair_id: p_pair.m_pair_id,
            socket1: fn_sideRow(p_pair.m_sides[0]),
            socket2: fn_sideRow(p_pair.m_sides[1]),
            ready: p_pair.m_ready,
            blocked: p_pair.m_blocked,
            created: p_pair.m_created,
            last_access: this.fn_lastAccess(p_pair),
            online: p_pair.m_online,
            pinned: (p_pair.m_policy !== null && typeof p_pair.m_policy.describe === 'function')
                ? p_pair.m_policy.describe() : null,
            rx: fn_sum('m_rx'),
            tx: fn_sum('m_tx')
        };
    }


    // ------------------------------------------------------------------
    // recreate / reaper
    // ------------------------------------------------------------------

    /**
     * Closes both sockets and rebinds the same ports. Ports stay reserved
     * throughout; peers are re-learned. Resolves to the new ready state.
     */
    async fn_recreatePair(p_pair, p_reason) {
        p_pair.m_sides.forEach((p_side) => p_side.fn_close());
        p_pair.m_ready = false;
        const v_socks = await Promise.all(p_pair.m_sides.map(
            (p_side) => fn_bindSocket(this.m_bind_ip, p_side.m_port, this.m_buffer_bytes)));
        if (this.m_pairs.get(p_pair.m_key) !== p_pair) {
            // closed while rebinding
            v_socks.forEach((p_sock) => { if (p_sock) { try { p_sock.close(); } catch (e) { /* ignore */ } } });
            return false;
        }
        v_socks.forEach((p_sock, i) => { if (p_sock) this.fn_attachSocket(p_pair, p_pair.m_sides[i], p_sock); });
        p_pair.m_ready = v_socks[0] !== null && v_socks[1] !== null;
        this.emit('recreated', {
            account: p_pair.m_account,
            unit: p_pair.m_unit,
            owner: p_pair.m_owner,
            reason: p_reason,
            ready: p_pair.m_ready
        });
        return p_pair.m_ready;
    }


    fn_lastAccess(p_pair) {
        return Math.max(p_pair.m_last_access, p_pair.m_sides[0].m_last_access, p_pair.m_sides[1].m_last_access);
    }


    async fn_reap() {
        const v_now = this.m_now();
        const v_gap = v_now - this.m_last_tick;
        const v_suspended = this.m_last_tick !== 0
            && v_gap > CONST_SUSPEND_FACTOR * this.m_reaper_interval_ms;
        this.m_last_tick = v_now;

        const v_pairs = Array.from(this.m_pairs.values());
        if (v_suspended) {
            this.m_log('reaper gap ' + Math.round(v_gap / 1000) + 's: host was suspended, recreating all pairs');
            await Promise.all(v_pairs.map((p_pair) => this.fn_withLock(p_pair.m_key,
                () => this.fn_recreatePair(p_pair, 'suspend'))));
        }

        for (const v_pair of v_pairs) {
            if (this.m_pairs.get(v_pair.m_key) !== v_pair) continue;
            if (!v_pair.m_ready) {
                const v_ready = await this.fn_withLock(v_pair.m_key,
                    () => this.fn_recreatePair(v_pair, 'not_ready'));
                if (!v_ready) {
                    this.fn_closePair(v_pair, CONST_CLOSE_RECREATE_FAILED);
                    continue;
                }
            }
            const v_lostAt = this.m_lost_owners.get(v_pair.m_owner);
            if (v_lostAt !== undefined && (v_now - v_lostAt) > this.m_owner_grace_ms) {
                this.fn_closePair(v_pair, CONST_CLOSE_OWNER_LOST);
                continue;
            }
            if (!v_pair.m_online && (v_now - this.fn_lastAccess(v_pair)) > this.m_idle_timeout_ms) {
                this.fn_closePair(v_pair, CONST_CLOSE_IDLE);
            }
        }

        // forget lost owners whose grace ran out and who have no pairs left
        this.m_lost_owners.forEach((p_lostAt, p_owner) => {
            if ((v_now - p_lostAt) <= this.m_owner_grace_ms) return;
            for (const v_pair of this.m_pairs.values()) {
                if (v_pair.m_owner === p_owner) return;
            }
            this.m_lost_owners.delete(p_owner);
        });
    }


    fn_startReaper() {
        if (this.m_reaper_timer !== null || this.m_shutdown) return;
        this.m_last_tick = this.m_now();
        this.m_reaper_timer = setInterval(() => { this.reap(); }, this.m_reaper_interval_ms);
        this.m_reaper_timer.unref();
    }


    fn_stopReaper() {
        if (this.m_reaper_timer === null) return;
        clearInterval(this.m_reaper_timer);
        this.m_reaper_timer = null;
        this.m_last_tick = 0;
    }


    fn_withLock(p_key, p_fn) {
        const v_prev = this.m_locks.get(p_key) || Promise.resolve();
        const v_run = v_prev.then(p_fn, p_fn);
        const v_tail = v_run.catch(function () {});
        this.m_locks.set(p_key, v_tail);
        v_tail.then(() => {
            if (this.m_locks.get(p_key) === v_tail) this.m_locks.delete(p_key);
        });
        return v_run;
    }
}


module.exports = {
    RelayPairs: RelayPairs,
    CONST_HOOK_FORWARD: CONST_HOOK_FORWARD,
    CONST_HOOK_DROP: CONST_HOOK_DROP
};

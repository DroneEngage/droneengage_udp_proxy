'use strict';

/**
 * wss control API of the UDP relay server (droneengage_server/wiki/UdpRelayServer.md §2.3).
 *
 * Every connection must pass the S2S handshake first, exactly like
 * droneengage_storage_server: Ed25519 challenge when s2s_cert_enabled,
 * shared-secret HMAC otherwise. No exemption for localhost; a peer that does
 * not answer within the handshake timeout is closed (fail closed).
 *
 * Envelope (storage server's): request {mt, ms, rid}; reply
 * {mt, ms, success, rid, error?, timestamp}; pushes have no rid.
 *
 * Requests: open, close, unit_offline, unit_online, sync, block, list, stats,
 *           peer_allow, peer_reset.
 * Pushes:   closed {account, unit, owner, reason}, changed {account, unit, owner, socket1, socket2}.
 *
 * Ownership (§2.4): the authenticated peer's server_id owns the pairs it
 * opens. Only the owner may close / unit_offline / unit_online / sync /
 * peer_allow / peer_reset them;
 * list and block are allowed for any trusted peer. When the owner's last
 * link drops, its pairs keep forwarding for owner_grace_s (RelayPairs).
 * Pushes go to every authenticated peer and carry `owner`, so each comm
 * server acts on its own pairs (list is open to all peers anyway).
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const EventEmitter = require('events');
const WebSocket = require('ws');

const c_s2sAuth = require('./js_s2s_auth.js');

const CONST_PROJECT_ROOT = path.resolve(__dirname, '..');
const CONST_MAX_PAYLOAD = 1024 * 1024;

const CONST_MT_OPEN = 'open';
const CONST_MT_CLOSE = 'close';
const CONST_MT_UNIT_OFFLINE = 'unit_offline';
const CONST_MT_UNIT_ONLINE = 'unit_online';
const CONST_MT_SYNC = 'sync';
const CONST_MT_BLOCK = 'block';
const CONST_MT_LIST = 'list';
const CONST_MT_STATS = 'stats';
const CONST_MT_PEER_ALLOW = 'peer_allow';
const CONST_MT_PEER_RESET = 'peer_reset';
const CONST_MT_PUSH_CLOSED = 'closed';
const CONST_MT_PUSH_CHANGED = 'changed';

const CONST_ERR_NOT_OWNER = 'not_owner';
const CONST_ERR_NOT_FOUND = 'not_found';
const CONST_ERR_BAD_REQUEST = 'bad_request';


function fn_isName(p_value) {
    return (typeof p_value === 'string' && p_value.length > 0)
        || (typeof p_value === 'number' && Number.isFinite(p_value));
}


class ControlServer extends EventEmitter {

    /**
     * @param p_config  m_configuration
     * @param p_pairs   RelayPairs instance
     * @param p_deps    {log, handshakeTimeoutMs}
     */
    constructor(p_config, p_pairs, p_deps) {
        super();
        const v_deps = p_deps || {};
        this.m_config = p_config;
        this.m_pairs = p_pairs;
        this.m_log = v_deps.log || function () {};
        this.m_handshake_timeout_ms = v_deps.handshakeTimeoutMs || c_s2sAuth.CONST_S2S_AUTH_HANDSHAKE_TIMEOUT;
        this.m_relay_id = p_config.server_id;
        this.m_auth_method = null;
        this.m_http = null;
        this.m_wss = null;
        this.m_connections = new Map();   // id -> connection
        this.m_owner_links = new Map();   // server_id -> number of authenticated links
        this.m_counter = 0;

        this.m_onClosed = (p_ev) => this.fn_broadcast(CONST_MT_PUSH_CLOSED, p_ev);
        this.m_onChanged = (p_ev) => this.fn_broadcast(CONST_MT_PUSH_CHANGED, p_ev);
        p_pairs.on('closed', this.m_onClosed);
        p_pairs.on('changed', this.m_onChanged);
    }


    /**
     * Validates the S2S mode (throws: fail closed), then listens.
     * @returns Promise of the bound port.
     */
    async start() {
        this.m_auth_method = this.fn_checkAuthConfig();
        this.m_http = this.fn_createHttpServer();
        this.m_wss = new WebSocket.Server({ server: this.m_http, maxPayload: CONST_MAX_PAYLOAD });
        this.m_wss.on('connection', (p_ws, p_req) => this.fn_onConnection(p_ws, p_req));
        this.m_wss.on('error', (p_err) => this.m_log('control server error: ' + p_err.message));

        return new Promise((resolve, reject) => {
            this.m_http.once('error', reject);
            this.m_http.listen(this.m_config.server_port, this.m_config.server_ip, () => {
                this.m_http.removeListener('error', reject);
                resolve(this.m_http.address().port);
            });
        });
    }


    stop() {
        this.m_pairs.removeListener('closed', this.m_onClosed);
        this.m_pairs.removeListener('changed', this.m_onChanged);
        this.m_connections.forEach((p_conn) => {
            clearTimeout(p_conn.m_auth_timer);
            p_conn.m_ws.terminate();
        });
        this.m_connections.clear();
        return new Promise((resolve) => {
            if (this.m_wss === null) return resolve();
            this.m_wss.close(() => {
                this.m_http.close(() => resolve());
            });
        });
    }


    fn_checkAuthConfig() {
        if (this.m_config.s2s_cert_enabled === true) {
            const v_keys = this.m_config.s2s_trusted_server_keys;
            if (v_keys === null || typeof v_keys !== 'object' || Object.keys(v_keys).length === 0) {
                this.m_log('WARNING: s2s_cert_enabled=true but s2s_trusted_server_keys is empty — EVERY connection will be rejected.');
            } else {
                // load now so a bad key path fails at start, not on first connect
                c_s2sAuth.fn_getPublicKeys();
            }
            return c_s2sAuth.CONST_S2S_AUTH_METHOD_ED25519;
        }
        // throws on a missing / placeholder / short secret
        c_s2sAuth.fn_getSharedSecret(true);
        return c_s2sAuth.CONST_S2S_AUTH_METHOD_HMAC;
    }


    fn_createHttpServer() {
        if (this.m_config.enable_SSL !== true) return http.createServer();
        const v_cert = path.resolve(CONST_PROJECT_ROOT, this.m_config.ssl_cert_file || '');
        const v_key = path.resolve(CONST_PROJECT_ROOT, this.m_config.ssl_key_file || '');
        if (!this.m_config.ssl_cert_file || !fs.existsSync(v_cert)) {
            throw new Error('SSL certificate file not found: ' + v_cert);
        }
        if (!this.m_config.ssl_key_file || !fs.existsSync(v_key)) {
            throw new Error('SSL key file not found: ' + v_key);
        }
        return https.createServer({ key: fs.readFileSync(v_key), cert: fs.readFileSync(v_cert) });
    }


    // ------------------------------------------------------------------
    // connections and handshake
    // ------------------------------------------------------------------

    fn_onConnection(p_ws, p_req) {
        const v_id = ++this.m_counter;
        const v_conn = {
            m_id: v_id,
            m_ws: p_ws,
            m_ip: p_req.socket.remoteAddress,
            m_authenticated: false,
            m_server_id: null,
            m_nonce: c_s2sAuth.fn_generateNonce(),
            m_auth_timer: null
        };
        this.m_connections.set(v_id, v_conn);
        this.m_log('control connection ' + v_id + ' from ' + v_conn.m_ip);

        p_ws.on('message', (p_data) => this.fn_onMessage(v_conn, p_data));
        p_ws.on('close', () => this.fn_onClose(v_conn));
        p_ws.on('error', (p_err) => this.m_log('control connection ' + v_id + ' error: ' + p_err.message));

        p_ws.send(c_s2sAuth.fn_buildChallenge(v_conn.m_nonce, this.m_auth_method));
        v_conn.m_auth_timer = setTimeout(() => {
            if (!v_conn.m_authenticated) {
                this.m_log('S2S auth timeout for control connection ' + v_id);
                p_ws.close(1008, 'Auth timeout');
            }
        }, this.m_handshake_timeout_ms);
    }


    fn_onClose(p_conn) {
        clearTimeout(p_conn.m_auth_timer);
        this.m_connections.delete(p_conn.m_id);
        if (!p_conn.m_authenticated) return;
        const v_left = (this.m_owner_links.get(p_conn.m_server_id) || 1) - 1;
        if (v_left > 0) {
            this.m_owner_links.set(p_conn.m_server_id, v_left);
            return;
        }
        this.m_owner_links.delete(p_conn.m_server_id);
        this.m_pairs.ownerLost(p_conn.m_server_id);
        this.m_log('owner ' + p_conn.m_server_id + ' link lost; its pairs keep forwarding for owner_grace_s');
        this.emit('owner_lost', p_conn.m_server_id);
    }


    fn_onAuthResponse(p_conn, p_env) {
        if (p_conn.m_authenticated) return;
        const v_valid = fn_isName(p_env.id) && (
            (this.m_auth_method === c_s2sAuth.CONST_S2S_AUTH_METHOD_ED25519)
                ? c_s2sAuth.fn_verify(p_conn.m_nonce, p_env.sig, p_env.id)
                : c_s2sAuth.fn_verifyHmac(p_conn.m_nonce, p_env.sig));
        if (!v_valid) {
            this.m_log('S2S auth failed for control connection ' + p_conn.m_id);
            this.fn_send(p_conn, { type: 'error', error: 'Invalid signature', timestamp: Date.now() });
            p_conn.m_ws.close(1008, 'Authentication failed');
            return;
        }
        clearTimeout(p_conn.m_auth_timer);
        p_conn.m_authenticated = true;
        p_conn.m_server_id = String(p_env.id);
        this.m_owner_links.set(p_conn.m_server_id, (this.m_owner_links.get(p_conn.m_server_id) || 0) + 1);
        this.m_log('control connection ' + p_conn.m_id + ' authenticated as ' + p_conn.m_server_id);
        this.fn_send(p_conn, { type: 'auth_success', connectionId: p_conn.m_id, relay_id: this.m_relay_id, timestamp: Date.now() });
        // after auth_success, so `changed` pushes for restored leases follow it
        this.m_pairs.ownerBack(p_conn.m_server_id);
        this.emit('authenticated', p_conn.m_server_id);
    }


    fn_onMessage(p_conn, p_data) {
        const v_env = c_s2sAuth.fn_parseEnvelope(p_data);
        if (v_env !== null) {
            if (v_env.s2s_auth === c_s2sAuth.CONST_S2S_AUTH_RESPONSE) this.fn_onAuthResponse(p_conn, v_env);
            return;
        }
        if (!p_conn.m_authenticated) {
            this.fn_send(p_conn, { type: 'error', error: 'Not authenticated', timestamp: Date.now() });
            p_conn.m_ws.close(1008, 'Authentication required');
            return;
        }
        let v_msg;
        try {
            v_msg = JSON.parse(p_data.toString());
        } catch (e) {
            this.fn_send(p_conn, { type: 'error', error: 'Invalid message format', timestamp: Date.now() });
            return;
        }
        if (v_msg === null || typeof v_msg !== 'object') {
            this.fn_send(p_conn, { type: 'error', error: 'Invalid message format', timestamp: Date.now() });
            return;
        }
        this.fn_handleRequest(p_conn, v_msg).catch((p_err) => {
            this.m_log('control request ' + v_msg.mt + ' failed: ' + p_err.message);
            this.fn_reply(p_conn, v_msg, {}, 'internal_error');
        });
    }


    // ------------------------------------------------------------------
    // requests
    // ------------------------------------------------------------------

    async fn_handleRequest(p_conn, p_msg) {
        const v_ms = (p_msg.ms !== null && typeof p_msg.ms === 'object') ? p_msg.ms : {};
        switch (p_msg.mt) {
            case CONST_MT_OPEN:
                return this.fn_reply(p_conn, p_msg, ...(await this.fn_open(p_conn, v_ms)));
            case CONST_MT_CLOSE:
                return this.fn_reply(p_conn, p_msg, ...this.fn_ownerOp(p_conn, v_ms, CONST_MT_CLOSE));
            case CONST_MT_UNIT_OFFLINE:
                return this.fn_reply(p_conn, p_msg, ...this.fn_ownerOp(p_conn, v_ms, CONST_MT_UNIT_OFFLINE));
            case CONST_MT_UNIT_ONLINE:
                return this.fn_reply(p_conn, p_msg, ...this.fn_ownerOp(p_conn, v_ms, CONST_MT_UNIT_ONLINE));
            case CONST_MT_PEER_ALLOW:
                return this.fn_reply(p_conn, p_msg, ...this.fn_ownerOp(p_conn, v_ms, CONST_MT_PEER_ALLOW));
            case CONST_MT_PEER_RESET:
                return this.fn_reply(p_conn, p_msg, ...this.fn_ownerOp(p_conn, v_ms, CONST_MT_PEER_RESET));
            case CONST_MT_SYNC:
                return this.fn_reply(p_conn, p_msg, ...this.fn_sync(p_conn, v_ms));
            case CONST_MT_BLOCK:
                if (!fn_isName(v_ms.account) || !fn_isName(v_ms.unit)) {
                    return this.fn_reply(p_conn, p_msg, {}, CONST_ERR_BAD_REQUEST);
                }
                return this.fn_reply(p_conn, p_msg, this.m_pairs.block(v_ms.account, v_ms.unit, v_ms.blocked === true));
            case CONST_MT_LIST:
                return this.fn_reply(p_conn, p_msg, { relay_id: this.m_relay_id, pairs: this.m_pairs.list(v_ms.account) });
            case CONST_MT_STATS:
                return this.fn_reply(p_conn, p_msg, Object.assign({ relay_id: this.m_relay_id }, this.m_pairs.stats()));
            default:
                return this.fn_reply(p_conn, p_msg, {}, 'unknown_mt');
        }
    }


    /**
     * Unknown ms fields (e.g. cap, gcs_ips) are passed to the pair policy
     * hook as opts; fields the hook adds (e.g. tk) come back in the reply.
     * A unit that is still owned by another live, online comm server can't
     * be taken over (not_owner); otherwise (owner link lost, unit offline)
     * the new opener becomes the owner.
     */
    async fn_open(p_conn, p_ms) {
        if (!fn_isName(p_ms.account) || !fn_isName(p_ms.unit)) return [{ en: false }, CONST_ERR_BAD_REQUEST];
        const v_info = this.m_pairs.getPairInfo(p_ms.account, p_ms.unit);
        if (v_info !== null && v_info.owner !== p_conn.m_server_id
            && this.m_owner_links.has(v_info.owner) && v_info.online) {
            return [{ en: false }, CONST_ERR_NOT_OWNER];
        }
        const v_req = (p_ms.req !== null && typeof p_ms.req === 'object') ? p_ms.req : {};
        const v_res = await this.m_pairs.open({
            account: p_ms.account,
            group: p_ms.group,
            unit: p_ms.unit,
            owner: p_conn.m_server_id,
            req: { p1: v_req.p1 || 0, p2: v_req.p2 || 0 },
            opts: p_ms
        });
        if (v_res.en !== true) return [v_res, v_res.error || 'open_failed'];
        return [Object.assign({ relay_id: this.m_relay_id }, v_res)];
    }


    fn_ownerOp(p_conn, p_ms, p_mt) {
        if (!fn_isName(p_ms.account) || !fn_isName(p_ms.unit)) return [{}, CONST_ERR_BAD_REQUEST];
        const v_info = this.m_pairs.getPairInfo(p_ms.account, p_ms.unit);
        if (v_info === null) {
            // close is idempotent; anything else on an unknown pair is an error
            return (p_mt === CONST_MT_CLOSE) ? [{ en: false }] : [{}, CONST_ERR_NOT_FOUND];
        }
        if (v_info.owner !== p_conn.m_server_id) return [{}, CONST_ERR_NOT_OWNER];
        switch (p_mt) {
            case CONST_MT_CLOSE:
                return [this.m_pairs.close(p_ms.account, p_ms.unit)];
            case CONST_MT_PEER_ALLOW:
                if (!Array.isArray(p_ms.ips)) return [{}, CONST_ERR_BAD_REQUEST];
                return [this.m_pairs.peerAllow(p_ms.account, p_ms.unit, p_ms.ips)];
            case CONST_MT_PEER_RESET:
                if (p_ms.side !== 'gcs' && p_ms.side !== 'unit') return [{}, CONST_ERR_BAD_REQUEST];
                return [this.m_pairs.peerReset(p_ms.account, p_ms.unit, p_ms.side)];
            case CONST_MT_UNIT_OFFLINE:
                this.m_pairs.markOffline(p_ms.account, p_ms.unit);
                return [{ applied: true }];
            default:
                this.m_pairs.markOnline(p_ms.account, p_ms.unit);
                return [{ applied: true }];
        }
    }


    /**
     * sync {units}: the owner's full list of online units, sent after every
     * (re)connect. Listed units are kept online; the owner's other pairs are
     * marked offline and idle out. A unit is {account, unit} or a bare unit
     * name (matches that name in any account the owner has pairs in).
     */
    fn_sync(p_conn, p_ms) {
        if (!Array.isArray(p_ms.units)) return [{}, CONST_ERR_BAD_REQUEST];
        const v_keys = new Set();
        const v_names = new Set();
        p_ms.units.forEach(function (p_u) {
            if (p_u !== null && typeof p_u === 'object' && fn_isName(p_u.account) && fn_isName(p_u.unit)) {
                v_keys.add(String(p_u.account) + '\u0000' + String(p_u.unit));
            } else if (fn_isName(p_u)) {
                v_names.add(String(p_u));
            }
        });
        const v_kept = [];
        const v_dropped = [];
        this.m_pairs.list().forEach((p_row) => {
            if (p_row.owner !== p_conn.m_server_id) return;
            const v_ref = { account: p_row.account, unit: p_row.unit };
            if (v_keys.has(String(p_row.account) + '\u0000' + String(p_row.unit)) || v_names.has(String(p_row.unit))) {
                this.m_pairs.markOnline(p_row.account, p_row.unit);
                v_kept.push(v_ref);
            } else {
                this.m_pairs.markOffline(p_row.account, p_row.unit);
                v_dropped.push(v_ref);
            }
        });
        return [{ kept: v_kept, dropped: v_dropped }];
    }


    // ------------------------------------------------------------------
    // output
    // ------------------------------------------------------------------

    fn_reply(p_conn, p_msg, p_ms, p_error) {
        const v_env = { mt: p_msg.mt, ms: p_ms, success: p_error === undefined, timestamp: Date.now() };
        if (p_msg.rid !== undefined && p_msg.rid !== null) v_env.rid = p_msg.rid;
        if (p_error !== undefined) v_env.error = p_error;
        this.fn_send(p_conn, v_env);
    }


    fn_broadcast(p_mt, p_ms) {
        this.m_connections.forEach((p_conn) => {
            if (p_conn.m_authenticated) this.fn_send(p_conn, { mt: p_mt, ms: p_ms, timestamp: Date.now() });
        });
    }


    fn_send(p_conn, p_obj) {
        if (p_conn.m_ws.readyState !== WebSocket.OPEN) return;
        try {
            p_conn.m_ws.send(JSON.stringify(p_obj));
        } catch (e) {
            this.m_log('control send error: ' + e.message);
        }
    }
}


module.exports = {
    ControlServer: ControlServer
};

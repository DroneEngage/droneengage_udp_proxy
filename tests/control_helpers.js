'use strict';

/**
 * Helpers shared by test_control.js and test_s2s_auth.js: a relay (engine +
 * control server) on 127.0.0.1 and an S2S control client like the comm
 * server's.
 */

const crypto = require('crypto');
const dgram = require('dgram');
const WebSocket = require('ws');

const c_s2sAuth = require('../src/js_s2s_auth.js');
const { RelayPairs } = require('../src/relay_pairs.js');
const { ControlServer } = require('../src/control_server.js');

const CONST_HOST = '127.0.0.1';
const CONST_SECRET = 'test-shared-secret-0123456789abcdef';

// 30000-39999 so this never overlaps test_pairs.js's 42000+ blocks
let g_nextBase = 30000 + Math.floor(Math.random() * 190) * 50;
function fn_portBlock(p_size) {
    const v_lo = g_nextBase;
    g_nextBase += 50;
    return [v_lo, v_lo + p_size - 1];
}


function fn_fakeClock(p_start) {
    const v_clock = { t: p_start || 1000000 };
    v_clock.now = function () { return v_clock.t; };
    v_clock.advance = function (p_ms) { v_clock.t += p_ms; };
    return v_clock;
}


function fn_sleep(p_ms) {
    return new Promise(function (resolve) { setTimeout(resolve, p_ms); });
}


async function fn_waitFor(p_cond, p_timeoutMs) {
    const v_end = Date.now() + (p_timeoutMs || 2000);
    while (Date.now() < v_end) {
        if (p_cond()) return true;
        await fn_sleep(10);
    }
    return p_cond();
}


function fn_baseConfig(p_overrides) {
    return Object.assign({
        server_id: 'DE_UdpRelay_test',
        server_ip: CONST_HOST,
        server_port: 0,
        enable_SSL: false,
        s2s_cert_enabled: false,
        s2s_trusted_server_keys: {},
        udp_bind_ip: CONST_HOST,
        public_host: CONST_HOST,
        udp_port_range: fn_portBlock(20),
        allow_fixed_port: true,
        udp_buffer_bytes: 0,
        idle_timeout_s: 300,
        reaper_interval_s: 60,
        owner_grace_s: 120,
        max_pps_per_socket: 0,
        max_bps_per_socket: 0
    }, p_overrides || {});
}


/**
 * Starts engine + control server. Shared-secret mode uses CONST_SECRET via
 * the de_s2s_shared_secret env var unless the config says otherwise.
 */
async function fn_startRelay(p_overrides, p_deps) {
    const v_deps = p_deps || {};
    const v_config = fn_baseConfig(p_overrides);
    global.m_serverconfig = { m_configuration: v_config };
    c_s2sAuth.fn_resetKeyCache();
    if (v_deps.secretEnv !== false) process.env[c_s2sAuth.CONST_S2S_SHARED_SECRET_ENV] = CONST_SECRET;
    else delete process.env[c_s2sAuth.CONST_S2S_SHARED_SECRET_ENV];

    const v_pairs = new RelayPairs(v_config, { now: v_deps.now, hookFactory: v_deps.hookFactory });
    const v_control = new ControlServer(v_config, v_pairs, { handshakeTimeoutMs: v_deps.handshakeTimeoutMs || 2000 });
    const v_port = await v_control.start();
    return {
        m_config: v_config,
        m_pairs: v_pairs,
        m_control: v_control,
        m_port: v_port,
        stop: async function () {
            v_pairs.shutdown();
            await v_control.stop();
        }
    };
}


/**
 * Connects like the comm server's client.
 * p_opts: {id, secret, privateKey, answer: 'auto'|'none'|'garbage'}
 * Resolves once connected (not necessarily authenticated); use
 * client.m_authed (promise of true/false).
 */
function fn_connect(p_port, p_opts) {
    const v_opts = Object.assign({ id: 'X', secret: CONST_SECRET, answer: 'auto' }, p_opts || {});
    return new Promise(function (resolve, reject) {
        const v_ws = new WebSocket('ws://' + CONST_HOST + ':' + p_port);
        const v_client = {
            m_ws: v_ws,
            m_pushes: [],
            m_errors: [],
            m_pending: new Map(),
            m_rid: 0,
            m_close_code: null
        };
        let fn_authResolve;
        v_client.m_authed = new Promise(function (r) { fn_authResolve = r; });
        v_client.m_closed = new Promise(function (r) {
            v_ws.on('close', function (p_code) {
                v_client.m_close_code = p_code;
                fn_authResolve(false);
                v_client.m_pending.forEach(function (p_res) { p_res(null); });
                v_client.m_pending.clear();
                r(p_code);
            });
        });

        v_ws.on('message', function (p_data) {
            const v_msg = JSON.parse(p_data.toString());
            if (v_msg.s2s_auth === c_s2sAuth.CONST_S2S_AUTH_CHALLENGE) {
                if (v_opts.answer === 'none') return;
                let v_sig;
                if (v_opts.answer === 'garbage') {
                    v_sig = crypto.randomBytes(32).toString('base64');
                } else if (v_msg.method === c_s2sAuth.CONST_S2S_AUTH_METHOD_HMAC) {
                    v_sig = crypto.createHmac('sha256', v_opts.secret).update(String(v_msg.nonce)).digest('base64');
                } else {
                    v_sig = crypto.sign(null, Buffer.from(v_msg.nonce), v_opts.privateKey).toString('base64');
                }
                v_ws.send(JSON.stringify({ s2s_auth: c_s2sAuth.CONST_S2S_AUTH_RESPONSE, sig: v_sig, id: v_opts.id }));
                return;
            }
            if (v_msg.type === 'auth_success') { fn_authResolve(true); return; }
            if (v_msg.type === 'error') { v_client.m_errors.push(v_msg.error); return; }
            if (v_msg.rid !== undefined && v_client.m_pending.has(v_msg.rid)) {
                const v_res = v_client.m_pending.get(v_msg.rid);
                v_client.m_pending.delete(v_msg.rid);
                v_res(v_msg);
                return;
            }
            v_client.m_pushes.push(v_msg);
        });

        v_client.request = function (p_mt, p_ms) {
            const v_rid = ++v_client.m_rid;
            return new Promise(function (r) {
                if (v_ws.readyState !== WebSocket.OPEN) return r(null);
                v_client.m_pending.set(v_rid, r);
                v_ws.send(JSON.stringify({ mt: p_mt, ms: p_ms || {}, rid: v_rid }));
            });
        };
        v_client.close = function () {
            v_ws.close();
            return v_client.m_closed;
        };

        v_ws.once('open', function () { resolve(v_client); });
        v_ws.once('error', reject);
    });
}


async function fn_connectAuthed(p_port, p_opts) {
    const v_client = await fn_connect(p_port, p_opts);
    const v_ok = await v_client.m_authed;
    if (!v_ok) throw new Error('client ' + (p_opts && p_opts.id) + ' failed to authenticate');
    return v_client;
}


function fn_udpClient() {
    return new Promise(function (resolve) {
        const v_sock = dgram.createSocket('udp4');
        v_sock.m_inbox = [];
        v_sock.on('message', function (p_buf) { v_sock.m_inbox.push(p_buf.toString()); });
        v_sock.bind(0, CONST_HOST, function () { resolve(v_sock); });
    });
}


function fn_udpSend(p_sock, p_port, p_text) {
    return new Promise(function (resolve) {
        p_sock.send(Buffer.from(p_text), p_port, CONST_HOST, function () { resolve(); });
    });
}


module.exports = {
    CONST_HOST,
    CONST_SECRET,
    fn_fakeClock,
    fn_sleep,
    fn_waitFor,
    fn_startRelay,
    fn_connect,
    fn_connectAuthed,
    fn_udpClient,
    fn_udpSend
};

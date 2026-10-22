'use strict';

/**
 * Unit-side (socket1) token: cap ['tk'] -> tk in the open reply; "DEU1" +
 * 16 token bytes hellos pin socket1; require_unit_token refuses tokenless units.
 */

const test = require('node:test');
const assert = require('node:assert');
const dgram = require('dgram');

const h = require('./control_helpers.js');


function fn_udpOn(p_address) {
    return new Promise(function (resolve) {
        const v_sock = dgram.createSocket('udp4');
        v_sock.m_inbox = [];
        v_sock.on('message', function (p_buf) { v_sock.m_inbox.push(p_buf.toString('latin1')); });
        v_sock.bind(0, p_address, function () { resolve(v_sock); });
    });
}


function fn_send(p_sock, p_port, p_data) {
    return new Promise(function (resolve) {
        p_sock.send(Buffer.isBuffer(p_data) ? p_data : Buffer.from(p_data), p_port, h.CONST_HOST, function () { resolve(); });
    });
}


function fn_hello(p_tk) {
    return Buffer.concat([Buffer.from('DEU1', 'ascii'), Buffer.from(p_tk, 'base64url')]);
}


/**
 * Relay + owner X + a tk pair; the GCS (127.0.0.1) has pinned socket2 first.
 */
async function fn_setup(p_overrides) {
    const v_relay = await h.fn_startRelay(Object.assign({ gcs_peer_policy: 'tofu' }, p_overrides || {}));
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    const v_open = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 }, cap: ['tk'] });
    assert.strictEqual(v_open.success, true);
    const v_socks = [];
    const v_env = {
        m_relay: v_relay,
        m_x: v_x,
        m_ms: v_open.ms,
        udp: async function (p_address) {
            const v_sock = await fn_udpOn(p_address);
            v_socks.push(v_sock);
            return v_sock;
        },
        rejected: function () { return v_relay.m_pairs.stats().rejected; },
        row: function () { return v_relay.m_pairs.list()[0]; },
        stop: async function () {
            v_socks.forEach(function (s) { s.close(); });
            await v_x.close();
            await v_relay.stop();
        }
    };
    v_env.m_gcs = await v_env.udp('127.0.0.1');
    await fn_send(v_env.m_gcs, v_open.ms.socket2.port, 'gcs-hello');
    assert.ok(await h.fn_waitFor(function () { return v_env.row().socket2.peer !== null; }));
    return v_env;
}


/**
 * unit -> GCS: true if p_text reached the GCS.
 */
async function fn_reachesGcs(p_env, p_unit, p_text) {
    await fn_send(p_unit, p_env.m_ms.socket1.port, p_text);
    return h.fn_waitFor(function () { return p_env.m_gcs.m_inbox.includes(p_text); }, 300);
}


test('open with cap tk returns a 22-char base64url token; without cap there is none', async function () {
    const v_relay = await h.fn_startRelay();
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    try {
        const v_tk = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 }, cap: ['tk'] });
        assert.match(v_tk.ms.tk, /^[A-Za-z0-9_-]{22}$/);
        assert.strictEqual(Buffer.from(v_tk.ms.tk, 'base64url').length, 16);

        // the same pair keeps its token on a re-open
        const v_again = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 }, cap: ['tk'] });
        assert.strictEqual(v_again.ms.tk, v_tk.ms.tk);

        const v_plain = await v_x.request('open', { account: 'A', unit: 'u2', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_plain.success, true);
        assert.strictEqual('tk' in v_plain.ms, false);
        assert.deepStrictEqual(v_relay.m_pairs.list().find(function (r) { return r.unit === 'u2'; }).pinned.unit, { mode: 'open' });

        // a tokenless pair gets a token once its unit advertises cap tk
        const v_upgraded = await v_x.request('open', { account: 'A', unit: 'u2', req: { p1: 0, p2: 0 }, cap: ['tk'] });
        assert.match(v_upgraded.ms.tk, /^[A-Za-z0-9_-]{22}$/);
        assert.strictEqual(v_upgraded.ms.pair_id, v_plain.ms.pair_id);
    } finally {
        await v_x.close();
        await v_relay.stop();
    }
});


test('nothing from socket1 is forwarded before a hello; afterwards only the pinned source is', async function () {
    const v_env = await fn_setup();
    try {
        const v_drone = await v_env.udp('127.0.0.1');
        const v_evil = await v_env.udp('127.0.0.2');

        assert.strictEqual(await fn_reachesGcs(v_env, v_drone, 'early-telemetry'), false);
        assert.strictEqual(v_env.rejected().unit_unpinned, 1);

        await fn_send(v_drone, v_env.m_ms.socket1.port, fn_hello(v_env.m_ms.tk));
        assert.ok(await h.fn_waitFor(function () { return v_env.row().pinned.unit.ip === '127.0.0.1'; }));
        assert.deepStrictEqual(v_env.row().pinned.unit, { mode: 'token', ip: '127.0.0.1', port: v_drone.address().port });
        await h.fn_sleep(50);
        assert.ok(!v_env.m_gcs.m_inbox.some(function (m) { return m.startsWith('DEU1'); }), 'hello is never forwarded');

        assert.strictEqual(await fn_reachesGcs(v_env, v_drone, 'telemetry'), true);
        assert.strictEqual(await fn_reachesGcs(v_env, v_evil, 'forged'), false);
        assert.strictEqual(v_env.rejected().unit_unpinned, 2);

        // GCS -> drone goes to the pinned source; the forger did not hijack it
        await fn_send(v_env.m_gcs, v_env.m_ms.socket2.port, 'command');
        assert.ok(await h.fn_waitFor(function () { return v_drone.m_inbox.includes('command'); }));
        assert.ok(!v_evil.m_inbox.includes('command'));
    } finally {
        await v_env.stop();
    }
});


test('a hello with a wrong token is dropped and does not re-pin; a valid hello from a new port re-pins', async function () {
    const v_env = await fn_setup();
    try {
        const v_drone = await v_env.udp('127.0.0.1');
        await fn_send(v_drone, v_env.m_ms.socket1.port, fn_hello(v_env.m_ms.tk));
        assert.ok(await h.fn_waitFor(function () { return v_env.row().pinned.unit.ip !== undefined; }));

        const v_evil = await v_env.udp('127.0.0.2');
        const v_wrong = Buffer.from(v_env.m_ms.tk, 'base64url');
        v_wrong[0] ^= 0xff;
        await fn_send(v_evil, v_env.m_ms.socket1.port, Buffer.concat([Buffer.from('DEU1'), v_wrong]));
        await fn_send(v_evil, v_env.m_ms.socket1.port, Buffer.from('DEU1short'));
        assert.ok(await h.fn_waitFor(function () { return v_env.rejected().unit_bad_hello === 2; }));
        assert.strictEqual(v_env.row().pinned.unit.ip, '127.0.0.1');
        assert.strictEqual(await fn_reachesGcs(v_env, v_evil, 'after-bad-hello'), false);
        assert.strictEqual(await fn_reachesGcs(v_env, v_drone, 'still-pinned'), true);

        // NAT rebinding: same drone, new source port
        const v_rebound = await v_env.udp('127.0.0.1');
        await fn_send(v_rebound, v_env.m_ms.socket1.port, fn_hello(v_env.m_ms.tk));
        assert.ok(await h.fn_waitFor(function () { return v_env.row().pinned.unit.port === v_rebound.address().port; }));
        assert.strictEqual(await fn_reachesGcs(v_env, v_rebound, 'from-new-port'), true);
        assert.strictEqual(await fn_reachesGcs(v_env, v_drone, 'from-old-port'), false);
        await fn_send(v_env.m_gcs, v_env.m_ms.socket2.port, 'cmd-after-rebind');
        assert.ok(await h.fn_waitFor(function () { return v_rebound.m_inbox.includes('cmd-after-rebind'); }));
    } finally {
        await v_env.stop();
    }
});


test('peer_reset side unit (owner only) unpins socket1 until the next valid hello', async function () {
    const v_env = await fn_setup();
    const v_y = await h.fn_connectAuthed(v_env.m_relay.m_port, { id: 'Y' });
    try {
        const v_drone = await v_env.udp('127.0.0.1');
        await fn_send(v_drone, v_env.m_ms.socket1.port, fn_hello(v_env.m_ms.tk));
        assert.ok(await h.fn_waitFor(function () { return v_env.row().pinned.unit.ip !== undefined; }));

        assert.strictEqual((await v_y.request('peer_reset', { account: 'A', unit: 'u1', side: 'unit' })).error, 'not_owner');
        const v_reset = await v_env.m_x.request('peer_reset', { account: 'A', unit: 'u1', side: 'unit' });
        assert.deepStrictEqual(v_reset.ms, { applied: true });
        assert.deepStrictEqual(v_env.row().pinned.unit, { mode: 'token' });
        assert.strictEqual(await fn_reachesGcs(v_env, v_drone, 'after-reset'), false);

        await fn_send(v_drone, v_env.m_ms.socket1.port, fn_hello(v_env.m_ms.tk));
        assert.ok(await h.fn_waitFor(function () { return v_env.row().pinned.unit.ip !== undefined; }));
        assert.strictEqual(await fn_reachesGcs(v_env, v_drone, 'after-hello'), true);
    } finally {
        await v_y.close();
        await v_env.stop();
    }
});


test('require_unit_token: a request without cap tk is refused with token_required', async function () {
    const v_relay = await h.fn_startRelay({ require_unit_token: true });
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    try {
        const v_old = await v_x.request('open', { account: 'A', unit: 'old_drone', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_old.success, false);
        assert.strictEqual(v_old.error, 'token_required');
        assert.strictEqual(v_old.ms.en, false);
        assert.strictEqual(v_relay.m_pairs.stats().pairs, 0);
        assert.strictEqual(v_relay.m_pairs.stats().rejected.token_required, 1);

        const v_new = await v_x.request('open', { account: 'A', unit: 'new_drone', req: { p1: 0, p2: 0 }, cap: ['tk'] });
        assert.strictEqual(v_new.success, true);
        assert.match(v_new.ms.tk, /^[A-Za-z0-9_-]{22}$/);
    } finally {
        await v_x.close();
        await v_relay.stop();
    }
});


test('without a token socket1 keeps last-sender behaviour', async function () {
    const v_relay = await h.fn_startRelay({ gcs_peer_policy: 'open' });
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    const v_socks = [];
    try {
        const v_open = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        const v_gcs = await fn_udpOn('127.0.0.1');
        const v_a = await fn_udpOn('127.0.0.1');
        const v_b = await fn_udpOn('127.0.0.2');
        v_socks.push(v_gcs, v_a, v_b);
        await fn_send(v_gcs, v_open.ms.socket2.port, 'gcs-hello');
        await h.fn_waitFor(function () { return v_relay.m_pairs.list()[0].socket2.peer !== null; });
        await fn_send(v_a, v_open.ms.socket1.port, 'from-a');
        await fn_send(v_b, v_open.ms.socket1.port, 'from-b');
        assert.ok(await h.fn_waitFor(function () { return v_gcs.m_inbox.includes('from-a') && v_gcs.m_inbox.includes('from-b'); }));
        assert.strictEqual(v_relay.m_pairs.stats().rejected.unit_unpinned, 0);
    } finally {
        v_socks.forEach(function (s) { s.close(); });
        await v_x.close();
        await v_relay.stop();
    }
});

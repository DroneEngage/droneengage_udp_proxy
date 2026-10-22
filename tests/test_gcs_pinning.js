'use strict';

/**
 * GCS-side (socket2) peer pinning: gcs_peer_policy open | tofu | allowlist |
 * allowlist_then_tofu, peer_allow / peer_reset (owner only), pinned{} in list.
 * Uses a second loopback address (127.0.0.2) as the "other" source.
 */

const test = require('node:test');
const assert = require('node:assert');
const dgram = require('dgram');

const h = require('./control_helpers.js');


function fn_udpOn(p_address) {
    return new Promise(function (resolve) {
        const v_sock = dgram.createSocket('udp4');
        v_sock.m_inbox = [];
        v_sock.on('message', function (p_buf) { v_sock.m_inbox.push(p_buf.toString()); });
        v_sock.bind(0, p_address, function () { resolve(v_sock); });
    });
}


function fn_send(p_sock, p_port, p_text) {
    return new Promise(function (resolve) {
        p_sock.send(Buffer.from(p_text), p_port, h.CONST_HOST, function () { resolve(); });
    });
}


/**
 * Relay + owner X + one pair; drone on 127.0.0.1 has sent once so socket1's
 * peer is known.
 */
async function fn_setup(p_policy, p_openExtra) {
    const v_relay = await h.fn_startRelay({ gcs_peer_policy: p_policy });
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    const v_open = await v_x.request('open', Object.assign({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } }, p_openExtra || {}));
    assert.strictEqual(v_open.success, true);
    const v_drone = await fn_udpOn('127.0.0.1');
    await fn_send(v_drone, v_open.ms.socket1.port, 'drone-hello');
    assert.ok(await h.fn_waitFor(function () { return v_relay.m_pairs.list()[0].socket1.peer !== null; }));
    const v_socks = [v_drone];
    return {
        m_relay: v_relay,
        m_x: v_x,
        m_ms: v_open.ms,
        m_drone: v_drone,
        gcs: async function (p_address) {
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
}


/**
 * GCS -> drone: true if p_text reached the drone.
 */
async function fn_reachesDrone(p_env, p_gcs, p_text) {
    await fn_send(p_gcs, p_env.m_ms.socket2.port, p_text);
    return h.fn_waitFor(function () { return p_env.m_drone.m_inbox.includes(p_text); }, 300);
}


/**
 * drone -> GCS: which of p_gcsList received p_text.
 */
async function fn_telemetryTo(p_env, p_gcsList, p_text) {
    await fn_send(p_env.m_drone, p_env.m_ms.socket1.port, p_text);
    await h.fn_waitFor(function () { return p_gcsList.some(function (g) { return g.m_inbox.includes(p_text); }); }, 300);
    await h.fn_sleep(30);
    return p_gcsList.map(function (g) { return g.m_inbox.includes(p_text); });
}


test('allowlist: a non-allowlisted source never reaches the drone and cannot steal telemetry', async function () {
    const v_env = await fn_setup('allowlist', { gcs_ips: ['127.0.0.1'] });
    try {
        const v_good = await v_env.gcs('127.0.0.1');
        const v_evil = await v_env.gcs('127.0.0.2');

        assert.strictEqual(await fn_reachesDrone(v_env, v_good, 'good-1'), true);
        assert.strictEqual(await fn_reachesDrone(v_env, v_evil, 'ARM'), false);
        assert.strictEqual(await fn_reachesDrone(v_env, v_evil, 'SET_MODE'), false);
        assert.strictEqual(v_env.rejected().gcs_not_allowed, 2);
        // the attacker did not become socket2's peer
        assert.deepStrictEqual(await fn_telemetryTo(v_env, [v_good, v_evil], 'hb-1'), [true, false]);

        assert.deepStrictEqual(v_env.row().pinned, {
            gcs: { policy: 'allowlist', mode: 'allowlist', allowlist: ['127.0.0.1'], ip: '127.0.0.1' },
            unit: { mode: 'open' }
        });
    } finally {
        await v_env.stop();
    }
});


test('allowlist: peer_allow (owner only) admits a new IP', async function () {
    const v_env = await fn_setup('allowlist', { gcs_ips: ['127.0.0.1'] });
    const v_y = await h.fn_connectAuthed(v_env.m_relay.m_port, { id: 'Y' });
    try {
        const v_second = await v_env.gcs('127.0.0.2');
        assert.strictEqual(await fn_reachesDrone(v_env, v_second, 'before-allow'), false);

        const v_denied = await v_y.request('peer_allow', { account: 'A', unit: 'u1', ips: ['127.0.0.2'] });
        assert.strictEqual(v_denied.success, false);
        assert.strictEqual(v_denied.error, 'not_owner');
        assert.strictEqual(await fn_reachesDrone(v_env, v_second, 'after-denied'), false);

        const v_ok = await v_env.m_x.request('peer_allow', { account: 'A', unit: 'u1', ips: ['127.0.0.2', 'not-an-ip'] });
        assert.deepStrictEqual(v_ok.ms, { applied: true });
        assert.strictEqual(await fn_reachesDrone(v_env, v_second, 'after-allow'), true);
        assert.deepStrictEqual(v_env.row().pinned.gcs.allowlist, ['127.0.0.1', '127.0.0.2']);

        assert.strictEqual((await v_env.m_x.request('peer_allow', { account: 'A', unit: 'u1' })).error, 'bad_request');
        assert.strictEqual((await v_y.request('peer_reset', { account: 'A', unit: 'u1', side: 'gcs' })).error, 'not_owner');
    } finally {
        await v_y.close();
        await v_env.stop();
    }
});


test('tofu: first sender pins; others dropped until peer_reset, then the next source pins', async function () {
    const v_env = await fn_setup('tofu');
    try {
        const v_first = await v_env.gcs('127.0.0.1');
        const v_second = await v_env.gcs('127.0.0.2');
        const v_samehost = await v_env.gcs('127.0.0.1');   // same IP, other port

        assert.strictEqual(await fn_reachesDrone(v_env, v_first, 'first'), true);
        assert.strictEqual(await fn_reachesDrone(v_env, v_second, 'second'), false);
        assert.strictEqual(await fn_reachesDrone(v_env, v_samehost, 'samehost'), false);
        assert.strictEqual(v_env.rejected().gcs_unpinned, 2);
        assert.deepStrictEqual(await fn_telemetryTo(v_env, [v_first, v_second], 'hb-1'), [true, false]);
        assert.deepStrictEqual(v_env.row().pinned.gcs, { policy: 'tofu', mode: 'tofu', ip: '127.0.0.1', port: v_first.address().port });

        const v_reset = await v_env.m_x.request('peer_reset', { account: 'A', unit: 'u1', side: 'gcs' });
        assert.deepStrictEqual(v_reset.ms, { applied: true });
        assert.strictEqual(v_env.row().pinned.gcs.ip, undefined);

        assert.strictEqual(await fn_reachesDrone(v_env, v_second, 'second-after-reset'), true);
        assert.strictEqual(await fn_reachesDrone(v_env, v_first, 'first-after-reset'), false);
        assert.deepStrictEqual(await fn_telemetryTo(v_env, [v_first, v_second], 'hb-2'), [false, true]);
        assert.strictEqual(v_env.row().pinned.gcs.ip, '127.0.0.2');

        assert.strictEqual((await v_env.m_x.request('peer_reset', { account: 'A', unit: 'u1', side: 'x' })).error, 'bad_request');
    } finally {
        await v_env.stop();
    }
});


test('allowlist_then_tofu: TOFU while the allowlist is empty, allowlist once IPs are added', async function () {
    const v_env = await fn_setup('allowlist_then_tofu');
    try {
        const v_first = await v_env.gcs('127.0.0.1');
        const v_second = await v_env.gcs('127.0.0.2');
        assert.strictEqual(v_env.row().pinned.gcs.mode, 'tofu');
        assert.strictEqual(await fn_reachesDrone(v_env, v_first, 'first'), true);
        assert.strictEqual(await fn_reachesDrone(v_env, v_second, 'second'), false);
        assert.strictEqual(v_env.rejected().gcs_unpinned, 1);

        await v_env.m_x.request('peer_allow', { account: 'A', unit: 'u1', ips: ['127.0.0.2'] });
        assert.strictEqual(v_env.row().pinned.gcs.mode, 'allowlist');
        assert.strictEqual(await fn_reachesDrone(v_env, v_second, 'second-allowed'), true);
        assert.strictEqual(await fn_reachesDrone(v_env, v_first, 'first-now-blocked'), false);
        assert.strictEqual(v_env.rejected().gcs_not_allowed, 1);
    } finally {
        await v_env.stop();
    }
});


test('a re-open with gcs_ips adds them to the existing pair\'s allowlist', async function () {
    const v_env = await fn_setup('allowlist', { gcs_ips: ['127.0.0.1'] });
    try {
        const v_again = await v_env.m_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 }, gcs_ips: ['127.0.0.2'] });
        assert.strictEqual(v_again.ms.pair_id, v_env.m_ms.pair_id);
        assert.deepStrictEqual(v_env.row().pinned.gcs.allowlist, ['127.0.0.1', '127.0.0.2']);
    } finally {
        await v_env.stop();
    }
});


test('open: last-sender behaviour identical to the built-in proxy', async function () {
    const v_env = await fn_setup('open');
    try {
        const v_a = await v_env.gcs('127.0.0.1');
        const v_b = await v_env.gcs('127.0.0.2');

        // every source reaches the drone ...
        assert.strictEqual(await fn_reachesDrone(v_env, v_a, 'from-a'), true);
        assert.strictEqual(await fn_reachesDrone(v_env, v_b, 'from-b'), true);
        // ... and the last one to send receives the telemetry
        assert.deepStrictEqual(await fn_telemetryTo(v_env, [v_a, v_b], 'hb-b'), [false, true]);
        assert.strictEqual(await fn_reachesDrone(v_env, v_a, 'from-a-again'), true);
        assert.deepStrictEqual(await fn_telemetryTo(v_env, [v_a, v_b], 'hb-a'), [true, false]);

        // socket1 is last-sender too: a new drone source takes over the uplink
        const v_drone2 = await v_env.gcs('127.0.0.2');
        await fn_send(v_drone2, v_env.m_ms.socket1.port, 'drone2-hello');
        await h.fn_waitFor(function () { return v_a.m_inbox.includes('drone2-hello'); });
        assert.strictEqual(await fn_reachesDrone(v_env, v_a, 'cmd-x'), false, 'old drone no longer receives');
        assert.ok(await h.fn_waitFor(function () { return v_drone2.m_inbox.includes('cmd-x'); }));

        assert.deepStrictEqual(v_env.row().pinned, { gcs: { policy: 'open', mode: 'open' }, unit: { mode: 'open' } });
        assert.strictEqual(v_env.rejected().gcs_not_allowed + v_env.rejected().gcs_unpinned, 0);
    } finally {
        await v_env.stop();
    }
});

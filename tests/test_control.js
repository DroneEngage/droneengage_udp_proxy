'use strict';

const test = require('node:test');
const assert = require('node:assert');

const h = require('./control_helpers.js');


/**
 * drone <-> socket1, gcs <-> socket2; both peers learned, one round trip done.
 */
async function fn_wireUdp(p_relay, p_ms) {
    const v_drone = await h.fn_udpClient();
    const v_gcs = await h.fn_udpClient();
    await h.fn_udpSend(v_gcs, p_ms.socket2.port, 'gcs-hello');
    await h.fn_waitFor(function () {
        const v_row = p_relay.m_pairs.list().find(function (r) { return r.pair_id === p_ms.pair_id; });
        return v_row !== undefined && v_row.socket2.peer !== null;
    });
    await h.fn_udpSend(v_drone, p_ms.socket1.port, 'drone-hello');
    assert.ok(await h.fn_waitFor(function () { return v_gcs.m_inbox.includes('drone-hello'); }));
    return { m_drone: v_drone, m_gcs: v_gcs };
}


async function fn_assertForwards(p_udp, p_ms, p_tag) {
    await h.fn_udpSend(p_udp.m_drone, p_ms.socket1.port, 'up-' + p_tag);
    await h.fn_udpSend(p_udp.m_gcs, p_ms.socket2.port, 'down-' + p_tag);
    assert.ok(await h.fn_waitFor(function () {
        return p_udp.m_gcs.m_inbox.includes('up-' + p_tag) && p_udp.m_drone.m_inbox.includes('down-' + p_tag);
    }), 'pair forwards both ways (' + p_tag + ')');
}


function fn_closeUdp(p_udp) {
    p_udp.m_drone.close();
    p_udp.m_gcs.close();
}


test('open reply carries relay sockets, relay_id and pair_id', async function () {
    const v_relay = await h.fn_startRelay();
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    try {
        const v_rep = await v_x.request('open', { account: 'A', group: 'g', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_rep.success, true);
        assert.strictEqual(v_rep.mt, 'open');
        assert.strictEqual(v_rep.ms.en, true);
        assert.strictEqual(v_rep.ms.relay_id, 'DE_UdpRelay_test');
        assert.strictEqual(v_rep.ms.socket1.address, h.CONST_HOST);
        assert.ok(v_rep.ms.pair_id);
        assert.strictEqual(v_relay.m_pairs.list()[0].owner, 'X');

        const v_bad = await v_x.request('open', { unit: 'u1' });
        assert.strictEqual(v_bad.success, false);
        assert.strictEqual(v_bad.error, 'bad_request');

        const v_unknown = await v_x.request('frobnicate', {});
        assert.strictEqual(v_unknown.error, 'unknown_mt');
    } finally {
        await v_x.close();
        await v_relay.stop();
    }
});


test('only the owner may close / unit_offline / unit_online; list and block work for any peer', async function () {
    const v_relay = await h.fn_startRelay();
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    const v_y = await h.fn_connectAuthed(v_relay.m_port, { id: 'Y' });
    try {
        const v_open = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_open.success, true);

        for (const v_mt of ['close', 'unit_offline', 'unit_online']) {
            const v_rep = await v_y.request(v_mt, { account: 'A', unit: 'u1' });
            assert.strictEqual(v_rep.success, false, v_mt);
            assert.strictEqual(v_rep.error, 'not_owner', v_mt);
        }
        // Y can't take over a unit X still holds online
        const v_steal = await v_y.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_steal.error, 'not_owner');
        assert.strictEqual(v_relay.m_pairs.stats().pairs, 1);

        const v_list = await v_y.request('list', {});
        assert.strictEqual(v_list.success, true);
        assert.strictEqual(v_list.ms.pairs.length, 1);
        assert.strictEqual(v_list.ms.pairs[0].owner, 'X');
        assert.strictEqual(v_list.ms.pairs[0].socket1.port, v_open.ms.socket1.port);

        const v_block = await v_y.request('block', { account: 'A', unit: 'u1', blocked: true });
        assert.deepStrictEqual(v_block.ms, { applied: true });
        assert.strictEqual(v_relay.m_pairs.list()[0].blocked, true);

        const v_stats = await v_y.request('stats', {});
        assert.strictEqual(v_stats.ms.pairs, 1);
        assert.strictEqual(v_stats.ms.relay_id, 'DE_UdpRelay_test');

        assert.strictEqual((await v_x.request('unit_offline', { account: 'A', unit: 'u1' })).success, true);
        assert.strictEqual(v_relay.m_pairs.list()[0].online, false);
        assert.strictEqual((await v_x.request('unit_online', { account: 'A', unit: 'u1' })).success, true);
        assert.strictEqual(v_relay.m_pairs.list()[0].online, true);

        const v_close = await v_x.request('close', { account: 'A', unit: 'u1' });
        assert.strictEqual(v_close.success, true);
        assert.deepStrictEqual(v_close.ms, { en: false });
        assert.strictEqual(v_relay.m_pairs.stats().pairs, 0);
        // the admin close is pushed to every peer with its owner
        assert.ok(await h.fn_waitFor(function () { return v_y.m_pushes.length === 1; }));
        assert.deepStrictEqual(v_y.m_pushes[0].ms, { account: 'A', unit: 'u1', owner: 'X', reason: 'admin_close' });
        assert.strictEqual(v_y.m_pushes[0].rid, undefined);

        // closing an unknown pair is idempotent; offline of an unknown pair is an error
        assert.strictEqual((await v_x.request('close', { account: 'A', unit: 'u1' })).success, true);
        assert.strictEqual((await v_x.request('unit_offline', { account: 'A', unit: 'u1' })).error, 'not_found');
    } finally {
        await v_x.close();
        await v_y.close();
        await v_relay.stop();
    }
});


test('owner lost: pair keeps forwarding for owner_grace_s, then closes with owner_lost', async function () {
    const v_clock = h.fn_fakeClock();
    const v_relay = await h.fn_startRelay({}, { now: v_clock.now });
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    const v_y = await h.fn_connectAuthed(v_relay.m_port, { id: 'Y' });
    let v_udp = null;
    try {
        const v_open = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        v_udp = await fn_wireUdp(v_relay, v_open.ms);

        await v_x.close();
        assert.ok(await h.fn_waitFor(function () { return v_relay.m_pairs.isOwnerLost('X'); }));

        // 60 s and 120 s after the loss: still inside the grace, still forwarding
        v_clock.advance(60 * 1000);
        await v_relay.m_pairs.reap();
        v_clock.advance(60 * 1000);
        await v_relay.m_pairs.reap();
        assert.strictEqual(v_relay.m_pairs.stats().pairs, 1);
        await fn_assertForwards(v_udp, v_open.ms, 'grace');
        assert.strictEqual(v_y.m_pushes.length, 0);

        // past the grace: closed, pushed with reason owner_lost
        v_clock.advance(1000);
        await v_relay.m_pairs.reap();
        assert.strictEqual(v_relay.m_pairs.stats().pairs, 0);
        assert.ok(await h.fn_waitFor(function () { return v_y.m_pushes.length === 1; }));
        assert.strictEqual(v_y.m_pushes[0].mt, 'closed');
        assert.deepStrictEqual(v_y.m_pushes[0].ms, { account: 'A', unit: 'u1', owner: 'X', reason: 'owner_lost' });
    } finally {
        if (v_udp) fn_closeUdp(v_udp);
        await v_y.close();
        await v_relay.stop();
    }
});


test('owner reconnects inside the grace and syncs: listed unit kept on same ports, unlisted marked offline', async function () {
    const v_clock = h.fn_fakeClock();
    const v_relay = await h.fn_startRelay({}, { now: v_clock.now });
    let v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    const v_closed = [];
    v_relay.m_pairs.on('closed', function (e) { v_closed.push(e); });
    let v_udp = null;
    try {
        const v_u1 = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        const v_u2 = await v_x.request('open', { account: 'A', unit: 'u2', req: { p1: 0, p2: 0 } });
        v_udp = await fn_wireUdp(v_relay, v_u1.ms);

        await v_x.close();
        assert.ok(await h.fn_waitFor(function () { return v_relay.m_pairs.isOwnerLost('X'); }));
        v_clock.advance(60 * 1000);
        await v_relay.m_pairs.reap();

        v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
        assert.strictEqual(v_relay.m_pairs.isOwnerLost('X'), false);
        const v_sync = await v_x.request('sync', { units: ['u1'] });
        assert.strictEqual(v_sync.success, true);
        assert.deepStrictEqual(v_sync.ms, { kept: [{ account: 'A', unit: 'u1' }], dropped: [{ account: 'A', unit: 'u2' }] });

        const fn_row = function (p_unit) {
            return v_relay.m_pairs.list().find(function (r) { return r.unit === p_unit; });
        };
        assert.strictEqual(fn_row('u1').socket1.port, v_u1.ms.socket1.port);
        assert.strictEqual(fn_row('u1').socket2.port, v_u1.ms.socket2.port);
        assert.strictEqual(fn_row('u1').online, true);
        assert.strictEqual(fn_row('u2').online, false);
        assert.strictEqual(fn_row('u2').socket1.port, v_u2.ms.socket1.port);

        // well past the old grace: nothing closes for owner_lost; u2 idles out, u1 stays
        for (let i = 0; i < 6; ++i) {
            v_clock.advance(60 * 1000);
            await v_relay.m_pairs.reap();
        }
        assert.deepStrictEqual(v_closed.map(function (e) { return e.unit + ':' + e.reason; }), ['u2:idle']);
        await fn_assertForwards(v_udp, v_u1.ms, 'after-sync');

        // the object form of sync works too
        const v_sync2 = await v_x.request('sync', { units: [{ account: 'A', unit: 'u1' }] });
        assert.deepStrictEqual(v_sync2.ms.kept, [{ account: 'A', unit: 'u1' }]);
        assert.strictEqual((await v_x.request('sync', {})).error, 'bad_request');
    } finally {
        if (v_udp) fn_closeUdp(v_udp);
        await v_x.close();
        await v_relay.stop();
    }
});


test('a new owner may take over a unit whose owner link is lost', async function () {
    const v_relay = await h.fn_startRelay();
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    const v_y = await h.fn_connectAuthed(v_relay.m_port, { id: 'Y' });
    try {
        const v_open = await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        await v_x.close();
        assert.ok(await h.fn_waitFor(function () { return v_relay.m_pairs.isOwnerLost('X'); }));
        const v_take = await v_y.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_take.success, true);
        assert.strictEqual(v_take.ms.pair_id, v_open.ms.pair_id);
        assert.strictEqual(v_relay.m_pairs.list()[0].owner, 'Y');
    } finally {
        await v_y.close();
        await v_relay.stop();
    }
});


test('open passes ms fields (cap) to the policy hook and returns hook reply fields', async function () {
    const v_seen = [];
    const v_relay = await h.fn_startRelay({}, {
        hookFactory: function (p_ctx, p_opts) {
            v_seen.push({ unit: p_ctx.unit, cap: p_opts.cap, gcs_ips: p_opts.gcs_ips });
            return {
                hook: function (p_side, p_rinfo) { p_ctx.setPeer(p_side, p_rinfo); return 'forward'; },
                reply: (Array.isArray(p_opts.cap) && p_opts.cap.includes('x')) ? { tk: 'hook-token' } : {}
            };
        }
    });
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    try {
        const v_rep = await v_x.request('open', {
            account: 'A', unit: 'u1', req: { p1: 0, p2: 0 }, cap: ['x'], gcs_ips: ['10.0.0.1']
        });
        assert.strictEqual(v_rep.success, true);
        assert.deepStrictEqual(v_seen, [{ unit: 'u1', cap: ['x'], gcs_ips: ['10.0.0.1'] }]);
        assert.strictEqual(v_rep.ms.tk, 'hook-token');

        const v_plain = await v_x.request('open', { account: 'A', unit: 'u2', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_plain.ms.tk, undefined);
    } finally {
        await v_x.close();
        await v_relay.stop();
    }
});


test('engine changed events are pushed to peers', async function () {
    const v_relay = await h.fn_startRelay();
    const v_x = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
    try {
        const v_ev = { account: 'A', unit: 'u1', owner: 'X', socket1: { address: h.CONST_HOST, port: 1 }, socket2: { address: h.CONST_HOST, port: 2 } };
        v_relay.m_pairs.emit('changed', v_ev);
        assert.ok(await h.fn_waitFor(function () { return v_x.m_pushes.length === 1; }));
        assert.strictEqual(v_x.m_pushes[0].mt, 'changed');
        assert.deepStrictEqual(v_x.m_pushes[0].ms, v_ev);
    } finally {
        await v_x.close();
        await v_relay.stop();
    }
});

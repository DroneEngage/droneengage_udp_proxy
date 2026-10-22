'use strict';

const test = require('node:test');
const assert = require('node:assert');
const dgram = require('dgram');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { RelayPairs, CONST_HOOK_DROP } = require('../src/relay_pairs.js');
const c_config = require('../src/js_config.js');
const { checkAndFixKernelBuffers } = require('../src/js_kernel_buffers.js');

const CONST_HOST = '127.0.0.1';

// each test gets its own block of ports so tests never collide
let g_nextBase = 42000 + Math.floor(Math.random() * 400) * 50;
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


function fn_makeEngine(p_overrides, p_deps) {
    const v_cfg = Object.assign({
        udp_bind_ip: CONST_HOST,
        public_host: CONST_HOST,
        udp_port_range: fn_portBlock(20),
        allow_fixed_port: true,
        udp_buffer_bytes: 0,
        idle_timeout_s: 300,
        reaper_interval_s: 60,
        max_pps_per_socket: 0,
        max_bps_per_socket: 0
    }, p_overrides || {});
    return new RelayPairs(v_cfg, p_deps || {});
}


function fn_client() {
    return new Promise(function (resolve) {
        const v_sock = dgram.createSocket('udp4');
        v_sock.m_inbox = [];
        v_sock.on('message', function (p_buf) { v_sock.m_inbox.push(p_buf.toString()); });
        v_sock.bind(0, CONST_HOST, function () { resolve(v_sock); });
    });
}


function fn_send(p_sock, p_port, p_text) {
    return new Promise(function (resolve) {
        p_sock.send(Buffer.from(p_text), p_port, CONST_HOST, function () { resolve(); });
    });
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


function fn_canBind(p_port) {
    return new Promise(function (resolve) {
        const v_sock = dgram.createSocket('udp4');
        v_sock.once('error', function () { v_sock.close(); resolve(false); });
        v_sock.bind({ address: CONST_HOST, port: p_port, exclusive: true }, function () {
            v_sock.close(function () { resolve(true); });
        });
    });
}


/**
 * Wires drone <-> socket1 and gcs <-> socket2 so both peers are learned.
 */
async function fn_learnPeers(p_engine, p_reply, p_drone, p_gcs) {
    await fn_send(p_gcs, p_reply.socket2.port, 'hello-from-gcs');
    await fn_waitFor(function () {
        const v_row = p_engine.list().find(function (r) { return r.pair_id === p_reply.pair_id; });
        return v_row !== undefined && v_row.socket2.peer !== null;
    });
    await fn_send(p_drone, p_reply.socket1.port, 'hello-from-drone');
    await fn_waitFor(function () { return p_gcs.m_inbox.includes('hello-from-drone'); });
}


function fn_closeAll(p_engine, p_socks) {
    p_engine.shutdown();
    p_socks.forEach(function (s) { try { s.close(); } catch (e) { /* ignore */ } });
}


// ----------------------------------------------------------------------
// pair engine
// ----------------------------------------------------------------------

test('same unit name under two accounts gets two different in-range pairs', async function () {
    const v_engine = fn_makeEngine();
    const [v_lo, v_hi] = v_engine.m_config.udp_port_range;
    const v_a = await v_engine.open({ account: 'A', unit: 'u1', owner: 'S1', req: { p1: 0, p2: 0 } });
    const v_b = await v_engine.open({ account: 'B', unit: 'u1', owner: 'S1', req: { p1: 0, p2: 0 } });
    try {
        assert.strictEqual(v_a.en, true);
        assert.strictEqual(v_b.en, true);
        assert.notStrictEqual(v_a.pair_id, v_b.pair_id);
        const v_ports = [v_a.socket1.port, v_a.socket2.port, v_b.socket1.port, v_b.socket2.port];
        assert.strictEqual(new Set(v_ports).size, 4);
        v_ports.forEach(function (p) { assert.ok(p >= v_lo && p <= v_hi, 'port ' + p + ' in range'); });
        assert.strictEqual(v_a.socket1.address, CONST_HOST);
        assert.strictEqual(v_engine.list().length, 2);
        assert.strictEqual(v_engine.list('A').length, 1);
        assert.strictEqual(v_engine.list('A')[0].owner, 'S1');
    } finally {
        fn_closeAll(v_engine, []);
    }
});


test('requested ports: out-of-range replaced, in-range honoured, reuse and re-port', async function () {
    const v_engine = fn_makeEngine();
    const [v_lo, v_hi] = v_engine.m_config.udp_port_range;
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', owner: 'S1', req: { p1: v_lo + 5, p2: 14550 } });
        assert.strictEqual(v_r.en, true);
        assert.strictEqual(v_r.socket1.port, v_lo + 5);
        assert.ok(v_r.socket2.port >= v_lo && v_r.socket2.port <= v_hi);

        // same request again (out-of-range p2 counts as "any"): same pair
        const v_again = await v_engine.open({ account: 'A', unit: 'u1', owner: 'S2', req: { p1: v_lo + 5, p2: 14550 } });
        assert.strictEqual(v_again.pair_id, v_r.pair_id);
        assert.strictEqual(v_again.socket2.port, v_r.socket2.port);
        assert.strictEqual(v_engine.list()[0].owner, 'S2');

        // different in-range port: pair replaced
        const v_moved = await v_engine.open({ account: 'A', unit: 'u1', owner: 'S2', req: { p1: v_lo + 7, p2: 0 } });
        assert.strictEqual(v_moved.en, true);
        assert.strictEqual(v_moved.socket1.port, v_lo + 7);
        assert.notStrictEqual(v_moved.pair_id, v_r.pair_id);
        assert.strictEqual(v_engine.stats().pairs, 1);
        assert.ok(await fn_canBind(v_lo + 5), 'old port released');
    } finally {
        fn_closeAll(v_engine, []);
    }
});


test('fixed ports are ignored when allow_fixed_port is off', async function () {
    const v_engine = fn_makeEngine({ allow_fixed_port: false });
    const [v_lo] = v_engine.m_config.udp_port_range;
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: v_lo + 9, p2: 0 } });
        assert.strictEqual(v_r.en, true);
        assert.notStrictEqual(v_r.socket1.port, v_lo + 9);
    } finally {
        fn_closeAll(v_engine, []);
    }
});


test('a port held by another process is skipped', async function () {
    const v_engine = fn_makeEngine({ udp_port_range: fn_portBlock(3) });
    const [v_lo] = v_engine.m_config.udp_port_range;
    const v_squatter = dgram.createSocket('udp4');
    await new Promise(function (r) { v_squatter.bind({ address: CONST_HOST, port: v_lo, exclusive: true }, r); });
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: v_lo, p2: 0 } });
        assert.strictEqual(v_r.en, true);
        assert.deepStrictEqual([v_r.socket1.port, v_r.socket2.port].sort(), [v_lo + 1, v_lo + 2]);
    } finally {
        fn_closeAll(v_engine, [v_squatter]);
    }
});


test('forwards socket1 -> socket2 peer and back', async function () {
    const v_engine = fn_makeEngine();
    const v_drone = await fn_client();
    const v_gcs = await fn_client();
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        await fn_learnPeers(v_engine, v_r, v_drone, v_gcs);
        assert.ok(v_gcs.m_inbox.includes('hello-from-drone'));

        await fn_send(v_gcs, v_r.socket2.port, 'cmd-from-gcs');
        assert.ok(await fn_waitFor(function () { return v_drone.m_inbox.includes('cmd-from-gcs'); }));

        const v_row = v_engine.list()[0];
        assert.ok(v_row.rx.pkts >= 3);
        assert.ok(v_row.tx.pkts >= 2);
        assert.strictEqual(v_row.socket1.peer.port, v_drone.address().port);
        assert.strictEqual(v_row.socket2.peer.port, v_gcs.address().port);
        // the first GCS datagram had no drone peer yet: dropped silently
        assert.strictEqual(v_engine.stats().rejected.no_peer, 1);
    } finally {
        fn_closeAll(v_engine, [v_drone, v_gcs]);
    }
});


test('exhausted range returns no_ports and leaks no socket', async function () {
    const v_engine = fn_makeEngine({ udp_port_range: fn_portBlock(3) });
    const [v_lo, v_hi] = v_engine.m_config.udp_port_range;
    try {
        const v_a = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_a.en, true);
        const v_b = await v_engine.open({ account: 'B', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.deepStrictEqual(v_b, { en: false, error: 'no_ports' });
        assert.strictEqual(v_engine.stats().pairs, 1);
        assert.strictEqual(v_engine.stats().ports_free, 1);
        // the one port socket1 of B grabbed must have been released
        const v_free = [v_lo, v_lo + 1, v_hi].filter(function (p) {
            return p !== v_a.socket1.port && p !== v_a.socket2.port;
        })[0];
        assert.ok(await fn_canBind(v_free), 'port ' + v_free + ' not leaked');
    } finally {
        fn_closeAll(v_engine, []);
    }
});


test('blocked pair drops both ways; recreate keeps ports and block', async function () {
    const v_engine = fn_makeEngine();
    const v_drone = await fn_client();
    const v_gcs = await fn_client();
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        await fn_learnPeers(v_engine, v_r, v_drone, v_gcs);
        assert.deepStrictEqual(v_engine.block('A', 'u1', true), { applied: true });
        assert.deepStrictEqual(v_engine.block('A', 'nope', true), { applied: false });

        await fn_send(v_drone, v_r.socket1.port, 'blocked-up');
        await fn_send(v_gcs, v_r.socket2.port, 'blocked-down');
        assert.ok(await fn_waitFor(function () { return v_engine.stats().rejected.blocked === 2; }));
        await fn_sleep(50);
        assert.ok(!v_gcs.m_inbox.includes('blocked-up'));
        assert.ok(!v_drone.m_inbox.includes('blocked-down'));

        const v_rec = await v_engine.recreate('A', 'u1');
        assert.deepStrictEqual(v_rec, { en: true, ready: true });
        const v_row = v_engine.list()[0];
        assert.strictEqual(v_row.socket1.port, v_r.socket1.port);
        assert.strictEqual(v_row.socket2.port, v_r.socket2.port);
        assert.strictEqual(v_row.blocked, true);
        assert.strictEqual(v_row.ready, true);

        await fn_send(v_gcs, v_r.socket2.port, 'blocked-down-2');
        await fn_send(v_drone, v_r.socket1.port, 'blocked-up-2');
        assert.ok(await fn_waitFor(function () { return v_engine.stats().rejected.blocked === 4; }));
        await fn_sleep(50);
        assert.ok(!v_gcs.m_inbox.includes('blocked-up-2'));
        assert.ok(!v_drone.m_inbox.includes('blocked-down-2'));

        // unblock: traffic flows again
        v_engine.block('A', 'u1', false);
        await fn_send(v_drone, v_r.socket1.port, 'free-up');
        assert.ok(await fn_waitFor(function () { return v_gcs.m_inbox.includes('free-up'); }));
    } finally {
        fn_closeAll(v_engine, [v_drone, v_gcs]);
    }
});


test('idle pair of an offline unit closes with reason idle; online one is kept', async function () {
    const v_clock = fn_fakeClock();
    const v_engine = fn_makeEngine({}, { now: v_clock.now });
    const v_closed = [];
    v_engine.on('closed', function (e) { v_closed.push(e); });
    try {
        await v_engine.open({ account: 'A', unit: 'off', owner: 'S1', req: { p1: 0, p2: 0 } });
        await v_engine.open({ account: 'A', unit: 'on', owner: 'S1', req: { p1: 0, p2: 0 } });
        v_engine.markOffline('A', 'off');

        // tick the reaper every interval up to just past idle_timeout_s
        for (let t = 60; t <= 300; t += 60) {
            v_clock.advance(60 * 1000);
            await v_engine.reap();
        }
        assert.strictEqual(v_closed.length, 0, 'not yet past idle_timeout_s');
        v_clock.advance(60 * 1000);
        await v_engine.reap();

        assert.deepStrictEqual(v_closed, [{ account: 'A', unit: 'off', owner: 'S1', reason: 'idle' }]);
        assert.deepStrictEqual(v_engine.list().map(function (r) { return r.unit; }), ['on']);
    } finally {
        fn_closeAll(v_engine, []);
    }
});


test('reaper gap above 3x interval recreates every pair', async function () {
    const v_clock = fn_fakeClock();
    const v_engine = fn_makeEngine({}, { now: v_clock.now });
    const v_recreated = [];
    v_engine.on('recreated', function (e) { v_recreated.push(e); });
    try {
        const v_a = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        await v_engine.open({ account: 'B', unit: 'u2', req: { p1: 0, p2: 0 } });

        // a normal tick does nothing
        v_clock.advance(60 * 1000);
        await v_engine.reap();
        assert.strictEqual(v_recreated.length, 0);

        // host suspended for 4 intervals
        v_clock.advance(4 * 60 * 1000);
        await v_engine.reap();
        assert.strictEqual(v_recreated.length, 2);
        v_recreated.forEach(function (e) {
            assert.strictEqual(e.reason, 'suspend');
            assert.strictEqual(e.ready, true);
        });
        const v_row = v_engine.list('A')[0];
        assert.strictEqual(v_row.socket1.port, v_a.socket1.port);
        assert.strictEqual(v_row.ready, true);
    } finally {
        fn_closeAll(v_engine, []);
    }
});


test('not-ready pair whose port was taken closes with recreate_failed', async function () {
    const v_clock = fn_fakeClock();
    const v_engine = fn_makeEngine({}, { now: v_clock.now });
    const v_closed = [];
    v_engine.on('closed', function (e) { v_closed.push(e); });
    const v_squatter = dgram.createSocket('udp4');
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', owner: 'S1', req: { p1: 0, p2: 0 } });
        // simulate a socket dying underneath us and its port being stolen
        const v_pair = v_engine.m_pairs.values().next().value;
        v_pair.m_sides[0].fn_close();
        v_pair.m_ready = false;
        await new Promise(function (r) { v_squatter.bind({ address: CONST_HOST, port: v_r.socket1.port, exclusive: true }, r); });

        v_clock.advance(60 * 1000);
        await v_engine.reap();
        assert.deepStrictEqual(v_closed, [{ account: 'A', unit: 'u1', owner: 'S1', reason: 'recreate_failed' }]);
        assert.strictEqual(v_engine.stats().pairs, 0);
        assert.ok(await fn_canBind(v_r.socket2.port), 'socket2 port released');
    } finally {
        fn_closeAll(v_engine, [v_squatter]);
    }
});


test('rate limit drops above max_pps_per_socket and counts it', async function () {
    const v_clock = fn_fakeClock();
    const v_engine = fn_makeEngine({ max_pps_per_socket: 5 }, { now: v_clock.now });
    const v_drone = await fn_client();
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        for (let i = 0; i < 20; ++i) await fn_send(v_drone, v_r.socket1.port, 'pkt' + i);
        const fn_seen = function () {
            return v_engine.list()[0].socket1.rx.pkts + v_engine.stats().rejected.rate_limit;
        };
        assert.ok(await fn_waitFor(function () { return fn_seen() === 20; }), 'all 20 datagrams seen');
        assert.strictEqual(v_engine.list()[0].socket1.rx.pkts, 5);
        assert.strictEqual(v_engine.stats().rejected.rate_limit, 15);
        assert.strictEqual(v_engine.list()[0].socket1.dropped.rate_limit, 15);

        // next 1 s window lets traffic through again
        v_clock.advance(1000);
        await fn_send(v_drone, v_r.socket1.port, 'later');
        assert.ok(await fn_waitFor(function () { return v_engine.list()[0].socket1.rx.pkts === 6; }));
    } finally {
        fn_closeAll(v_engine, [v_drone]);
    }
});


test('rate limit on bytes per second', async function () {
    const v_clock = fn_fakeClock();
    const v_engine = fn_makeEngine({ max_bps_per_socket: 100 }, { now: v_clock.now });
    const v_drone = await fn_client();
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        for (let i = 0; i < 5; ++i) await fn_send(v_drone, v_r.socket1.port, 'x'.repeat(40));
        assert.ok(await fn_waitFor(function () {
            return v_engine.list()[0].socket1.rx.pkts + v_engine.stats().rejected.rate_limit === 5;
        }));
        assert.strictEqual(v_engine.list()[0].socket1.rx.pkts, 2);
        assert.strictEqual(v_engine.stats().rejected.rate_limit, 3);
    } finally {
        fn_closeAll(v_engine, [v_drone]);
    }
});


test('policy hook can drop and add fields to the open reply', async function () {
    const v_seen = [];
    const v_engine = fn_makeEngine({}, {
        hookFactory: function (p_ctx, p_opts) {
            return {
                hook: function (p_side, p_rinfo, p_buf) {
                    v_seen.push([p_side, p_buf.toString()]);
                    if (p_buf.toString() === 'evil') return CONST_HOOK_DROP;
                    p_ctx.setPeer(p_side, p_rinfo);
                    return 'forward';
                },
                reply: { cap: p_opts.cap, policy: 'test' }
            };
        }
    });
    const v_drone = await fn_client();
    const v_gcs = await fn_client();
    try {
        const v_r = await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 }, opts: { cap: 7 } });
        assert.strictEqual(v_r.en, true);
        assert.strictEqual(v_r.cap, 7);
        assert.strictEqual(v_r.policy, 'test');
        await fn_learnPeers(v_engine, v_r, v_drone, v_gcs);
        await fn_send(v_drone, v_r.socket1.port, 'evil');
        assert.ok(await fn_waitFor(function () { return v_engine.stats().rejected.policy === 1; }));
        assert.ok(!v_gcs.m_inbox.includes('evil'));
        assert.deepStrictEqual(v_seen[0], [2, 'hello-from-gcs']);
    } finally {
        fn_closeAll(v_engine, [v_drone, v_gcs]);
    }
});


test('close emits admin_close and frees the ports; shutdown closes everything', async function () {
    const v_engine = fn_makeEngine();
    const v_closed = [];
    v_engine.on('closed', function (e) { v_closed.push(e); });
    const v_r = await v_engine.open({ account: 'A', unit: 'u1', owner: 'S1', req: { p1: 0, p2: 0 } });
    const v_r2 = await v_engine.open({ account: 'A', unit: 'u2', owner: 'S1', req: { p1: 0, p2: 0 } });
    assert.deepStrictEqual(v_engine.close('A', 'u1'), { en: false });
    assert.deepStrictEqual(v_closed, [{ account: 'A', unit: 'u1', owner: 'S1', reason: 'admin_close' }]);
    assert.ok(await fn_canBind(v_r.socket1.port));
    assert.ok(await fn_canBind(v_r.socket2.port));
    assert.strictEqual(v_engine.m_reaper_timer !== null, true);

    v_engine.shutdown();
    assert.strictEqual(v_engine.stats().pairs, 0);
    assert.ok(await fn_canBind(v_r2.socket1.port));
    assert.strictEqual(v_engine.m_reaper_timer, null);
    assert.deepStrictEqual(await v_engine.open({ account: 'A', unit: 'u3' }), { en: false, error: 'shutdown' });
});


test('reaper stops when no pairs are left and restarts on open', async function () {
    const v_engine = fn_makeEngine();
    try {
        await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.notStrictEqual(v_engine.m_reaper_timer, null);
        v_engine.close('A', 'u1');
        await v_engine.reap();
        assert.strictEqual(v_engine.m_reaper_timer, null);
        await v_engine.open({ account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.notStrictEqual(v_engine.m_reaper_timer, null);
    } finally {
        fn_closeAll(v_engine, []);
    }
});


// ----------------------------------------------------------------------
// config and kernel buffers
// ----------------------------------------------------------------------

test('config: shipped server.config parses and server.config.local deep-merges', function () {
    const v_shipped = c_config.fn_loadConfig();
    assert.strictEqual(v_shipped.server_id, 'DE_UdpRelay_1');
    assert.deepStrictEqual(v_shipped.udp_port_range, [40000, 40999]);
    assert.strictEqual(global.m_serverconfig.m_configuration, v_shipped);

    const v_dir = fs.mkdtempSync(path.join(os.tmpdir(), 'de_udp_cfg_'));
    try {
        fs.writeFileSync(path.join(v_dir, 'server.config'),
            '{ // comment\n "a": {"b": 1, "c": 2}, "url": "http://x//y", /* block */ "r": [1, 2] }');
        fs.writeFileSync(path.join(v_dir, 'server.config.local'), '{ "a": {"c": 3}, "r": [9] }');
        const v_cfg = c_config.fn_loadConfig(v_dir);
        assert.deepStrictEqual(v_cfg, { a: { b: 1, c: 3 }, url: 'http://x//y', r: [9] });
    } finally {
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});


test('kernel buffers: ok, fixed, needs_root and non-linux skip', function () {
    const v_logs = [];
    const fn_log = function (s) { v_logs.push(s); };
    const v_values = { '/proc/sys/net/core/rmem_max': '8388608\n', '/proc/sys/net/core/wmem_max': '212992\n' };

    const v_fixed = checkAndFixKernelBuffers(4194304, {
        platform: 'linux', log: fn_log,
        readFile: function (p) { return v_values[p]; },
        writeFile: function (p, d) { v_values[p] = d; }
    });
    assert.deepStrictEqual(v_fixed.map(function (r) { return r.status; }), ['ok', 'fixed']);
    assert.strictEqual(v_values['/proc/sys/net/core/wmem_max'], '4194304');

    v_logs.length = 0;
    const v_denied = checkAndFixKernelBuffers(4194304, {
        platform: 'linux', log: fn_log,
        readFile: function () { return '212992'; },
        writeFile: function () { const e = new Error('denied'); e.code = 'EACCES'; throw e; }
    });
    assert.deepStrictEqual(v_denied.map(function (r) { return r.status; }), ['needs_root', 'needs_root']);
    assert.ok(v_logs.includes('    echo 4194304 > /proc/sys/net/core/rmem_max'));
    assert.ok(v_logs.includes('    net.core.wmem_max=4194304'));

    assert.deepStrictEqual(checkAndFixKernelBuffers(4194304, { platform: 'darwin', log: fn_log }), []);
});

'use strict';

/**
 * state_file: leases survive a relay restart. The relay runs as a real
 * process (`node src/server.js --config=<tmp>`) that the tests kill and
 * start again.
 */

const test = require('node:test');
const assert = require('node:assert');
const child_process = require('child_process');
const dgram = require('dgram');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const h = require('./control_helpers.js');
const { StateStore } = require('../src/state_store.js');

const CONST_ROOT = path.resolve(__dirname, '..');


function fn_freeTcpPort() {
    return new Promise(function (resolve) {
        const v_srv = net.createServer();
        v_srv.listen(0, h.CONST_HOST, function () {
            const v_port = v_srv.address().port;
            v_srv.close(function () { resolve(v_port); });
        });
    });
}


let g_nextBase = 45000 + Math.floor(Math.random() * 40) * 50;

async function fn_makeConfig(p_dir) {
    const v_lo = g_nextBase;
    g_nextBase += 50;
    const v_cfg = {
        server_id: 'DE_UdpRelay_state',
        server_ip: h.CONST_HOST,
        server_port: await fn_freeTcpPort(),
        enable_SSL: false,
        s2s_cert_enabled: false,
        s2s_trusted_server_keys: {},
        udp_bind_ip: h.CONST_HOST,
        public_host: h.CONST_HOST,
        udp_port_range: [v_lo, v_lo + 19],
        allow_fixed_port: true,
        udp_buffer_bytes: 0,
        idle_timeout_s: 300,
        reaper_interval_s: 60,
        owner_grace_s: 120,
        state_file: path.join(p_dir, 'data', 'leases.json'),
        gcs_peer_policy: 'allowlist_then_tofu',
        max_pps_per_socket: 0,
        max_bps_per_socket: 0,
        ignoreLog: false
    };
    const v_file = path.join(p_dir, 'relay.config');
    fs.writeFileSync(v_file, '// test relay\n' + JSON.stringify(v_cfg, null, 2));
    return { m_cfg: v_cfg, m_file: v_file };
}


/**
 * Starts `node src/server.js --config=...` and resolves once the control API listens.
 */
async function fn_spawnRelay(p_config) {
    const v_child = child_process.spawn(process.execPath, ['src/server.js', '--config=' + p_config.m_file], {
        cwd: CONST_ROOT,
        env: Object.assign({}, process.env, { de_s2s_shared_secret: h.CONST_SECRET }),
        stdio: ['ignore', 'pipe', 'pipe']
    });
    const v_proc = { m_child: v_child, m_out: '' };
    v_child.stdout.on('data', function (d) { v_proc.m_out += d.toString(); });
    v_child.stderr.on('data', function (d) { v_proc.m_out += d.toString(); });
    v_proc.kill = function (p_signal) {
        return new Promise(function (resolve) {
            if (v_child.exitCode !== null || v_child.signalCode !== null) return resolve();
            v_child.once('exit', function () { resolve(); });
            v_child.kill(p_signal || 'SIGKILL');
        });
    };
    const v_up = await h.fn_waitFor(function () { return v_proc.m_out.includes('control API'); }, 5000);
    assert.ok(v_up, 'relay process started:\n' + v_proc.m_out);
    return v_proc;
}


function fn_udpOn() {
    return new Promise(function (resolve) {
        const v_sock = dgram.createSocket('udp4');
        v_sock.m_inbox = [];
        v_sock.on('message', function (p_buf) { v_sock.m_inbox.push(p_buf.toString('latin1')); });
        v_sock.bind(0, h.CONST_HOST, function () { resolve(v_sock); });
    });
}


function fn_send(p_sock, p_port, p_data) {
    return new Promise(function (resolve) {
        p_sock.send(Buffer.isBuffer(p_data) ? p_data : Buffer.from(p_data), p_port, h.CONST_HOST, function () { resolve(); });
    });
}


async function fn_list(p_client) {
    const v_rep = await p_client.request('list', {});
    return v_rep.ms.pairs;
}


test('restart: leases keep their ports, pins and token; the owner syncs and forwarding works', async function () {
    const v_dir = fs.mkdtempSync(path.join(os.tmpdir(), 'de_udp_state_'));
    const v_config = await fn_makeConfig(v_dir);
    let v_relay = await fn_spawnRelay(v_config);
    const v_socks = [];
    let v_x = null;
    try {
        v_x = await h.fn_connectAuthed(v_config.m_cfg.server_port, { id: 'X' });
        const v_u1 = (await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } })).ms;
        const v_u2 = (await v_x.request('open', { account: 'A', unit: 'u2', req: { p1: 0, p2: 0 }, cap: ['tk'] })).ms;
        assert.ok(v_u1.en && v_u2.en && v_u2.tk);

        // u1: GCS pins socket2 (tofu) before the restart
        const v_gcs = await fn_udpOn();
        const v_drone = await fn_udpOn();
        v_socks.push(v_gcs, v_drone);
        await fn_send(v_gcs, v_u1.socket2.port, 'gcs-hello');
        assert.ok(await h.fn_waitFor(function () {
            return fs.existsSync(v_config.m_cfg.state_file)
                && JSON.parse(fs.readFileSync(v_config.m_cfg.state_file, 'utf8')).leases.some(function (l) { return l.unit === 'u1' && l.policy.gcs_pin; });
        }), 'pin persisted');
        assert.strictEqual(fs.statSync(v_config.m_cfg.state_file).mode & 0o777, 0o600);
        await v_x.close();

        // restart
        await v_relay.kill('SIGTERM');
        v_relay = await fn_spawnRelay(v_config);
        assert.match(v_relay.m_out, /restored 2 lease\(s\), 0 moved/);

        v_x = await h.fn_connectAuthed(v_config.m_cfg.server_port, { id: 'X' });
        const v_sync = await v_x.request('sync', { units: [{ account: 'A', unit: 'u1' }, { account: 'A', unit: 'u2' }] });
        assert.strictEqual(v_sync.ms.kept.length, 2);
        assert.strictEqual(v_sync.ms.dropped.length, 0);

        const v_rows = await fn_list(v_x);
        const fn_row = function (p_unit) { return v_rows.find(function (r) { return r.unit === p_unit; }); };
        assert.strictEqual(fn_row('u1').socket1.port, v_u1.socket1.port);
        assert.strictEqual(fn_row('u1').socket2.port, v_u1.socket2.port);
        assert.strictEqual(fn_row('u1').pair_id, v_u1.pair_id);
        assert.strictEqual(fn_row('u1').owner, 'X');
        assert.strictEqual(fn_row('u2').socket1.port, v_u2.socket1.port);
        assert.strictEqual(fn_row('u1').pinned.gcs.ip, h.CONST_HOST, 'tofu pin restored');

        // u1 forwards with the restored pin: drone -> gcs, gcs -> drone
        await fn_send(v_drone, v_u1.socket1.port, 'telemetry');
        assert.ok(await h.fn_waitFor(function () { return v_gcs.m_inbox.includes('telemetry'); }), 'drone -> gcs after restart');
        await fn_send(v_gcs, v_u1.socket2.port, 'command');
        assert.ok(await h.fn_waitFor(function () { return v_drone.m_inbox.includes('command'); }), 'gcs -> drone after restart');

        // u2's token survived: the old token's hello still pins
        const v_drone2 = await fn_udpOn();
        v_socks.push(v_drone2);
        const v_reopen = await v_x.request('open', { account: 'A', unit: 'u2', req: { p1: 0, p2: 0 }, cap: ['tk'] });
        assert.strictEqual(v_reopen.ms.tk, v_u2.tk);
        await fn_send(v_drone2, v_u2.socket1.port, Buffer.concat([Buffer.from('DEU1'), Buffer.from(v_u2.tk, 'base64url')]));
        let v_u2Row = null;
        for (let i = 0; i < 50; ++i) {
            v_u2Row = (await fn_list(v_x)).find(function (r) { return r.unit === 'u2'; });
            if (v_u2Row.pinned.unit.port === v_drone2.address().port) break;
            await h.fn_sleep(20);
        }
        assert.strictEqual(v_u2Row.pinned.unit.port, v_drone2.address().port, 'hello with the pre-restart token pins');
    } finally {
        v_socks.forEach(function (s) { s.close(); });
        if (v_x) await v_x.close();
        await v_relay.kill();
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});


test('restart: a lease whose port was taken gets a new port and its owner receives changed', async function () {
    const v_dir = fs.mkdtempSync(path.join(os.tmpdir(), 'de_udp_state_'));
    const v_config = await fn_makeConfig(v_dir);
    let v_relay = await fn_spawnRelay(v_config);
    let v_x = null;
    const v_squatter = dgram.createSocket('udp4');
    try {
        v_x = await h.fn_connectAuthed(v_config.m_cfg.server_port, { id: 'X' });
        const v_u1 = (await v_x.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } })).ms;
        await v_x.close();
        await v_relay.kill('SIGKILL');

        // another process grabs socket2's port while the relay is down
        await new Promise(function (r) { v_squatter.bind({ address: h.CONST_HOST, port: v_u1.socket2.port, exclusive: true }, r); });

        v_relay = await fn_spawnRelay(v_config);
        assert.match(v_relay.m_out, /restored 1 lease\(s\), 1 moved/);

        v_x = await h.fn_connectAuthed(v_config.m_cfg.server_port, { id: 'X' });
        assert.ok(await h.fn_waitFor(function () { return v_x.m_pushes.some(function (m) { return m.mt === 'changed'; }); }), 'changed pushed after re-auth');
        const v_changed = v_x.m_pushes.find(function (m) { return m.mt === 'changed'; }).ms;
        assert.strictEqual(v_changed.account, 'A');
        assert.strictEqual(v_changed.unit, 'u1');
        assert.strictEqual(v_changed.owner, 'X');
        assert.strictEqual(v_changed.socket1.port, v_u1.socket1.port, 'socket1 kept its port');
        assert.notStrictEqual(v_changed.socket2.port, v_u1.socket2.port);
        const [v_lo, v_hi] = v_config.m_cfg.udp_port_range;
        assert.ok(v_changed.socket2.port >= v_lo && v_changed.socket2.port <= v_hi);

        const v_row = (await fn_list(v_x))[0];
        assert.strictEqual(v_row.socket2.port, v_changed.socket2.port);
        // the new port was saved
        const v_saved = JSON.parse(fs.readFileSync(v_config.m_cfg.state_file, 'utf8')).leases[0];
        assert.strictEqual(v_saved.p2, v_changed.socket2.port);
    } finally {
        v_squatter.close();
        if (v_x) await v_x.close();
        await v_relay.kill();
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});


test('restart: a lease whose owner never comes back closes after owner_grace_s', async function () {
    const v_clock = h.fn_fakeClock();
    const v_dir = fs.mkdtempSync(path.join(os.tmpdir(), 'de_udp_state_'));
    const v_file = path.join(v_dir, 'leases.json');
    const { RelayPairs } = require('../src/relay_pairs.js');
    const v_cfg = { udp_bind_ip: h.CONST_HOST, public_host: h.CONST_HOST, udp_port_range: [g_nextBase, g_nextBase + 9], owner_grace_s: 120, reaper_interval_s: 60, udp_buffer_bytes: 0 };
    g_nextBase += 50;
    try {
        const v_first = new RelayPairs(v_cfg, { now: v_clock.now, stateStore: new StateStore(v_file) });
        await v_first.open({ account: 'A', unit: 'u1', owner: 'X', req: { p1: 0, p2: 0 } });
        v_first.shutdown();
        assert.strictEqual(JSON.parse(fs.readFileSync(v_file, 'utf8')).leases.length, 1, 'shutdown keeps the leases');

        const v_second = new RelayPairs(v_cfg, { now: v_clock.now, stateStore: new StateStore(v_file) });
        const v_closed = [];
        v_second.on('closed', function (e) { v_closed.push(e.reason); });
        assert.deepStrictEqual(await v_second.restore(), { restored: 1, moved: 0, dropped: 0 });
        assert.strictEqual(v_second.isOwnerLost('X'), true, 'awaiting its owner');
        v_clock.advance(60 * 1000);
        await v_second.reap();
        v_clock.advance(61 * 1000);
        await v_second.reap();
        assert.deepStrictEqual(v_closed, ['owner_lost']);
        assert.strictEqual(JSON.parse(fs.readFileSync(v_file, 'utf8')).leases.length, 0);
        v_second.shutdown();
    } finally {
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});


test('a crash in the middle of writes leaves a complete, readable previous state file', async function () {
    const v_dir = fs.mkdtempSync(path.join(os.tmpdir(), 'de_udp_state_'));
    const v_file = path.join(v_dir, 'leases.json');
    // a writer that saves ~1 MB states as fast as it can, numbering each one
    const v_script = `
        const { StateStore } = require(${JSON.stringify(path.join(CONST_ROOT, 'src/state_store.js'))});
        const store = new StateStore(${JSON.stringify(v_file)});
        const pad = 'x'.repeat(1024);
        let n = 0;
        for (;;) {
            n += 1;
            const leases = [];
            for (let i = 0; i < 1000; ++i) leases.push({ account: 'A', unit: 'u' + i, n: n, pad: pad });
            store.save(leases);
            process.stdout.write('W' + n + '\\n');
        }`;
    try {
        for (let v_round = 0; v_round < 6; ++v_round) {
            const v_child = child_process.spawn(process.execPath, ['-e', v_script], { stdio: ['ignore', 'pipe', 'inherit'] });
            let v_out = '';
            v_child.stdout.on('data', function (d) { v_out += d.toString(); });
            // let it complete at least one write, then kill it at a random point mid-loop
            await h.fn_waitFor(function () { return v_out.includes('W1\n'); }, 5000);
            await h.fn_sleep(5 + Math.floor(Math.random() * 40));
            await new Promise(function (resolve) { v_child.once('exit', resolve); v_child.kill('SIGKILL'); });

            const v_text = fs.readFileSync(v_file, 'utf8');
            const v_obj = JSON.parse(v_text);           // never a torn file
            assert.strictEqual(v_obj.leases.length, 1000);
            const v_n = v_obj.leases[0].n;
            assert.ok(v_obj.leases.every(function (l) { return l.n === v_n; }), 'one consistent version');
            const v_done = v_out.match(/W(\d+)\n/g) || [];
            const v_lastDone = v_done.length ? parseInt(v_done[v_done.length - 1].slice(1), 10) : 0;
            assert.ok(v_n >= v_lastDone && v_n <= v_lastDone + 1, `file holds write ${v_n}, last confirmed ${v_lastDone}`);
            assert.strictEqual(new StateStore(v_file).load().length, 1000);
        }
    } finally {
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});

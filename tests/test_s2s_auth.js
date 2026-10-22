'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const h = require('./control_helpers.js');
const c_s2sAuth = require('../src/js_s2s_auth.js');
const { RelayPairs } = require('../src/relay_pairs.js');
const { ControlServer } = require('../src/control_server.js');

const ENV = c_s2sAuth.CONST_S2S_SHARED_SECRET_ENV;


function fn_tempDir() {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'de_udp_s2s_'));
}


/**
 * Starts only the control server's config check (no listen) for a config.
 */
function fn_startWith(p_config) {
    global.m_serverconfig = { m_configuration: p_config };
    c_s2sAuth.fn_resetKeyCache();
    const v_pairs = new RelayPairs(Object.assign({ udp_port_range: [1, 2] }, p_config));
    const v_control = new ControlServer(Object.assign({ server_ip: h.CONST_HOST, server_port: 0 }, p_config), v_pairs);
    return v_control.start().then(function () { return v_control.stop(); });
}


// ----------------------------------------------------------------------
// module (ported from droneengage_storage_server tests/test_s2s_auth.js)
// ----------------------------------------------------------------------

test('hmac sign/verify roundtrip; wrong secret, tampered and null rejected', function () {
    global.m_serverconfig = { m_configuration: {} };
    c_s2sAuth.fn_resetKeyCache();
    process.env[ENV] = 'test-shared-secret-0123456789';
    const v_nonce = c_s2sAuth.fn_generateNonce();
    assert.strictEqual(c_s2sAuth.fn_verifyHmac(v_nonce, c_s2sAuth.fn_hmacSign(v_nonce)), true);
    const v_wrong = crypto.createHmac('sha256', 'a-different-secret-9876543210').update(v_nonce).digest('base64');
    assert.strictEqual(c_s2sAuth.fn_verifyHmac(v_nonce, v_wrong), false);
    assert.strictEqual(c_s2sAuth.fn_verifyHmac(v_nonce, 'AAAA'), false);
    assert.strictEqual(c_s2sAuth.fn_verifyHmac(v_nonce, null), false);
    assert.strictEqual(c_s2sAuth.fn_verifyHmac(null, 'AAAA'), false);
});


test('ed25519 verify: right key accepted, other key and unknown id rejected', function () {
    const v_dir = fn_tempDir();
    try {
        const v_good = crypto.generateKeyPairSync('ed25519');
        const v_other = crypto.generateKeyPairSync('ed25519');
        const v_pub = path.join(v_dir, 'X_public.pem');
        fs.writeFileSync(v_pub, v_good.publicKey.export({ type: 'spki', format: 'pem' }));
        global.m_serverconfig = { m_configuration: { s2s_trusted_server_keys: { X: v_pub } } };
        c_s2sAuth.fn_resetKeyCache();
        const v_nonce = c_s2sAuth.fn_generateNonce();
        const fn_sig = function (p_key) { return crypto.sign(null, Buffer.from(v_nonce), p_key).toString('base64'); };
        assert.strictEqual(c_s2sAuth.fn_verify(v_nonce, fn_sig(v_good.privateKey), 'X'), true);
        assert.strictEqual(c_s2sAuth.fn_verify(v_nonce, fn_sig(v_other.privateKey), 'X'), false);
        assert.strictEqual(c_s2sAuth.fn_verify(v_nonce, fn_sig(v_good.privateKey), 'Z'), false);
    } finally {
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});


// ----------------------------------------------------------------------
// refusing to start (fail closed)
// ----------------------------------------------------------------------

test('secret mode refuses to start without a configured secret', async function () {
    delete process.env[ENV];
    await assert.rejects(fn_startWith({ s2s_cert_enabled: false }), /no secret is configured/);
});


test('secret mode refuses to start with a placeholder or short secret', async function () {
    const v_dir = fn_tempDir();
    try {
        delete process.env[ENV];
        const v_file = path.join(v_dir, 's2s_shared_secret.key');
        fs.writeFileSync(v_file, 'CHANGE_ME\n');
        await assert.rejects(fn_startWith({ s2s_cert_enabled: false, s2s_shared_secret_file: v_file }), /placeholder/);
        fs.writeFileSync(v_file, 'tiny\n');
        await assert.rejects(fn_startWith({ s2s_cert_enabled: false, s2s_shared_secret_file: v_file }), /too short/);
        process.env[ENV] = 'secret';
        await assert.rejects(fn_startWith({ s2s_cert_enabled: false }), /placeholder/);
    } finally {
        delete process.env[ENV];
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});


test('secret mode generates a chmod-600 secret file on first start when the configured file is missing', async function () {
    const v_dir = fn_tempDir();
    try {
        delete process.env[ENV];
        const v_file = path.join(v_dir, 's2s_shared_secret.key');
        await fn_startWith({ s2s_cert_enabled: false, s2s_shared_secret_file: v_file });
        const v_secret = fs.readFileSync(v_file, 'utf8').trim();
        assert.ok(v_secret.length >= 32);
        assert.strictEqual(fs.statSync(v_file).mode & 0o777, 0o600);
    } finally {
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});


test('SSL enabled with a missing certificate refuses to start', async function () {
    process.env[ENV] = h.CONST_SECRET;
    await assert.rejects(fn_startWith({
        s2s_cert_enabled: false, enable_SSL: true, ssl_cert_file: './no/such.crt', ssl_key_file: './no/such.key'
    }), /SSL certificate file not found/);
});


// ----------------------------------------------------------------------
// handshake over the wire
// ----------------------------------------------------------------------

test('secret mode: wrong HMAC is closed and cannot open', async function () {
    const v_relay = await h.fn_startRelay();
    try {
        const v_bad = await h.fn_connect(v_relay.m_port, { id: 'X', secret: 'not-the-shared-secret-123456' });
        assert.strictEqual(await v_bad.m_authed, false);
        assert.strictEqual(await v_bad.m_closed, 1008);
        assert.strictEqual(await v_bad.request('open', { account: 'A', unit: 'u1' }), null);

        const v_good = await h.fn_connectAuthed(v_relay.m_port, { id: 'X' });
        const v_rep = await v_good.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_rep.success, true);
        await v_good.close();
        assert.strictEqual(v_relay.m_pairs.stats().pairs, 1);
    } finally {
        await v_relay.stop();
    }
});


test('a request sent before the handshake closes the connection and creates nothing', async function () {
    const v_relay = await h.fn_startRelay();
    try {
        const v_c = await h.fn_connect(v_relay.m_port, { id: 'X', answer: 'none' });
        v_c.m_ws.send(JSON.stringify({ mt: 'open', ms: { account: 'A', unit: 'u1' }, rid: 1 }));
        assert.strictEqual(await v_c.m_closed, 1008);
        assert.ok(v_c.m_errors.includes('Not authenticated'));
        assert.strictEqual(v_relay.m_pairs.stats().pairs, 0);
    } finally {
        await v_relay.stop();
    }
});


test('a peer that never answers the challenge is closed (fail closed on timeout)', async function () {
    const v_relay = await h.fn_startRelay({}, { handshakeTimeoutMs: 150 });
    try {
        const v_c = await h.fn_connect(v_relay.m_port, { id: 'X', answer: 'none' });
        assert.strictEqual(await v_c.m_closed, 1008);
        assert.strictEqual(await v_c.m_authed, false);
    } finally {
        await v_relay.stop();
    }
});


test('cert mode: invalid signature or unknown id is closed; valid key opens', async function () {
    const v_dir = fn_tempDir();
    const v_x = crypto.generateKeyPairSync('ed25519');
    const v_rogue = crypto.generateKeyPairSync('ed25519');
    const v_pub = path.join(v_dir, 'X_public.pem');
    fs.writeFileSync(v_pub, v_x.publicKey.export({ type: 'spki', format: 'pem' }));
    const v_relay = await h.fn_startRelay(
        { s2s_cert_enabled: true, s2s_trusted_server_keys: { X: v_pub } },
        { secretEnv: false });
    try {
        // signed with a key that isn't X's
        const v_forged = await h.fn_connect(v_relay.m_port, { id: 'X', privateKey: v_rogue.privateKey });
        assert.strictEqual(await v_forged.m_authed, false);
        assert.strictEqual(await v_forged.m_closed, 1008);

        // an id the relay doesn't trust
        const v_unknown = await h.fn_connect(v_relay.m_port, { id: 'Z', privateKey: v_rogue.privateKey });
        assert.strictEqual(await v_unknown.m_authed, false);
        assert.strictEqual(await v_unknown.m_closed, 1008);

        // garbage signature
        const v_garbage = await h.fn_connect(v_relay.m_port, { id: 'X', answer: 'garbage' });
        assert.strictEqual(await v_garbage.m_authed, false);

        assert.strictEqual(v_relay.m_pairs.stats().pairs, 0);

        const v_good = await h.fn_connectAuthed(v_relay.m_port, { id: 'X', privateKey: v_x.privateKey });
        const v_rep = await v_good.request('open', { account: 'A', unit: 'u1', req: { p1: 0, p2: 0 } });
        assert.strictEqual(v_rep.success, true);
        assert.strictEqual(v_relay.m_pairs.list()[0].owner, 'X');
        await v_good.close();
    } finally {
        await v_relay.stop();
        fs.rmSync(v_dir, { recursive: true, force: true });
    }
});

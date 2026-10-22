'use strict';

/**
 * Default per-pair policy, design droneengage_server/wiki/UdpRelayServer.md §5.2:
 * GCS-side (socket2) peer pinning and the unit-side (socket1) token.
 *
 * gcs_peer_policy:
 *   open                 today's behaviour: the last sender is socket2's peer
 *   allowlist            only sources whose IP is allowlisted (open.gcs_ips,
 *                        peer_allow) reach the drone; others are dropped
 *                        as gcs_not_allowed
 *   tofu                 the first source (ip:port) pins socket2; others are
 *                        dropped as gcs_unpinned until peer_reset
 *   allowlist_then_tofu  allowlist when it has entries, tofu otherwise (default)
 *
 * Unit side (socket1): when `open` advertises cap ['tk'], the pair gets a
 * token tk (16 random bytes, returned base64url in the open reply). A
 * datagram "DEU1" + the 16 raw token bytes is a hello: it is never forwarded
 * and pins socket1's peer to its source; a hello from a new source re-pins
 * (NAT rebinding). Other socket1 datagrams are forwarded only from the pinned
 * source (else unit_unpinned); a DEU1 datagram with a wrong token or length
 * is unit_bad_hello and never re-pins. MAVLink frames start with 0xFD/0xFE,
 * so 'DEU1' (0x44...) can't collide. Without cap 'tk' socket1 keeps today's
 * last-sender behaviour (require_unit_token is enforced by RelayPairs.open).
 */

const crypto = require('crypto');
const net = require('net');

const CONST_POLICY_OPEN = 'open';
const CONST_POLICY_TOFU = 'tofu';
const CONST_POLICY_ALLOWLIST = 'allowlist';
const CONST_POLICY_ALLOWLIST_THEN_TOFU = 'allowlist_then_tofu';
const CONST_POLICIES = [CONST_POLICY_OPEN, CONST_POLICY_TOFU, CONST_POLICY_ALLOWLIST, CONST_POLICY_ALLOWLIST_THEN_TOFU];
const CONST_DEFAULT_POLICY = CONST_POLICY_ALLOWLIST_THEN_TOFU;

const CONST_SIDE_UNIT = 1;
const CONST_SIDE_GCS = 2;

const CONST_FORWARD = 'forward';
const CONST_CONSUME = 'consume';
const CONST_DROP_NOT_ALLOWED = 'gcs_not_allowed';
const CONST_DROP_UNPINNED = 'gcs_unpinned';
const CONST_DROP_UNIT_UNPINNED = 'unit_unpinned';
const CONST_DROP_UNIT_BAD_HELLO = 'unit_bad_hello';

const CONST_CAP_TOKEN = 'tk';
const CONST_HELLO_MAGIC = Buffer.from('DEU1', 'ascii');
const CONST_TOKEN_BYTES = 16;

const CONST_MAX_ALLOWLIST = 64;


function fn_wantsToken(p_opts) {
    return Array.isArray((p_opts || {}).cap) && p_opts.cap.includes(CONST_CAP_TOKEN);
}


function fn_isHello(p_buf) {
    return p_buf.length >= CONST_HELLO_MAGIC.length
        && p_buf.compare(CONST_HELLO_MAGIC, 0, CONST_HELLO_MAGIC.length, 0, CONST_HELLO_MAGIC.length) === 0;
}


function fn_policyName(p_value) {
    return CONST_POLICIES.includes(p_value) ? p_value : CONST_DEFAULT_POLICY;
}


/**
 * Keeps the valid IP strings of p_ips (IPv4-mapped IPv6 is reduced to IPv4,
 * since relay sockets are udp4).
 */
function fn_cleanIps(p_ips) {
    if (!Array.isArray(p_ips)) return [];
    const v_out = [];
    p_ips.forEach(function (p_ip) {
        if (typeof p_ip !== 'string') return;
        let v_ip = p_ip.trim();
        if (v_ip.toLowerCase().startsWith('::ffff:') && net.isIPv4(v_ip.slice(7))) v_ip = v_ip.slice(7);
        if (net.isIP(v_ip) !== 0) v_out.push(v_ip);
    });
    return v_out;
}


/**
 * @param p_ctx    pair context from RelayPairs (setPeer/getPeer, account, unit)
 * @param p_opts   the open request's ms (gcs_ips seeds the allowlist)
 * @param p_config m_configuration (gcs_peer_policy)
 * @returns {hook, reply, allow, reset, describe, reopen}
 */
function fn_createGcsPolicy(p_ctx, p_opts, p_config) {
    const c_policy = fn_policyName((p_config || {}).gcs_peer_policy);
    const c_allowlist = new Set();
    const c_reply = {};
    let v_pin = null;        // {address, port} for gcs tofu
    let v_token = null;      // Buffer(16) when the unit advertised cap 'tk'
    let v_unitPin = null;    // {address, port} of the last valid hello

    const fn_issueToken = function () {
        if (v_token !== null) return;
        v_token = crypto.randomBytes(CONST_TOKEN_BYTES);
        c_reply.tk = v_token.toString('base64url');
    };
    if (fn_wantsToken(p_opts)) fn_issueToken();

    const fn_unitHook = function (p_rinfo, p_buf) {
        if (v_token === null) {
            p_ctx.setPeer(CONST_SIDE_UNIT, p_rinfo);
            return CONST_FORWARD;
        }
        if (fn_isHello(p_buf)) {
            const c_tk = p_buf.subarray(CONST_HELLO_MAGIC.length);
            if (c_tk.length !== CONST_TOKEN_BYTES || !crypto.timingSafeEqual(c_tk, v_token)) {
                return CONST_DROP_UNIT_BAD_HELLO;
            }
            v_unitPin = { address: p_rinfo.address, port: p_rinfo.port };
            p_ctx.setPeer(CONST_SIDE_UNIT, p_rinfo);
            return CONST_CONSUME;
        }
        if (v_unitPin === null || v_unitPin.address !== p_rinfo.address || v_unitPin.port !== p_rinfo.port) {
            return CONST_DROP_UNIT_UNPINNED;
        }
        p_ctx.setPeer(CONST_SIDE_UNIT, p_rinfo);
        return CONST_FORWARD;
    };

    const fn_allow = function (p_ips) {
        const c_ips = fn_cleanIps(p_ips);
        c_ips.forEach(function (p_ip) {
            if (c_allowlist.size < CONST_MAX_ALLOWLIST) c_allowlist.add(p_ip);
        });
        return c_ips.length > 0;
    };

    const fn_mode = function () {
        if (c_policy === CONST_POLICY_ALLOWLIST_THEN_TOFU) {
            return (c_allowlist.size > 0) ? CONST_POLICY_ALLOWLIST : CONST_POLICY_TOFU;
        }
        return c_policy;
    };

    fn_allow((p_opts || {}).gcs_ips);

    return {
        hook: function (p_side, p_rinfo, p_buf) {
            if (p_side === CONST_SIDE_UNIT) return fn_unitHook(p_rinfo, p_buf);
            switch (fn_mode()) {
                case CONST_POLICY_ALLOWLIST:
                    if (!c_allowlist.has(p_rinfo.address)) return CONST_DROP_NOT_ALLOWED;
                    p_ctx.setPeer(p_side, p_rinfo);
                    return CONST_FORWARD;
                case CONST_POLICY_TOFU:
                    if (v_pin === null) {
                        v_pin = { address: p_rinfo.address, port: p_rinfo.port };
                    } else if (v_pin.address !== p_rinfo.address || v_pin.port !== p_rinfo.port) {
                        return CONST_DROP_UNPINNED;
                    }
                    p_ctx.setPeer(p_side, p_rinfo);
                    return CONST_FORWARD;
                default:
                    p_ctx.setPeer(p_side, p_rinfo);
                    return CONST_FORWARD;
            }
        },

        reply: c_reply,

        /** peer_allow: adds IPs to the allowlist. */
        allow: fn_allow,

        /**
         * peer_reset: unpins a side. gcs -> clears the TOFU pin and socket2's
         * peer, so the next source pins (or, in allowlist mode, the next
         * allowed source becomes the peer). unit -> clears socket1's pin and
         * peer; with a token the next valid hello pins again.
         */
        reset: function (p_side) {
            if (p_side === 'gcs') {
                v_pin = null;
                p_ctx.setPeer(CONST_SIDE_GCS, null);
                return true;
            }
            if (p_side === 'unit') {
                v_unitPin = null;
                p_ctx.setPeer(CONST_SIDE_UNIT, null);
                return true;
            }
            return false;
        },

        /**
         * A later open for the same pair may bring more GCS IPs, or advertise
         * cap 'tk' for the first time (de_mavlink updated): the token, once
         * issued, stays for the pair's life and is returned again.
         */
        reopen: function (p_reopenOpts) {
            fn_allow((p_reopenOpts || {}).gcs_ips);
            if (fn_wantsToken(p_reopenOpts)) fn_issueToken();
        },

        /** list rows: pinned{gcs: {policy, mode, ip?, port?, allowlist?}, unit: {mode, ip?, port?}} */
        describe: function () {
            const c_mode = fn_mode();
            const c_gcs = { policy: c_policy, mode: c_mode };
            if (c_mode === CONST_POLICY_TOFU && v_pin !== null) {
                c_gcs.ip = v_pin.address;
                c_gcs.port = v_pin.port;
            }
            if (c_mode === CONST_POLICY_ALLOWLIST) {
                c_gcs.allowlist = Array.from(c_allowlist);
                const c_peer = p_ctx.getPeer(CONST_SIDE_GCS);
                if (c_peer !== null) c_gcs.ip = c_peer.address;
            }
            const c_unit = { mode: (v_token === null) ? CONST_POLICY_OPEN : 'token' };
            if (v_unitPin !== null) {
                c_unit.ip = v_unitPin.address;
                c_unit.port = v_unitPin.port;
            }
            return { gcs: c_gcs, unit: c_unit };
        }
    };
}


module.exports = {
    fn_createGcsPolicy: fn_createGcsPolicy,
    fn_wantsToken: fn_wantsToken,
    CONST_CONSUME: CONST_CONSUME,
    CONST_DEFAULT_POLICY: CONST_DEFAULT_POLICY,
    CONST_DROP_NOT_ALLOWED: CONST_DROP_NOT_ALLOWED,
    CONST_DROP_UNPINNED: CONST_DROP_UNPINNED
};

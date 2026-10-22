'use strict';

/**
 * Default per-pair policy: GCS-side (socket2) peer pinning, design
 * droneengage_server/wiki/UdpRelayServer.md §5.2.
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
 * socket1 (drone side) keeps the last-sender behaviour; the unit token is TASK-55.
 */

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
const CONST_DROP_NOT_ALLOWED = 'gcs_not_allowed';
const CONST_DROP_UNPINNED = 'gcs_unpinned';

const CONST_MAX_ALLOWLIST = 64;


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
    let v_pin = null;   // {address, port} for tofu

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
        hook: function (p_side, p_rinfo) {
            if (p_side !== CONST_SIDE_GCS) {
                p_ctx.setPeer(p_side, p_rinfo);
                return CONST_FORWARD;
            }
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

        reply: {},

        /** peer_allow: adds IPs to the allowlist. */
        allow: fn_allow,

        /**
         * peer_reset: unpins a side. gcs -> clears the TOFU pin and socket2's
         * peer, so the next source pins (or, in allowlist mode, the next
         * allowed source becomes the peer).
         */
        reset: function (p_side) {
            if (p_side !== 'gcs') return false;
            v_pin = null;
            p_ctx.setPeer(CONST_SIDE_GCS, null);
            return true;
        },

        /** A later open for the same pair may bring more GCS IPs. */
        reopen: function (p_reopenOpts) {
            fn_allow((p_reopenOpts || {}).gcs_ips);
        },

        /** list rows: pinned{gcs: {mode, ip?, port?, allowlist?}} */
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
            return { gcs: c_gcs };
        }
    };
}


module.exports = {
    fn_createGcsPolicy: fn_createGcsPolicy,
    CONST_DEFAULT_POLICY: CONST_DEFAULT_POLICY,
    CONST_DROP_NOT_ALLOWED: CONST_DROP_NOT_ALLOWED,
    CONST_DROP_UNPINNED: CONST_DROP_UNPINNED
};

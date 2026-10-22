'use strict';

/**
 * DroneEngage UDP relay server entry point.
 *
 * Loads the configuration, checks kernel UDP buffer limits, creates the pair
 * engine and starts the S2S-authenticated wss control API that comm servers
 * use to open and manage pairs.
 */

const c_config = require('./js_config.js');
const c_kernelBuffers = require('./js_kernel_buffers.js');
const { RelayPairs } = require('./relay_pairs.js');
const { ControlServer } = require('./control_server.js');


function fn_log(p_text) {
    if (global.m_serverconfig.m_configuration.ignoreLog === true) return;
    console.log(new Date().toISOString() + ' ' + p_text);
}


async function fn_main() {
    const v_configFile = c_config.fn_configArg(process.argv.slice(2));
    const v_config = (v_configFile !== null) ? c_config.fn_loadConfigFile(v_configFile) : c_config.fn_loadConfig();

    fn_log('DroneEngage UDP relay ' + v_config.server_id + ' starting');
    c_kernelBuffers.checkAndFixKernelBuffers(v_config.udp_buffer_bytes, { log: fn_log });

    const v_pairs = new RelayPairs(v_config, {
        log: v_config.debug_logging === true ? fn_log : function () {}
    });
    v_pairs.on('closed', function (p_ev) {
        fn_log('pair closed ' + p_ev.account + '/' + p_ev.unit + ' owner ' + p_ev.owner + ' reason ' + p_ev.reason);
    });
    v_pairs.on('recreated', function (p_ev) {
        fn_log('pair recreated ' + p_ev.account + '/' + p_ev.unit + ' reason ' + p_ev.reason + ' ready ' + p_ev.ready);
    });

    fn_log('udp_port_range ' + JSON.stringify(v_config.udp_port_range)
        + ' bind ' + v_config.udp_bind_ip + ' public_host ' + v_config.public_host);

    if (v_config.allow_fake_SSL === true) {
        fn_log('ATTENTION: allow_fake_SSL is true — use self-signed certificates only on trusted networks');
    }

    if (typeof v_config.state_file === 'string' && v_config.state_file.length > 0) {
        const v_res = await v_pairs.restore();
        fn_log('state_file ' + v_config.state_file + ': restored ' + v_res.restored + ' lease(s), '
            + v_res.moved + ' moved to new ports, ' + v_res.dropped + ' dropped');
    }

    const v_control = new ControlServer(v_config, v_pairs, { log: fn_log });
    let v_port;
    try {
        v_port = await v_control.start();
    } catch (e) {
        fn_log('ERROR: control server cannot start (fail closed): ' + e.message);
        v_pairs.shutdown();
        process.exit(1);
    }
    fn_log('control API ' + (v_config.enable_SSL === true ? 'wss' : 'ws') + '://'
        + v_config.server_ip + ':' + v_port + ' (S2S '
        + (v_config.s2s_cert_enabled === true ? 'Ed25519' : 'shared-secret HMAC') + ')');

    const fn_stop = function (p_signal) {
        fn_log('received ' + p_signal + ', shutting down');
        v_pairs.shutdown();
        v_control.stop().then(function () { process.exit(0); });
        setTimeout(function () { process.exit(0); }, 2000).unref();
    };
    process.on('SIGINT', fn_stop);
    process.on('SIGTERM', fn_stop);

    return v_pairs;
}


if (require.main === module) {
    fn_main();
}

module.exports = { fn_main: fn_main };

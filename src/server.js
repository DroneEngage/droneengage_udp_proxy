'use strict';

/**
 * DroneEngage UDP relay server entry point.
 *
 * Data plane only for now: loads the configuration, checks kernel UDP buffer
 * limits and creates the pair engine. The wss control API (S2S-authenticated
 * link from droneengage_server) arrives in TASK-51.
 */

const c_config = require('./js_config.js');
const c_kernelBuffers = require('./js_kernel_buffers.js');
const { RelayPairs } = require('./relay_pairs.js');


function fn_log(p_text) {
    if (global.m_serverconfig.m_configuration.ignoreLog === true) return;
    console.log(new Date().toISOString() + ' ' + p_text);
}


function fn_main() {
    const v_config = c_config.fn_loadConfig();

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

    // TODO(TASK-51): start src/control_server.js here, e.g.
    //   require('./control_server.js').fn_startControlServer(v_config, v_pairs);
    // Until then nothing holds the event loop open (the reaper timer is
    // unref'd), so keep the process alive explicitly.
    const v_keepAlive = setInterval(function () {}, 1 << 30);

    const fn_stop = function (p_signal) {
        fn_log('received ' + p_signal + ', shutting down');
        clearInterval(v_keepAlive);
        v_pairs.shutdown();
        process.exit(0);
    };
    process.on('SIGINT', fn_stop);
    process.on('SIGTERM', fn_stop);

    return v_pairs;
}


if (require.main === module) {
    fn_main();
}

module.exports = { fn_main: fn_main };

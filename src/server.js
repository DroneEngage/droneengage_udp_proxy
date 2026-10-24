'use strict';

/**
 * DroneEngage UDP relay server entry point.
 *
 * Loads the configuration, checks kernel UDP buffer limits, creates the pair
 * engine and starts the S2S-authenticated wss control API that comm servers
 * use to open and manage pairs.
 */

const v_pjson = require('../package.json');
const { Colors } = require('./js_colors.js');
const c_config = require('./js_config.js');
const c_kernelBuffers = require('./js_kernel_buffers.js');
const { RelayPairs } = require('./relay_pairs.js');
const { ControlServer } = require('./control_server.js');


function fn_displayHelp() {
    console.log("==================================");
    console.log(Colors.Bright + "DroneEngage UDP Relay Server version " + JSON.stringify(v_pjson.version) + Colors.Reset);
    console.log("----------------------------------");
    console.log("--config=config_filename config file ");
    console.log("-h help ");
    console.log("-v version");
    console.log("==================================");
}


function fn_displayInfo(p_config) {
    console.log("=============================================");
    console.log(Colors.Bright + "DE UDP Relay Server version " + JSON.stringify(v_pjson.version) + Colors.Reset);
    console.log("---------------------------------------------");
    console.log("Server Name  " + Colors.BSuccess + p_config.server_id + Colors.Reset);
    console.log("listening on ip: " + Colors.BSuccess + p_config.server_ip + Colors.Reset
        + " port: " + Colors.BSuccess + p_config.server_port + Colors.Reset);
    console.log("UDP bind ip: " + Colors.BSuccess + p_config.udp_bind_ip + Colors.Reset
        + " public host: " + Colors.BSuccess + p_config.public_host + Colors.Reset
        + " port range: " + Colors.BSuccess + JSON.stringify(p_config.udp_port_range) + Colors.Reset);
    if (p_config.enable_SSL === true) {
        console.log("control API SSL: " + Colors.BSuccess + 'enabled' + Colors.Reset
            + (p_config.allow_fake_SSL === true ? Colors.BFgYellow + ' (self-signed certificates allowed)' + Colors.Reset : ''));
    }
    console.log("logging is " + Colors.BFgYellow + (p_config.ignoreLog === true ? 'disabled' : 'enabled') + Colors.Reset);
    console.log("Datetime: %s", new Date());
    console.log("=====================================================================");
}


/**
 * Parses -h/--help and -v/--version. --config=<file> is handled by
 * c_config.fn_configArg in fn_main.
 */
function fn_parseArgs(p_argv) {
    const v_argv = p_argv || [];
    if (v_argv.indexOf('-h') !== -1 || v_argv.indexOf('--help') !== -1) {
        fn_displayHelp();
        process.exit(0);
    }
    if (v_argv.indexOf('-v') !== -1 || v_argv.indexOf('--version') !== -1) {
        console.log("DroneEngage UDP Relay Server version: " + JSON.stringify(v_pjson.version));
        process.exit(0);
    }
}


/**
 * Single log channel shared with the engine modules. A leading
 * 'WARNING:'/'ATTENTION:'/'ERROR:' in the message selects the level so the
 * modules' plain `log` dep still produces leveled, colored output.
 */
function fn_log(p_text) {
    if (global.m_serverconfig.m_configuration.ignoreLog === true) return;
    let v_tag = Colors.BSuccess + '[INFO]' + Colors.Reset;
    let v_text = String(p_text);
    const v_colon = v_text.indexOf(':');
    const v_head = v_colon === -1 ? '' : v_text.slice(0, v_colon);
    if (v_head === 'WARNING' || v_head === 'ATTENTION') {
        v_tag = Colors.FgYellow + '[WARN]' + Colors.Reset;
        v_text = v_text.slice(v_colon + 1).trim();
    } else if (v_head === 'ERROR') {
        v_tag = Colors.Error + '[ERROR]' + Colors.Reset;
        v_text = v_text.slice(v_colon + 1).trim();
    }
    console.log(new Date().toISOString() + ' ' + v_tag + ' ' + v_text);
}


async function fn_main() {
    fn_parseArgs(process.argv.slice(2));
    const v_configFile = c_config.fn_configArg(process.argv.slice(2));
    const v_config = (v_configFile !== null) ? c_config.fn_loadConfigFile(v_configFile) : c_config.fn_loadConfig();

    fn_displayInfo(v_config);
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

    if (v_config.allow_fake_SSL === true) {
        fn_log('WARNING: allow_fake_SSL is true — use self-signed certificates only on trusted networks');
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
    console.log(Colors.Success + '[OK]' + Colors.Reset + ' control API '
        + (v_config.enable_SSL === true ? 'wss' : 'ws') + '://'
        + Colors.BSuccess + v_config.server_ip + ':' + v_port + Colors.Reset + ' (S2S '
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

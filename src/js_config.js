'use strict';

/**
 * Loads server.config (JSON with // and block comments), deep-merges
 * server.config.local on top if present, and exposes the result as
 * global.m_serverconfig.m_configuration like the other DroneEngage servers.
 * `--config=<file>` on the command line loads that file instead (and
 * `<file>.local` on top if present), e.g. for the simulator or tests.
 */

const fs = require('fs');
const path = require('path');

const CONST_DEFAULT_DIR = path.join(__dirname, '..');
const CONST_CONFIG_FILE = 'server.config';
const CONST_LOCAL_CONFIG_FILE = 'server.config.local';


/**
 * Removes // and /* *\/ comments while leaving string contents untouched
 * (so "http://..." values survive).
 */
function fn_stripComments(p_text) {
    let v_out = '';
    let v_inString = false;
    let i = 0;
    while (i < p_text.length) {
        const c = p_text[i];
        const n = p_text[i + 1];
        if (v_inString) {
            v_out += c;
            if (c === '\\') {
                v_out += (n === undefined ? '' : n);
                i += 2;
                continue;
            }
            if (c === '"') v_inString = false;
            i += 1;
            continue;
        }
        if (c === '"') {
            v_inString = true;
            v_out += c;
            i += 1;
            continue;
        }
        if (c === '/' && n === '/') {
            while (i < p_text.length && p_text[i] !== '\n') i += 1;
            continue;
        }
        if (c === '/' && n === '*') {
            i += 2;
            while (i < p_text.length && !(p_text[i] === '*' && p_text[i + 1] === '/')) i += 1;
            i += 2;
            continue;
        }
        v_out += c;
        i += 1;
    }
    return v_out;
}


function fn_isPlainObject(p_value) {
    return p_value !== null && typeof p_value === 'object' && !Array.isArray(p_value);
}


/**
 * Deep-merges p_override into p_base. Objects merge recursively; arrays and
 * scalars are replaced.
 */
function fn_deepMerge(p_base, p_override) {
    const v_out = Object.assign({}, p_base);
    Object.keys(p_override).forEach(function (k) {
        if (fn_isPlainObject(v_out[k]) && fn_isPlainObject(p_override[k])) {
            v_out[k] = fn_deepMerge(v_out[k], p_override[k]);
        } else {
            v_out[k] = p_override[k];
        }
    });
    return v_out;
}


function fn_parseFile(p_file) {
    const v_text = fs.readFileSync(p_file, 'utf8');
    try {
        return JSON.parse(fn_stripComments(v_text));
    } catch (e) {
        throw new Error('invalid config file ' + p_file + ': ' + e.message);
    }
}


/**
 * Loads the configuration from p_dir (defaults to the repo root) and
 * publishes it on global.m_serverconfig.
 */
function fn_loadConfig(p_dir) {
    const v_dir = p_dir || CONST_DEFAULT_DIR;
    let v_config = fn_parseFile(path.join(v_dir, CONST_CONFIG_FILE));
    const v_localFile = path.join(v_dir, CONST_LOCAL_CONFIG_FILE);
    if (fs.existsSync(v_localFile)) {
        v_config = fn_deepMerge(v_config, fn_parseFile(v_localFile));
    }
    global.m_serverconfig = { m_configuration: v_config };
    return v_config;
}


/**
 * Loads an explicit config file (and `<file>.local` if present).
 */
function fn_loadConfigFile(p_file) {
    const v_file = path.resolve(p_file);
    let v_config = fn_parseFile(v_file);
    if (fs.existsSync(v_file + '.local')) {
        v_config = fn_deepMerge(v_config, fn_parseFile(v_file + '.local'));
    }
    global.m_serverconfig = { m_configuration: v_config };
    return v_config;
}


/**
 * `--config=<file>` from p_argv, or null.
 */
function fn_configArg(p_argv) {
    for (const v_arg of (p_argv || [])) {
        if (v_arg.startsWith('--config=')) return v_arg.slice('--config='.length);
    }
    return null;
}


module.exports = {
    fn_loadConfig: fn_loadConfig,
    fn_loadConfigFile: fn_loadConfigFile,
    fn_configArg: fn_configArg,
    fn_stripComments: fn_stripComments,
    fn_deepMerge: fn_deepMerge
};

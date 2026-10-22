#!/usr/bin/env bash
# Runs the DroneEngage UDP relay server from this checkout.
#   scripts/run_relay.sh                      uses server.config (+ server.config.local)
#   scripts/run_relay.sh /path/relay.config   uses that file (+ <file>.local)
# The S2S shared secret comes from s2s_shared_secret_file (generated on first
# start, mode 600) or from the de_s2s_shared_secret environment variable.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ ! -d node_modules/ws ]; then
    npm install --omit=dev
fi

if [ $# -ge 1 ]; then
    exec node src/server.js "--config=$1"
fi
exec node src/server.js

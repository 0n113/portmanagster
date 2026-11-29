#!/bin/sh
# Enroll this computer at a portmanagster management server, unless it is
# enrolled already. Exit: 0 enrolled (now or before), 1 failed, 2 missing
# values or enrolled at another server.
# Env: SERVER, TOKEN, SERVER_FP, POLICY_KEY_FP, OFFLINE_KEY_FP (optional),
#      CORE (binary path). The values come from `portmanagster-server token
#      create`; a token with --uses N enrolls a group of computers.
CORE="${CORE:-/usr/lib/portmaster/portmaster-core}"

if [ -z "$SERVER" ] || [ -z "$TOKEN" ] || [ -z "$SERVER_FP" ] || [ -z "$POLICY_KEY_FP" ]; then
    echo "set SERVER, TOKEN, SERVER_FP and POLICY_KEY_FP"
    exit 2
fi
if [ ! -x "$CORE" ]; then
    echo "portmaster-core not found at $CORE"
    exit 1
fi

status="$("$CORE" manage status)" || { echo "cannot read the management status: $status"; exit 1; }
if printf '%s\n' "$status" | grep -q '"enrolled": *true'; then
    if printf '%s\n' "$status" | grep -qF "\"server\": \"$SERVER\""; then
        echo "already enrolled at $SERVER"
        exit 0
    fi
    echo "enrolled at another server; run 'portmaster-core manage leave' first"
    printf '%s\n' "$status" | grep '"server"'
    exit 2
fi

set -- manage enroll --server "$SERVER" --server-fp "$SERVER_FP" --policy-key-fp "$POLICY_KEY_FP"
[ -n "$OFFLINE_KEY_FP" ] && set -- "$@" --offline-key-fp "$OFFLINE_KEY_FP"
# The token goes in the environment, not on the command line.
PORTMASTER_ENROLL_TOKEN="$TOKEN" "$CORE" "$@"
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "enrollment failed (exit $rc)"
    exit 1
fi
echo "enrolled at $SERVER"
exit 0

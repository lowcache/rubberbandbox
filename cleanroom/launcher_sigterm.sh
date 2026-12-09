#!/usr/bin/env bash
# SIGTERM to the bundle's launcher pid, the only pid a supervisor or an MCP client holds, must reach the
# program: a foreground core stops and takes llama-server with it, and an arm stops. The core an arm
# spawned is detached on purpose (shared by every session) and must survive its arm.
set -uo pipefail
FAILURES=0
pass() { echo "PASS $1 ${*:2}"; }
fail() { echo "FAIL $1 ${*:2}"; FAILURES=$((FAILURES + 1)); }

[[ -e /nix ]] && { fail no_nix "/nix exists"; exit 1; }
pass no_nix "/nix does not exist"

H="${RBB_CHECK_HOME:-/home/tester}"
BIN="$H/bin/rbb"; WORK="$H/work"; KEYS="$H/keys"
mkdir -p "$H/bin" "$WORK" && mkdir -p -m 0700 "$KEYS"
cp "$H/rbb" "$BIN" && chmod 0755 "$BIN" || { fail bundle_copy "copy failed"; exit 1; }

setup() {  # setup NAME -> config path
    local d="$H/$1" s="/tmp/rbb-$(id -u)/$1"
    mkdir -p "$d" && mkdir -p -m 0700 "$s"
    python3 -c 'import os,sys; fd=os.open(sys.argv[1], os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600); os.write(fd, (os.urandom(32).hex()+"\n").encode())' "$KEYS/$1.key"
    cat > "$d/core.toml" <<EOF
state_dir = "$d/state"
key = "file:$KEYS/$1.key"
socket = "$s/agent.sock"
admin_socket = "$s/admin.sock"
packs = ["messaging"]
allow_unmeasured = false

[clerk]
kind = "bundled"
EOF
    timeout 900 "$BIN" init --config "$d/core.toml" >"$WORK/$1-init.out" 2>&1 || { cat "$WORK/$1-init.out"; fail "${1}_init" "init failed"; exit 1; }
    echo "$d/core.toml"
}

peer() { python3 -c 'import socket,struct,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print(struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0])' "$1" 2>/dev/null; }
gone_within() { local pid=$1 secs=$2; for _ in $(seq $((secs * 5))); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.2; done; return 1; }
llama() { pgrep -f '[l]lama-server' | tr '\n' ' '; }

# 1. Foreground core: SIGTERM to the launcher.
CFG=$(setup fg); SOCK="/tmp/rbb-$(id -u)/fg/agent.sock"
"$BIN" core --config "$CFG" >"$WORK/fg-core.out" 2>&1 &
L=$!
for _ in $(seq 300); do [[ -S $SOCK ]] && break; sleep 1; done
CORE=$(peer "$SOCK"); LLAMA=$(llama)
[[ -n "$CORE" && -n "$LLAMA" ]] && pass fg_started "launcher $L, core $CORE, llama-server $LLAMA" || fail fg_started "core=$CORE llama=$LLAMA"
kill -TERM "$L"
if gone_within "$CORE" 20; then pass fg_core_stops "core $CORE exited after SIGTERM to launcher $L"
else fail fg_core_stops "core $CORE still alive 20 s after SIGTERM to launcher $L"; kill -TERM "$CORE"; gone_within "$CORE" 15; fi
sleep 2
[[ -z "$(llama)" ]] && pass fg_no_llama "no llama-server left" || { fail fg_no_llama "llama-server left: $(llama)"; pkill -KILL -f '[l]lama-server'; }
gone_within "$L" 5 && pass fg_launcher_gone "launcher $L exited" || fail fg_launcher_gone "launcher $L still alive"

# 2. Arm: SIGTERM to its launcher stops the arm; the core it spawned stays up.
CFG=$(setup arm); SOCK="/tmp/rbb-$(id -u)/arm/agent.sock"; FIFO="$WORK/arm.in"
mkfifo "$FIFO"
"$BIN" arm --config "$CFG" <"$FIFO" >"$WORK/arm.out" 2>"$WORK/arm.err" &
L=$!
exec 9>"$FIFO"  # hold stdin open: the arm must stop on the signal, not on end of input
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' >&9
for _ in $(seq 300); do grep -q '"id": *2' "$WORK/arm.out" 2>/dev/null && break; sleep 1; done
ARM=$(pgrep -f ' arm --config '"$CFG"'$' | while read -r p; do grep -qa python "/proc/$p/cmdline" && echo "$p"; done | head -1)
CORE=$(peer "$SOCK")
[[ -n "$ARM" && -n "$CORE" ]] && pass arm_started "launcher $L, arm $ARM, spawned core $CORE" || fail arm_started "arm=$ARM core=$CORE"
kill -TERM "$L"
if gone_within "$ARM" 20; then pass arm_stops "arm $ARM exited after SIGTERM to launcher $L"
else fail arm_stops "arm $ARM still alive 20 s after SIGTERM to launcher $L"; kill -TERM "$ARM"; fi
exec 9>&-
kill -0 "$CORE" 2>/dev/null && pass arm_core_survives "spawned core $CORE still serving (detached by design)" \
    || fail arm_core_survives "spawned core $CORE died with its arm"
kill -TERM "$CORE" 2>/dev/null; gone_within "$CORE" 20 || kill -KILL "$CORE"
sleep 2
[[ -z "$(llama)" ]] && pass arm_no_llama "no llama-server left" || { fail arm_no_llama "llama-server left: $(llama)"; pkill -KILL -f '[l]lama-server'; }

echo "RESULT $([[ $FAILURES -eq 0 ]] && echo PASS || echo "FAIL ($FAILURES)")"
exit $(( FAILURES > 0 ))

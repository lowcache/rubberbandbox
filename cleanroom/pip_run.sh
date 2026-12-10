#!/usr/bin/env bash
# Install path without Nix: pipx-install a wheel in a Debian container, `rbb clerk install` (real downloads,
# hash-pinned), then the same scripted rehearsal as check.sh against the installed rbb.
#   ./cleanroom/pip_run.sh WHEEL [CACHE_DIR]
# CACHE_DIR (optional) keeps ~/.local/share/rubberbandbox between runs; the installer re-verifies every file.
set -uo pipefail
[[ $# -ge 1 && -f "$1" ]] || { echo "usage: $0 WHEEL [CACHE_DIR]" >&2; exit 2; }
WHEEL_ABS="$(readlink -f "$1")"
WHEEL_NAME="$(basename "$WHEEL_ABS")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="rbb-cleanroom-pip:latest"
docker build -q -t "$IMAGE_TAG" -f "$SCRIPT_DIR/Dockerfile.pip" "$SCRIPT_DIR" >/dev/null || { echo "FAIL docker_build"; exit 1; }
echo "PASS docker_build built $IMAGE_TAG"
CACHE_ARGS=()
if [[ $# -ge 2 ]]; then
    mkdir -p "$2" && chmod 0777 "$2"
    CACHE_ARGS=(-v "$(readlink -f "$2"):/home/tester/.local/share/rubberbandbox")
fi
docker run --rm --user 1000:1000 \
    -v "$WHEEL_ABS:/home/tester/$WHEEL_NAME:ro" "${CACHE_ARGS[@]}" \
    -e WHEEL_NAME="$WHEEL_NAME" \
    "$IMAGE_TAG" /bin/bash -c '
        set -uo pipefail
        [[ -e /nix ]] && { echo "FAIL no_nix /nix exists"; exit 1; }
        pipx install "/home/tester/$WHEEL_NAME" >/tmp/pipx.log 2>&1 || { echo "FAIL pipx_install"; cat /tmp/pipx.log; exit 1; }
        echo "PASS pipx_install $(rbb --help >/dev/null && echo rbb-on-path)"
        t0=$(date +%s)
        rbb clerk install > /tmp/clerk.log 2>&1 || { echo "FAIL clerk_install"; cat /tmp/clerk.log; exit 1; }
        echo "PASS clerk_install $(( $(date +%s) - t0 ))s: $(tail -n1 /tmp/clerk.log)"
        export RBB_BIN="$(command -v rbb)" RBB_GGUF_ROOT=/home/tester/.local/share/rubberbandbox
        exec /home/tester/cleanroom/check.sh
    '

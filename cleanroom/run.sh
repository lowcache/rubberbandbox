#!/usr/bin/env bash
set -uo pipefail

usage() {
    echo "usage: $0 BUNDLE [check.sh|hostile_env.sh|launcher_sigterm.sh]" >&2
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "FAIL bundle_arg expected the path to the rbb arx bundle, and optionally the check to run"
    usage
    exit 2
fi

BUNDLE_PATH="$1"
CHECK="${2:-check.sh}"
if [[ "$CHECK" != check.sh && "$CHECK" != hostile_env.sh && "$CHECK" != launcher_sigterm.sh ]]; then
    usage
    exit 2
fi
if [[ ! -f "$BUNDLE_PATH" ]]; then
    echo "FAIL bundle_arg bundle file not found: $BUNDLE_PATH"
    exit 1
fi

BUNDLE_ABS="$(readlink -f "$BUNDLE_PATH")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="rbb-cleanroom:latest"

BUILD_LOG="$(mktemp)"
cleanup() {
    rm -f "$BUILD_LOG"
}
trap cleanup EXIT

if docker build -t "$IMAGE_TAG" "$SCRIPT_DIR" >"$BUILD_LOG" 2>&1; then
    echo "PASS docker_build built $IMAGE_TAG"
else
    echo "FAIL docker_build image build failed"
    cat "$BUILD_LOG" >&2
    exit 1
fi

# Unconfined seccomp and apparmor are required so arx's nix-user-chroot can
# create unprivileged user namespaces inside the container.
rc=0
docker run --rm \
    --user 1000:1000 \
    --security-opt seccomp=unconfined \
    --security-opt apparmor=unconfined \
    -v "$BUNDLE_ABS:/home/tester/rbb:ro" \
    -e CHECK="$CHECK" \
    "$IMAGE_TAG" \
    /bin/bash -c '
        if [[ -e /nix ]]; then
            echo "FAIL no_nix /nix exists in container before $CHECK"
            exit 1
        fi
        exec "/home/tester/cleanroom/$CHECK"
    ' || rc=$?

if [[ $rc -ne 0 ]]; then
    if [[ $rc -eq 125 || $rc -eq 126 || $rc -eq 127 ]]; then
        echo "FAIL docker_run container failed to start (exit=$rc)"
    fi
    exit "$rc"
fi

exit 0

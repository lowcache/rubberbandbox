#!/usr/bin/env bash
# Mount test: a model in opencode drives `extract` through the mounted rbb bundle, in a container with no /nix.
#   OPENROUTER_API_KEY=... ./mount_run.sh BUNDLE [MODEL]     (MODEL default: openrouter/google/gemini-3.5-flash-lite)
set -uo pipefail
[[ $# -ge 1 && -f "$1" ]] || { echo "usage: $0 BUNDLE [MODEL]" >&2; exit 2; }
: "${OPENROUTER_API_KEY:?OPENROUTER_API_KEY must be set}"
BUNDLE_ABS="$(readlink -f "$1")"
MODEL="${2:-openrouter/google/gemini-3.5-flash-lite}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${MOUNT_OUT:-$DIR/mount-out}"
mkdir -p "$OUT" && chmod 0777 "$OUT"  # the container runs as uid 1000

docker build -q -t rbb-cleanroom:latest "$DIR" >/dev/null || { echo "FAIL docker_build base image"; exit 1; }
docker build -q -t rbb-cleanroom-mount:latest -f "$DIR/Dockerfile.mount" "$DIR" >/dev/null \
    || { echo "FAIL docker_build mount image"; exit 1; }
echo "PASS docker_build rbb-cleanroom-mount:latest"

# seccomp/apparmor unconfined: arx's nix-user-chroot needs unprivileged user namespaces.
# The key goes in by name only (-e VAR), never on the command line.
docker run --rm --user 1000:1000 \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    -e OPENROUTER_API_KEY -e MODEL="$MODEL" \
    -v "$BUNDLE_ABS:/home/tester/rbb:ro" -v "$OUT:/home/tester/out" \
    rbb-cleanroom-mount:latest /home/tester/cleanroom/mount_check.sh

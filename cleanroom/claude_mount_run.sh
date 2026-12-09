#!/usr/bin/env bash
# Mount test with Claude Code: a Claude model drives `extract` through the mounted rbb bundle, in a
# container with no /nix.
#   CLAUDE_CODE_OAUTH_TOKEN_FILE=/path/to/token ./claude_mount_run.sh BUNDLE [MODEL]
# The token (from `claude setup-token`) is read from a file, or from CLAUDE_CODE_OAUTH_TOKEN if set, and
# reaches the container by name only (-e VAR), never on a command line. MODEL default: claude-haiku-5-5.
set -uo pipefail
[[ $# -ge 1 && -f "$1" ]] || { echo "usage: $0 BUNDLE [MODEL]" >&2; exit 2; }
if [[ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then
    f="${CLAUDE_CODE_OAUTH_TOKEN_FILE:?set CLAUDE_CODE_OAUTH_TOKEN or CLAUDE_CODE_OAUTH_TOKEN_FILE}"
    [[ "$(stat -c %a "$f")" =~ ^[46]00$ ]] || { echo "token file must be owner-only (0400 or 0600)" >&2; exit 2; }
    CLAUDE_CODE_OAUTH_TOKEN="$(tr -d '[:space:]' < "$f")"
fi
export CLAUDE_CODE_OAUTH_TOKEN
BUNDLE_ABS="$(readlink -f "$1")"
MODEL="${2:-claude-haiku-5-5}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${MOUNT_OUT:-$DIR/mount-out}"
mkdir -p "$OUT" && chmod 0777 "$OUT"  # the container runs as uid 1000

docker build -q -t rbb-cleanroom:latest "$DIR" >/dev/null || { echo "FAIL docker_build base image"; exit 1; }
docker build -q -t rbb-cleanroom-claude:latest -f "$DIR/Dockerfile.claude" "$DIR" >/dev/null \
    || { echo "FAIL docker_build claude image"; exit 1; }
echo "PASS docker_build rbb-cleanroom-claude:latest"

# seccomp/apparmor unconfined: arx's nix-user-chroot needs unprivileged user namespaces.
docker run --rm --user 1000:1000 \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    -e CLAUDE_CODE_OAUTH_TOKEN -e MODEL="$MODEL" \
    -v "$BUNDLE_ABS:/home/tester/rbb:ro" -v "$OUT:/home/tester/out" \
    rbb-cleanroom-claude:latest /home/tester/cleanroom/claude_mount_check.sh

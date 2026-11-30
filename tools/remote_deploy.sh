#!/usr/bin/env bash
set -euo pipefail

TARGET_HOST="${AW_TARGET_HOST:-${TARGET_HOST:-}}"
REMOTE_DIR="${AW_REMOTE_DIR:-awactiwow}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${AW_OUT_DIR:-$ROOT/dist-rpi-arm64}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

require_target_host() {
  [[ -n "$TARGET_HOST" ]] || {
    echo "Set AW_TARGET_HOST (or TARGET_HOST) to the authorized remote host." >&2
    exit 2
  }
}

do_build() {
  mkdir -p "$OUT_DIR"
  docker buildx build --platform linux/arm64 --target export --output "type=local,dest=$OUT_DIR" \
    -f "$ROOT/docker/Dockerfile.rpi-arm64" "$ROOT"
}

do_deploy() {
  require_target_host
  local bin="${AW_BINARY:-}"
  if [[ -z "$bin" && -x "$OUT_DIR/awactiwow" ]]; then
    bin="$OUT_DIR/awactiwow"
  fi
  [[ -n "$bin" ]] || {
    echo "Set AW_BINARY to a locally built target binary or run '$0 build' first." >&2
    exit 2
  }
  [[ -f "$bin" ]] || {
    echo "Target binary not found: $bin" >&2
    exit 2
  }

  local remote_q
  remote_q="$(printf '%q' "$REMOTE_DIR")"
  ssh "${SSH_OPTS[@]}" "$TARGET_HOST" "mkdir -p $remote_q && chmod 700 $remote_q"

  scp "${SSH_OPTS[@]}" "$bin" "$TARGET_HOST:$REMOTE_DIR/awactiwow"
  scp "${SSH_OPTS[@]}" \
    "$ROOT/tools/aw_activate.sh" \
    "$ROOT/tools/awctl.py" \
    "$ROOT/tools/bulletin_send.py" \
    "$TARGET_HOST:$REMOTE_DIR/"

  local bin_dir lib
  bin_dir="$(dirname "$bin")"
  local -a extra_libs=()
  local -a chmod_targets=(
    "$REMOTE_DIR/awactiwow"
    "$REMOTE_DIR/aw_activate.sh"
    "$REMOTE_DIR/awctl.py"
    "$REMOTE_DIR/bulletin_send.py"
  )
  for lib in libcrypto.so.3 libssl.so.3; do
    if [[ -f "$bin_dir/$lib" ]]; then
      extra_libs+=("$bin_dir/$lib")
      chmod_targets+=("$REMOTE_DIR/$lib")
    fi
  done
  if [[ "${#extra_libs[@]}" -gt 0 ]]; then
    scp "${SSH_OPTS[@]}" "${extra_libs[@]}" "$TARGET_HOST:$REMOTE_DIR/"
  fi

  local chmod_cmd="chmod 700 $remote_q && chmod 755"
  local target
  for target in "${chmod_targets[@]}"; do
    chmod_cmd+=" $(printf '%q' "$target")"
  done
  ssh "${SSH_OPTS[@]}" "$TARGET_HOST" "$chmod_cmd"
}

do_run() {
  require_target_host
  local remote="cd $(printf '%q' "$REMOTE_DIR") && ./aw_activate.sh"
  local arg
  for arg in "$@"; do
    remote+=" $(printf '%q' "$arg")"
  done
  ssh -tt "${SSH_OPTS[@]}" "$TARGET_HOST" "$remote"
}

case "${1:-help}" in
  build)
    do_build
    ;;
  deploy)
    do_deploy
    ;;
  run)
    shift
    do_run "$@"
    ;;
  *)
    echo "Usage: AW_TARGET_HOST=user@host $0 {build|deploy|run [args...]}" >&2
    exit 2
    ;;
esac

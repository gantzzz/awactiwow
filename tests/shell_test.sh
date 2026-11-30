#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

export XDG_RUNTIME_DIR="$TMP/runtime"
export AW_ACTIVATE_DRYRUN=1
mkdir -p "$XDG_RUNTIME_DIR" "$TMP/bin"

# 1. aw_activate.sh help and dry-run checks
"$ROOT/tools/aw_activate.sh" help >/dev/null 2>&1

pair_out="$("$ROOT/tools/aw_activate.sh" pair --dry-run 2>&1)"
grep -q "DRYRUN: would run: awactiwow control --adapter 0 --enter-pin" <<<"$pair_out"

resume_out="$("$ROOT/tools/aw_activate.sh" resume --dry-run 2>&1)"
grep -q "DRYRUN: would run: awactiwow control --adapter 0 --resume" <<<"$resume_out"

gpio_out="$("$ROOT/tools/aw_activate.sh" pair --rpi-gpio-reset --dry-run 2>&1)"
grep -q "DRYRUN: would run: awactiwow control --adapter 0 --enter-pin" <<<"$gpio_out"
! grep -q -- "--rpi-gpio-reset" <<<"$gpio_out"

[[ ! -e "$XDG_RUNTIME_DIR/awactiwow/ctl.sock" ]]

# 2. remote_deploy.sh help and missing-host exit status checks
set +e
"$ROOT/tools/remote_deploy.sh" help >/dev/null 2>&1
rc_help=$?
env -u AW_TARGET_HOST -u TARGET_HOST "$ROOT/tools/remote_deploy.sh" run status >/dev/null 2>&1
rc_nohost=$?
set -e
[[ "$rc_help" -eq 2 ]]
[[ "$rc_nohost" -eq 2 ]]

# 3. remote_deploy.sh run with mocked ssh (verifies no 'local:' outside function error)
cat > "$TMP/bin/ssh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" > "${AW_MOCK_SSH_LOG:?}"
exit 0
EOF
chmod +x "$TMP/bin/ssh"

export AW_MOCK_SSH_LOG="$TMP/ssh.log"
run_stderr="$TMP/remote_run.err"
PATH="$TMP/bin:$PATH" AW_TARGET_HOST="user@example.invalid" \
  "$ROOT/tools/remote_deploy.sh" run status 2>"$run_stderr"
! grep -q "local:" "$run_stderr"
grep -q "user@example.invalid" "$AW_MOCK_SSH_LOG"
grep -q "./aw_activate.sh status" "$AW_MOCK_SSH_LOG"

# 4. Syntax check all shell scripts
bash -n \
  "$ROOT/tools/aw_activate.sh" \
  "$ROOT/tools/remote_deploy.sh" \
  "$ROOT/tools/hygiene_check.sh" \
  "$ROOT/tests/shell_test.sh"

echo "Shell checks passed"

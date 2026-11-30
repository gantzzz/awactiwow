#!/bin/bash
# One-button Apple Watch pairing, activation and App Store account sync,
# run ON the Raspberry Pi.
#
#   ./aw_activate.sh               # fresh pairing (asks for the Watch PIN)
#   ./aw_activate.sh resume        # paired reconnect, no PIN
#   ./aw_activate.sh appstore      # read-only account inventory; asks for the Apple ID
#   ./aw_activate.sh appstore-add  # add only the missing App Store records, with read-back;
#                                  # asks for the Apple ID
#   ./aw_activate.sh status        # what is running now + the log tail
#   ./aw_activate.sh logs [-f]     # show (or follow) the live log; finished runs are kept
#                                  # in the private runtime directory (last 10)
#   ./aw_activate.sh stop          # teardown and leave the controller healthy
#   ./aw_activate.sh session-start # persistent console session + bulletin daemon
#                                  # (link stays up across probes; reconnects on drops)
#   ./aw_activate.sh wait-ready    # block until link_ready & Urgent-C lane are up
#   ./aw_activate.sh probe [...]   # send one bulletin probe; prints JSON verdict
#   ./aw_activate.sh session-stop  # end the persistent session cleanly
#   ./aw_activate.sh recover       # recover the BT controller if it looks wedged
#   ./aw_activate.sh selftest      # environment checks, no side effects
#   ./aw_activate.sh help          # this list
#
# The Apple ID for appstore/appstore-add is typed at the terminal: it never
# enters the shell history, the logs or the process list. For non-interactive
# use set AW_APPSTORE_ACCOUNT_FILE to a file with one appleID=... line.
# AW_ACTIVATE_DRYRUN=1 (or --dry-run after a verb) prints the plan only.
# Pass --rpi-gpio-reset (or RPI_GPIO_RESET=1) on a compatible Raspberry Pi to
# pulse BT_REG_ON (GPIO 42) during controller recovery.
#
# Everything happens here: the controller is recovered without a reboot, the
# console is launched detached behind a FIFO, the PIN and the Apple ID are
# read from this terminal, and the run is streamed until it finishes with a
# verdict and the console's exit code.
#
# Console and launcher logs are kept in this user's private runtime directory.
set -u

SELF="${BASH_SOURCE[0]}"
DIR="$(cd "$(dirname "$SELF")" && pwd)"
SELF="$DIR/$(basename "$SELF")"
cd "$DIR" || { printf 'cannot enter install directory: %s\n' "$DIR" >&2; exit 1; }
BIN="$DIR/awactiwow"
RUNTIME_BASE="${XDG_RUNTIME_DIR:-/tmp/awactiwow-$(id -u)}"
RUNDIR="$RUNTIME_BASE/runs"
mkdir -p "$RUNTIME_BASE" "$RUNDIR" "$RUNTIME_BASE/awactiwow"
chmod 700 "$RUNTIME_BASE" "$RUNDIR" "$RUNTIME_BASE/awactiwow"
LOG="$RUNTIME_BASE/console-live.log"
ALLLOG="$RUNTIME_BASE/console-all.log"
FIFO="$RUNTIME_BASE/aw-pin.fifo"
ADAPTER="${ADAPTER:-0}"
SESSION_LOG="$RUNTIME_BASE/aw-session.log"
DAEMON_LOG="$RUNTIME_BASE/aw-bulletin-daemon.log"
DAEMON_SOCK="$RUNTIME_BASE/awactiwow/bulletin.sock"
CTL_SOCKET="$RUNTIME_BASE/awactiwow/ctl.sock"
EVENTS_LOG="$RUNTIME_BASE/aw-bulletin-events.jsonl"
export AW_CTL_SOCKET="$CTL_SOCKET"
export AW_BULLETIN_SOCKET="$DAEMON_SOCK"
export AW_BULLETIN_EVENTS="$EVENTS_LOG"

RPI_GPIO_RESET="${RPI_GPIO_RESET:-0}"
_filtered_args=()
for _arg in "$@"; do
  if [[ "$_arg" == "--rpi-gpio-reset" ]]; then
    RPI_GPIO_RESET=1
  else
    _filtered_args+=("$_arg")
  fi
done
set -- "${_filtered_args[@]+"${_filtered_args[@]}"}"
unset _filtered_args _arg

say() {
  printf '%s\n' "$*" >&2
  printf '%s\n' "$*" >> "$ALLLOG" 2>/dev/null
}

usage() {
  sed -n '2,30p' "$SELF" | sed 's/^# \{0,1\}//' >&2
}

# Optional BT_REG_ON (GPIO 42) power-cycle + fresh HCI UART/service restart when
# RPI_GPIO_RESET=1 or --rpi-gpio-reset is enabled.
recover_controller() {
  local force="${1:-false}"
  if [[ "$force" != true ]] && hciconfig "hci${ADAPTER}" 2>/dev/null | grep -q "UP RUNNING"; then
    return 0
  fi
  for attempt in 1 2; do
    if [[ "${RPI_GPIO_RESET:-0}" == 1 ]]; then
      say "controller recovery (attempt $attempt): power-cycling BT_REG_ON (GPIO 42)"
      sudo raspi-gpio set 42 op dl 2>/dev/null
      sleep 3
      sudo raspi-gpio set 42 op dh 2>/dev/null
      sleep 3
    else
      say "controller recovery (attempt $attempt): restarting Bluetooth UART/service for hci${ADAPTER}"
    fi
    sudo systemctl restart hciuart 2>/dev/null
    sleep 2
    sudo systemctl restart bluetooth 2>/dev/null
    for tick in $(seq 1 15); do
      sudo hciconfig "hci${ADAPTER}" up 2>/dev/null
      hciconfig "hci${ADAPTER}" 2>/dev/null | grep -q "UP RUNNING" && return 0
      sleep 2
    done
  done
  hciconfig "hci${ADAPTER}" 2>/dev/null | grep -q "UP RUNNING"
}

start_bluetooth_service() {
  sudo systemctl restart bluetooth || return 1
  for tick in $(seq 1 15); do
    if sudo systemctl is-active --quiet bluetooth; then
      sudo hciconfig "hci${ADAPTER}" up 2>/dev/null || true
      if hciconfig "hci${ADAPTER}" 2>/dev/null | grep -q "UP RUNNING"; then
        return 0
      fi
    fi
    sleep 2
  done
  return 1
}

is_awactiwow_pid() {
  local pid="$1" comm=""
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  if [ -r "/proc/$pid/comm" ]; then
    comm="$(tr -d '\r\n' < "/proc/$pid/comm" 2>/dev/null || true)"
  else
    comm="$(ps -o comm= -p "$pid" 2>/dev/null | awk 'NR==1{print $1}')"
    comm="${comm##*/}"
  fi
  [[ "$comm" == "awactiwow" ]]
}

teardown() {
  if [ -r "$RUNTIME_BASE/daemon.pid" ]; then
    local dpid owner
    dpid="$(cat "$RUNTIME_BASE/daemon.pid")"
    owner="$(ps -o uid= -p "$dpid" 2>/dev/null | tr -d ' ')"
    if [[ "$dpid" =~ ^[0-9]+$ && "$owner" == "$(id -u)" ]]; then
      kill -TERM "$dpid" 2>/dev/null || true
    fi
  fi
  if [ -r "$RUNTIME_BASE/aw.pid" ]; then
    local aw_pid
    aw_pid="$(cat "$RUNTIME_BASE/aw.pid")"
    if is_awactiwow_pid "$aw_pid"; then
      sudo kill -TERM "$aw_pid" 2>/dev/null || true
      for _ in $(seq 1 10); do
        is_awactiwow_pid "$aw_pid" || break
        sleep 0.2
      done
      if is_awactiwow_pid "$aw_pid"; then
        sudo kill -KILL "$aw_pid" 2>/dev/null || true
      fi
    fi
  fi
  if [ -r "$RUNTIME_BASE/console.pid" ]; then
    local cpid owner
    cpid="$(cat "$RUNTIME_BASE/console.pid")"
    owner="$(ps -o uid= -p "$cpid" 2>/dev/null | tr -d ' ')"
    if [[ "$cpid" =~ ^[0-9]+$ && "$owner" == "$(id -u)" ]]; then
      kill -TERM -- -"$cpid" 2>/dev/null || kill -TERM "$cpid" 2>/dev/null || true
    fi
  fi
  for _ in $(seq 1 10); do
    local running=false pid
    for pid_file in "$RUNTIME_BASE/daemon.pid" "$RUNTIME_BASE/console.pid"; do
      if [ -r "$pid_file" ]; then
        pid="$(cat "$pid_file")"
        if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then running=true; fi
      fi
    done
    [ "$running" = false ] && break
    sleep 0.2
  done
  rm -f "$DAEMON_SOCK" "$FIFO" "$RUNTIME_BASE/aw-bulletin.fifo" \
    "$RUNTIME_BASE/console.pid" "$RUNTIME_BASE/daemon.pid" "$RUNTIME_BASE/aw.pid" 2>/dev/null
}

status() {
  if [ -r "$RUNTIME_BASE/console.pid" ]; then say "console pid: $(cat "$RUNTIME_BASE/console.pid")"; fi
  if [ -r "$RUNTIME_BASE/aw.pid" ]; then say "awactiwow pid: $(cat "$RUNTIME_BASE/aw.pid")"; fi
  if [ -r "$RUNTIME_BASE/daemon.pid" ]; then say "daemon pid: $(cat "$RUNTIME_BASE/daemon.pid")"; fi
  if [ -S "$DAEMON_SOCK" ]; then
    say "--- bulletin daemon"
    python3 -u "$DIR/bulletin_send.py" status --socket "$DAEMON_SOCK" 2>&1 || true
  fi
  say "--- log tail"
  if [ -r "$SESSION_LOG" ]; then
    tail -25 "$SESSION_LOG"
  elif [ -r "$LOG" ]; then
    tail -25 "$LOG"
  else
    say "no run log at $SESSION_LOG or $LOG"
  fi
  if [ -d "$RUNDIR" ] && [ -n "$(ls -1 "$RUNDIR" 2>/dev/null)" ]; then
    say "--- recent finished runs (newest first, kept in $RUNDIR)"
    ls -1t "$RUNDIR" 2>/dev/null | head -5
  fi
}

verdict() {
  local log="$1"
  say ""
  say "================ RESULT ================"
  grep -Fq "ACTIVATION CONFIRMED" "$log" && say "activation ............ confirmed by the Watch"
  grep -Fq "NANO SETUP PASS" "$log" && say "registry exchange ..... PAIRING_TRANSPORT_COMPLETE"
  grep -Fq "COMMIT IS PAIRED AUTHORIZED" "$log" && say "IsPaired commit ....... AUTHORIZED"
  grep -Fq "ACTIVATION PROXY TX: kind=SESSION" "$log" && say "Albert drmHandshake ... HTTP 200"
  grep -Fq "ACTIVATION PROXY TX: kind=ACTIVATION" "$log" && say "Albert deviceActivation HTTP 200"
  if grep -Fq "INITIAL SYNC RESPONSE RX: correlated=1" "$log" && \
      grep -Fq "PAIREDSYNC TX: domain=com.apple.pairedsync" "$log" && \
      grep -Fq "PAIREDSYNC TX: domain=com.apple.nanoprefsyncd" "$log" && \
      grep -Fq "POST-COMMIT TX: PBBridge UpdateSyncProgress" "$log"; then
    say "setup traffic ........ initial sync + pairedsync + progress sent (not Watch-completion proof)"
  fi
  grep -Fq "NANO RX: the Watch reported isSetup=true" "$log" && say "isSetup .............. observed from the Watch"
  if grep -Fq "SETUP CURSOR: setup_complete" "$log"; then
    say "setup cursor ......... setup_complete"
  elif grep -Fq "ACTIVATION CONFIRMED" "$log"; then
    say "setup completion ..... NOT OBSERVED; inspect the Watch"
  fi
  grep -Fq "SETUP COMPLETE: waiting for the physical Clock observation" "$log" && \
    say "clock check .......... still requires physical Watch confirmation"
  grep -Fq "IDS SESSION DEAD" "$log" && say "session ............... DEAD (the Watch dropped every lane)"
  grep -Fq "IDS TX STALL" "$log" && say "tx stall .............. DETECTED (frames unacknowledged; stage ended early)"
  grep -Fq "STALE FLOW RESET" "$log" && say "stale resets .......... $(grep -oE 'fired [0-9]+' "$log" | awk '{s+=$2} END{print s+0}')"
  grep -Fq "No complete setup beacon" "$log" && say "beacon ................ NOT FOUND (the Watch must be on the pairing sphere)"
  grep -Fq "PAIRED RECONNECT: activation is confirmed" "$log" && say "link .................. closed by the Watch after activation (normal)"
  grep -Fq 'COMMAND_EXIT_CODE="0"' "$log" && say "console exit .......... 0"
  if grep -Fq "APPSTORE SYNC: COMPLETE" "$log"; then
    say "app store sync ......... $(grep -F 'APPSTORE SYNC: COMPLETE' "$log" | tail -1 | sed 's/^APPSTORE SYNC: COMPLETE //')"
    say "next .................. on the Watch: App Store -> app -> Get -> enter the Apple ID password on the Watch"
  fi
  if grep -Fq "APPSTORE SYNC: FAILED" "$log"; then
    say "app store sync ......... FAILED: $(grep -F 'APPSTORE SYNC: FAILED' "$log" | tail -1 | sed 's/^APPSTORE SYNC: FAILED //')"
  fi
  say "App Store sign-in ..... manual on the Watch; not confirmed by this run"
  say "log: $log  (finished runs are archived in $RUNDIR)"
  say "========================================"
}

report_exit_code() {
  local log="$1" code
  code="$(sed -n 's/.*COMMAND_EXIT_CODE="\([0-9][0-9]*\)".*/\1/p' "$log" | tail -1)"
  case "$code" in
    0) exit 0 ;;
    "") say "the run produced no exit code; treating it as a failure"; exit 1 ;;
    75) say "console exit code: 75 (the Watch closed the link early; rerun appstore-add)"; exit 75 ;;
    *) say "console exit code: $code"; exit "$code" ;;
  esac
}

launch_console() {
  local log_path="$1"
  local args_str="$2"
  rm -f "$FIFO" "$RUNTIME_BASE/aw.pid"
  mkfifo -m 600 "$FIFO"
  : > "$log_path" && chmod 600 "$log_path"
  : >> "$ALLLOG" && chmod 600 "$ALLLOG"
  : > "$RUNTIME_BASE/aw.pid" && chmod 600 "$RUNTIME_BASE/aw.pid"
  local -a extra_args=()
  read -r -a extra_args <<< "$args_str"
  local inner_cmd
  inner_cmd="$(printf '%q ' sudo sh -c 'echo $$ > "$1"; shift; exec "$@"' _ \
    "$RUNTIME_BASE/aw.pid" env "AW_CTL_SOCKET=$CTL_SOCKET" "$BIN" \
    --log-file "$ALLLOG" --control-socket "$CTL_SOCKET" \
    control --adapter "$ADAPTER" "${extra_args[@]+"${extra_args[@]}"}")"
  setsid nohup bash -c '
    fifo="$1"
    log_file="$2"
    cmd="$3"
    exec 3<>"$fifo"
    exec script -qefc "$cmd" "$log_file" <&3
  ' _ "$FIFO" "$log_path" "$inner_cmd" >/dev/null 2>&1 &
  echo $! > "$RUNTIME_BASE/console.pid"
}

start_run() {
  local args="$1"
  # Keep the previous run for post-mortems before the new one truncates it.
  if [ -s "$LOG" ]; then
    mkdir -p "$RUNDIR"
    cp "$LOG" "$RUNDIR/run-$(date +%Y%m%d-%H%M%S).log" 2>/dev/null || true
    ls -1t "$RUNDIR"/run-*.log 2>/dev/null | tail -n +11 | xargs -r rm -f
  fi
  say "launching: awactiwow control --adapter $ADAPTER $args"
  launch_console "$LOG" "$args"
  sleep 2
}

wait_for_pin() {
  local i line seen="" last_print=0 now_epoch
  for i in $(seq 1 45); do
    if grep -q "PIN required" "$LOG" 2>/dev/null; then
      return 0
    fi
    line="$(grep -E 'PAIRING PROGRESS|IKE control SA started|LE connection established|BT_CL version|Setup beacon|SETUP BEACON' \
              "$LOG" 2>/dev/null | tail -1)"
    now_epoch="$(date +%s)"
    if [ -n "$line" ] && [ "$line" != "$seen" ] && [ $((now_epoch - last_print)) -ge 6 ]; then
      seen="$line"
      last_print="$now_epoch"
      say "  [$((i * 2))s] $line"
    fi
    sleep 2
  done
  return 1
}

stream_until_exit() {
  local log="$1"
  tail -n +1 -F "$log" 2>/dev/null &
  local tail_pid=$!
  while [ -r "$RUNTIME_BASE/console.pid" ] && kill -0 "$(cat "$RUNTIME_BASE/console.pid")" 2>/dev/null; do sleep 3; done
  kill "$tail_pid" 2>/dev/null
  wait "$tail_pid" 2>/dev/null || true
  rm -f "$RUNTIME_BASE/console.pid"
}

# The Apple ID for the App Store records. Typed here; staged in a 0600 temp
# file only for the run's duration and removed on exit. An explicit
# AW_APPSTORE_ACCOUNT_FILE skips the prompt entirely (non-interactive use),
# and is never echoed into logs or command history.
prepare_account_file() {
  if [[ -n "${AW_APPSTORE_ACCOUNT_FILE:-}" ]]; then
    ACCOUNT_FILE="$AW_APPSTORE_ACCOUNT_FILE"
    [ -r "$ACCOUNT_FILE" ] || { say "account file is not readable: $ACCOUNT_FILE"; exit 1; }
    say "using account file: $ACCOUNT_FILE (identifier value is never logged)"
    return 0
  fi
  local email="" tries=0
  say "The Apple ID is used only for the on-Watch records and is never logged."
  while :; do
    printf 'Apple ID (email or phone): ' >&2
    email=""
    IFS= read -r email || email=""
    [ -z "$email" ] && break
    case "$email" in
      *@*|+*) break ;;
    esac
    tries=$((tries + 1))
    if [ "$tries" -ge 3 ]; then
      say "still not an email or phone number; aborting without sending anything"
      exit 2
    fi
    say "that does not look like an email or phone number; try again"
  done
  if [ -z "$email" ]; then
    say "no identifier entered; set AW_APPSTORE_ACCOUNT_FILE or enter one interactively"
    exit 1
  fi
  ACCOUNT_TMP="$(mktemp "$RUNTIME_BASE/aw-account.XXXXXX")" || { say "cannot stage the identifier"; exit 1; }
  chmod 600 "$ACCOUNT_TMP"
  printf 'appleID=%s\n' "$email" > "$ACCOUNT_TMP"
  unset email
  trap 'rm -f "${ACCOUNT_TMP:-}"' EXIT
  ACCOUNT_FILE="$ACCOUNT_TMP"
  say "identifier captured; staged for this run only and removed on exit"
}

selftest() {
  local fail=0
  if [ -x "$BIN" ]; then say "ok    binary present"; else say "FAIL  binary missing: $BIN"; fail=1; fi
  if command -v hciconfig >/dev/null 2>&1; then say "ok    hciconfig"; else say "FAIL  hciconfig not found"; fail=1; fi
  if systemctl is-active --quiet bluetooth; then say "ok    bluetooth.service active"; else say "note  bluetooth.service inactive (a run restarts it)"; fi
  if hciconfig "hci${ADAPTER}" >/dev/null 2>&1 || sudo -n hciconfig "hci${ADAPTER}" >/dev/null 2>&1; then
    say "ok    adapter hci${ADAPTER} visible"
  else
    say "note  selected adapter not visible without a recovery cycle"
  fi
  if [ -e "$DIR/.awactiwow-bond" ]; then say "ok    stored bond present"; else say "note  no stored bond: run 'pair' first"; fi
  if sudo -n true >/dev/null 2>&1; then say "ok    sudo without password"; else say "note  sudo will ask for a password interactively"; fi
  return "$fail"
}

# Add a verb: extend this case, and pass arbitrary extra console flags after
# the verb (they are appended to the console arguments).
case "${1:-pair}" in
  status) status; exit 0 ;;
  session-start)
    if [ -r "$RUNTIME_BASE/console.pid" ] && kill -0 "$(cat "$RUNTIME_BASE/console.pid")" 2>/dev/null; then
      say "awactiwow is already running; refusing to start a second session"
      say "run '$0 status' to inspect it, or '$0 stop' to end it first"
      exit 1
    fi
    teardown
    recover_controller || { say "controller did not come back; run '$0 recover' or reboot the Pi"; exit 1; }
    if ! start_bluetooth_service; then
      say "bluetooth.service did not restore the adapter; power-cycling the controller once"
      recover_controller true || { say "controller did not come back; reboot the Pi and retry"; exit 1; }
      start_bluetooth_service || { say "bluetooth.service did not become ready after controller recovery"; exit 1; }
    fi
    teardown
    rm -f "$DAEMON_SOCK"
    say "launching persistent console: awactiwow control --adapter $ADAPTER --resume --persistent"
    launch_console "$SESSION_LOG" "--resume --persistent"
    sleep 2
    printf '=== session-start %s ===\n' "$(date -Iseconds)" >> "$DAEMON_LOG"
    AW_CTL_SOCKET="$CTL_SOCKET" AW_BULLETIN_SOCKET="$DAEMON_SOCK" AW_BULLETIN_EVENTS="$EVENTS_LOG" setsid nohup python3 -u "$DIR/bulletin_send.py" daemon --socket "$DAEMON_SOCK" --events "$EVENTS_LOG" --ctl-socket "$CTL_SOCKET" >> "$DAEMON_LOG" 2>&1 </dev/null &
    echo $! > "$RUNTIME_BASE/daemon.pid"
    for _ in $(seq 1 15); do
      [ -S "$DAEMON_SOCK" ] && break
      sleep 0.2
    done
    if [ ! -S "$DAEMON_SOCK" ]; then
      say "bulletin daemon did not start; check $DAEMON_LOG"
      teardown
      exit 1
    fi
    say "persistent session started"
    say "  console log: $SESSION_LOG"
    say "  daemon log:  $DAEMON_LOG"
    say "  daemon sock: $DAEMON_SOCK (use '$0 wait-ready' and '$0 probe ...')"
    say "  events log:  $EVENTS_LOG"
    exit 0
    ;;
  session-stop)
    if [ -S "$DAEMON_SOCK" ]; then
      python3 -u "$DIR/bulletin_send.py" quit --socket "$DAEMON_SOCK" >/dev/null 2>&1 || true
      sleep 1
    fi
    teardown
    sudo systemctl restart bluetooth 2>/dev/null
    say "persistent session stopped; controller left to BlueZ"
    exit 0
    ;;
  wait-ready)
    shift
    if [ ! -S "$DAEMON_SOCK" ]; then
      say "no bulletin daemon socket at $DAEMON_SOCK; run '$0 session-start' first"
      exit 1
    fi
    exec python3 -u "$DIR/bulletin_send.py" wait-ready --socket "$DAEMON_SOCK" "$@"
    ;;
  probe)
    shift
    if [ ! -S "$DAEMON_SOCK" ]; then
      say "no bulletin daemon socket at $DAEMON_SOCK; run '$0 session-start' first"
      exit 1
    fi
    exec python3 -u "$DIR/bulletin_send.py" probe --socket "$DAEMON_SOCK" "$@"
    ;;
  logs)
    if [ ! -r "$LOG" ]; then say "no run log at $LOG"; exit 1; fi
    if [[ "${2:-}" == "-f" || "${2:-}" == "--follow" ]]; then
      tail -n 40 -F "$LOG"
    else
      tail -n 60 "$LOG"
    fi
    exit 0
    ;;
  selftest) selftest; exit $? ;;
  help|-h|--help) usage; exit 0 ;;
  stop)
    # `teardown` sends signals only for an explicit operator-requested abort.
    if [ ! -r "$RUNTIME_BASE/console.pid" ] || ! kill -0 "$(cat "$RUNTIME_BASE/console.pid")" 2>/dev/null; then
      say "no running console process was found"
    fi
    teardown
    sudo systemctl restart bluetooth 2>/dev/null
    say "stopped; controller left to BlueZ"
    exit 0
    ;;
  pair|--pair) ARGS="--enter-pin" ;;
  resume|--resume) ARGS="--resume" ;;
  appstore|--appstore) ARGS="--resume --appstore" ;;
  appstore-add|--appstore-add) ARGS="--resume --appstore-add" ;;
  recover)
    if [ -r "$RUNTIME_BASE/console.pid" ] && kill -0 "$(cat "$RUNTIME_BASE/console.pid")" 2>/dev/null; then
      say "an awactiwow session is running; refusing to power-cycle its controller"
      say "inspect it with '$0 status'; use '$0 stop' only to intentionally abort"
      exit 1
    fi
    if recover_controller true; then
      say "controller is up"
      hciconfig "hci${ADAPTER}" 2>/dev/null | head -3
      exit 0
    fi
    say "controller did not come back; a reboot of the Pi is required"
    exit 1
    ;;
  *) usage; exit 2 ;;
esac

EXTRA=""
DRYRUN="${AW_ACTIVATE_DRYRUN:-}"
if [ "$#" -gt 1 ]; then
  shift
  EXTRA="$*"
  if [[ "$EXTRA" == *"--dry-run"* ]]; then
    DRYRUN=1
    EXTRA="${EXTRA//--dry-run/}"
  fi
  ARGS="$ARGS $EXTRA"
fi

# Pair, resume and appstore runs must not replace a live link. Only the PID
# recorded under this user's private runtime directory may be stopped.
if [ -r "$RUNTIME_BASE/console.pid" ] && kill -0 "$(cat "$RUNTIME_BASE/console.pid")" 2>/dev/null; then
  say "awactiwow is already running; refusing to replace or recover the live session"
  say "run '$0 status' to inspect it, or '$0 stop' only if you intend to abort it"
  exit 1
fi

if [[ "$ARGS" == *"--appstore"* ]]; then
  if [[ "$EXTRA" == *"--appstore-file"* ]]; then
    say "using the --appstore-file argument from the command line (value never logged)"
  else
    prepare_account_file
    ARGS="$ARGS --appstore-file $ACCOUNT_FILE"
  fi
  if [ ! -e "$DIR/.awactiwow-bond" ]; then
    say "note: no stored bond in $DIR; if the Watch is not paired yet, run '$0 pair' first"
  fi
fi

if [ "${DRYRUN:-}" = "1" ]; then
  say "DRYRUN: no controller, Watch or account interaction"
  say "DRYRUN: would run: awactiwow control --adapter $ADAPTER $ARGS"
  exit 0
fi

teardown
recover_controller || { say "controller did not come back; run '$0 recover' or reboot the Pi"; exit 1; }
if ! start_bluetooth_service; then
  say "bluetooth.service did not restore the adapter; power-cycling the controller once"
  recover_controller true || { say "controller did not come back; reboot the Pi and retry"; exit 1; }
  start_bluetooth_service || { say "bluetooth.service did not become ready after controller recovery"; exit 1; }
fi
start_run "$ARGS"

if [[ "$ARGS" == *"--enter-pin"* ]]; then
  say "pairing in progress. As soon as the Watch shows a six-digit code, type it below and press Enter (it can be typed right away)."
  if ! wait_for_pin; then
    say "no PIN prompt within 90 s. Recent log:"
    tail -25 "$LOG" 2>/dev/null
    verdict "$LOG"
    exit 1
  fi
  printf '\n========================================\n' >&2
  printf 'The Watch is showing the PIN. Type the six digits and press Enter.\n' >&2
  printf '(Input stays hidden by design; log noise around it does not affect typing.)\n' >&2
  printf 'PIN: ' >&2
  if ! IFS= read -r -s -t 600 PIN; then
    say "PIN entry timed out; no code was sent."
    unset PIN
    teardown
    verdict "$LOG"
    exit 1
  fi
  say ""
  if ! [[ "$PIN" =~ ^[0-9]{6}$ ]]; then
    say "that is not six digits; aborting without feeding anything"
    unset PIN
    teardown
    exit 1
  fi
  printf '%s\n' "$PIN" > "$FIFO"
  unset PIN
  say ""
  say "PIN accepted. Streaming the run log below (Ctrl-C stops watching, the run continues)"
fi

stream_until_exit "$LOG"
verdict "$LOG"
report_exit_code "$LOG"

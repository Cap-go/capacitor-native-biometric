#!/usr/bin/env bash
# Refs #147: capture emulator screenshots for PR proof (default vs confirmationRequired false).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$root/screenshots/pr-148}"
mkdir -p "$out"
apk="${2:-$root/example-app/android/app/build/outputs/apk/debug/app-debug.apk}"

if [ ! -f "$apk" ]; then
  echo "Missing APK at $apk. Run example:build and assembleDebug first." >&2
  exit 1
fi

export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/android-sdk}}"
export PATH="$ANDROID_SDK_ROOT/platform-tools:$ANDROID_SDK_ROOT/emulator:$PATH"

android_serial="${ANDROID_SERIAL:-}"
maestro_serial="${MAESTRO_DEVICE:-}"
if [ -n "$android_serial" ] && [ -n "$maestro_serial" ] && [ "$android_serial" != "$maestro_serial" ]; then
  echo "ANDROID_SERIAL ($android_serial) and MAESTRO_DEVICE ($maestro_serial) conflict" >&2
  exit 1
fi
resolved_serial="${maestro_serial:-$android_serial}"
# shellcheck source=emulator-target-guard.sh
source "$root/scripts/emulator-target-guard.sh"
resolved_serial="$(emulator_resolve_target_serial "$resolved_serial")" || exit 1
export ANDROID_SERIAL="$resolved_serial" MAESTRO_DEVICE="$resolved_serial" EMULATOR_GUARD_VERIFIED_SERIAL="$resolved_serial"
adb_cmd=(adb -s "$resolved_serial")

# Background fingerprint helper (and flow) of the flow in progress. Stopped and reaped on exit or
# TERM/INT so an early runner exit never leaves the helper sending touches until its own deadline.
active_pids=()
stop_active_children() {
  local pid
  for pid in ${active_pids[@]+"${active_pids[@]}"}; do
    kill -TERM "$pid" 2>/dev/null || true
    pkill -TERM -P "$pid" 2>/dev/null || true
  done
  for pid in ${active_pids[@]+"${active_pids[@]}"}; do
    wait "$pid" 2>/dev/null || true
  done
  active_pids=()
}
trap stop_active_children EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

screencap() {
  local name="$1"
  local dest="$out/$name.png"
  if ! "${adb_cmd[@]}" exec-out screencap -p >"$dest"; then
    echo "screencap failed for $name (adb exec-out screencap exited nonzero)" >&2
    rm -f "$dest"
    return 1
  fi
  if [ ! -s "$dest" ]; then
    echo "screencap produced an empty PNG for $name" >&2
    rm -f "$dest"
    return 1
  fi
  echo "Wrote $dest"
}

wait_for_boot() {
  timeout 300 bash -c 'until "${@}" shell service check package 2>/dev/null | grep -qE ": found$"; do sleep 2; done' _ "${adb_cmd[@]}"
}

capture_flow() {
  local label="$1"
  export BIOMETRIC_FINGER_TOUCH_DEBUG_DIR="$out/maestro-$label-debug"
  # Fresh debug directory per run so the finger touch gate only sees this run's prompt screenshot.
  rm -rf "$BIOMETRIC_FINGER_TOUCH_DEBUG_DIR"
  export BIOMETRIC_FINGER_TOUCH_GATE_SNAPSHOT="cr-$label-01-prompt"
  (exec bash "$root/scripts/biometric-prompt-finger-touch.sh") &
  local touch_pid=$!
  local rc=0
  # exec maestro so flow_pid is the CLI, not a subshell waiting on it.
  (exec maestro ${MAESTRO_DEVICE:+--device "$MAESTRO_DEVICE"} test "$root/.maestro/android-confirmation-required-$label.yaml" \
    --debug-output "$out/maestro-$label-debug") &
  local flow_pid=$!
  active_pids=("$flow_pid" "$touch_pid")
  wait "$flow_pid" || rc=$?
  active_pids=("$touch_pid")
  stop_active_children
  local cap_rc=0
  screencap "android-$label-after-flow" || cap_rc=$?
  if [ "$rc" -ne 0 ]; then
    return "$rc"
  fi
  return "$cap_rc"
}

chmod +x "$root/scripts/enroll-emulator-fingerprint.sh" "$root/scripts/biometric-prompt-finger-touch.sh" "$root/scripts/dismiss-emulator-system-dialogs.sh"

wait_for_boot
"${adb_cmd[@]}" uninstall app.capgo.plugin.NativeBiometric >/dev/null 2>&1 || true
"${adb_cmd[@]}" install -r "$apk"
bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
MAESTRO_ENROLL_LOG="$out/android-enroll-fingerprint.log" MAESTRO_ENROLL_UI_COPY="$out/android-enroll-ui-last.xml" \
  bash "$root/scripts/enroll-emulator-fingerprint.sh"

status=0
capture_flow "default" || status=1
capture_flow "false" || status=1
exit "$status"
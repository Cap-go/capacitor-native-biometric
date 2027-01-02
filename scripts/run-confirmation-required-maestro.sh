#!/usr/bin/env bash
# Refs #147: Maestro flows for confirmationRequired on the example app (Android).
#   scripts/run-confirmation-required-maestro.sh android <apk-path>
set -uo pipefail

platform="${1:?usage: run-confirmation-required-maestro.sh android <apk-path>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${MAESTRO_OUT:-$root/maestro-artifacts/confirmation-required-$platform}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
status=0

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

maestro_test_args() {
  local name="$1"
  MAESTRO_TEST_ARGS=(--format junit --output "$out/$name.xml" --debug-output "$out/$name-debug")
}

run_flow_with_finger_auth() {
  local name="$1"
  local flow_file="$2"
  local gate_shot=
  case "$flow_file" in
    *default*) gate_shot=cr-default-01-prompt ;;
    *false*) gate_shot=cr-false-01-prompt ;;
  esac
  export BIOMETRIC_FINGER_TOUCH_DEBUG_DIR="$out/$name-debug"
  # Fresh debug directory per run so the finger touch gate only sees this run's prompt screenshot.
  rm -rf "$BIOMETRIC_FINGER_TOUCH_DEBUG_DIR"
  export BIOMETRIC_FINGER_TOUCH_GATE_SNAPSHOT="$gate_shot"
  local flow="$root/.maestro/$flow_file"
  maestro_test_args "$name"
  (exec bash "$root/scripts/biometric-prompt-finger-touch.sh") &
  local touch_pid=$!
  # exec maestro so flow_pid is the CLI, not a function subshell waiting on it.
  (cd "$out" && exec maestro ${MAESTRO_DEVICE:+--device "$MAESTRO_DEVICE"} test "$flow" "${MAESTRO_TEST_ARGS[@]}" >"$out/$name.log" 2>&1) &
  local flow_pid=$!
  active_pids=("$flow_pid" "$touch_pid")
  local rc=0
  wait "$flow_pid" || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "PASS $name"
  else
    echo "FAIL $name (see $out/$name.log)"
  fi
  active_pids=("$touch_pid")
  stop_active_children
  return "$rc"
}

case "$platform" in
  android)
    apk="${2:?apk path required}"
    android_serial="${ANDROID_SERIAL:-}"
    maestro_serial="${MAESTRO_DEVICE:-}"
    if [ -n "$android_serial" ] && [ -n "$maestro_serial" ] && [ "$android_serial" != "$maestro_serial" ]; then
      echo "ANDROID_SERIAL ($android_serial) and MAESTRO_DEVICE ($maestro_serial) conflict" >&2
      exit 1
    fi
    resolved_serial="${maestro_serial:-$android_serial}"
    if [ -n "$resolved_serial" ]; then
      export ANDROID_SERIAL="$resolved_serial" MAESTRO_DEVICE="$resolved_serial"
    fi
    adb_pkg=(adb)
    [ -n "$resolved_serial" ] && adb_pkg+=(-s "$resolved_serial")
    if ! timeout 300 bash -c 'until "${@}" shell service check package 2>/dev/null | grep -qE ": found$"; do sleep 2; done' _ "${adb_pkg[@]}"; then
      echo "FAIL device boot wait timed out" >&2
      exit 1
    fi
    # shellcheck source=emulator-target-guard.sh
    source "$root/scripts/emulator-target-guard.sh"
    resolved_serial="$(emulator_resolve_target_serial "$resolved_serial")" || exit 1
    export ANDROID_SERIAL="$resolved_serial" MAESTRO_DEVICE="$resolved_serial" EMULATOR_GUARD_VERIFIED_SERIAL="$resolved_serial"
    adb_pkg=(adb -s "$resolved_serial")
    chmod +x "$root/scripts/enroll-emulator-fingerprint.sh" "$root/scripts/enroll-emulator-fingerprint-ui-fallback.sh" "$root/scripts/biometric-prompt-finger-touch.sh" "$root/scripts/dismiss-emulator-system-dialogs.sh"
    bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
    if ! MAESTRO_ENROLL_UI_COPY="$out/android-enroll-ui-last.xml" \
      bash "$root/scripts/enroll-emulator-fingerprint.sh" >"$out/android-enroll-fingerprint.log" 2>&1; then
      cp /tmp/cr-enroll-ui.xml "$out/android-enroll-ui-last.xml" 2>/dev/null || true
      echo "FAIL fingerprint enrollment (see $out/android-enroll-fingerprint.log)"
      exit 1
    fi
    "${adb_pkg[@]}" uninstall app.capgo.plugin.NativeBiometric >/dev/null 2>&1 || true
    "${adb_pkg[@]}" install "$apk" >"$out/android-install.log" 2>&1 || {
      echo "FAIL install $apk"
      exit 1
    }
    sleep 2
    export MAESTRO_DRIVER_STARTUP_TIMEOUT="${MAESTRO_DRIVER_STARTUP_TIMEOUT:-120000}"
    export MAESTRO_CLI_NO_ANALYTICS="${MAESTRO_CLI_NO_ANALYTICS:-1}"
    "${adb_pkg[@]}" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
    "${adb_pkg[@]}" shell input keyevent 3 >/dev/null 2>&1 || true
    for flow_file in android-confirmation-required-default.yaml android-confirmation-required-false.yaml; do
      name="android-${flow_file%.yaml}"
      if ! run_flow_with_finger_auth "$name" "$flow_file"; then
        status=1
      fi
      "${adb_pkg[@]}" shell am force-stop app.capgo.plugin.NativeBiometric >/dev/null 2>&1 || true
      bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
      sleep 2
    done
    mkdir -p "$out/screenshots"
    find "$out" -name '*.png' -print -exec cp {} "$out/screenshots/" \; 2>/dev/null || true
    ;;
  *)
    echo "unknown platform: $platform"
    exit 2
    ;;
esac

exit "$status"
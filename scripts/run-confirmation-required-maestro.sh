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

maestro_test_args() {
  local name="$1"
  MAESTRO_TEST_ARGS=(--format junit --output "$out/$name.xml" --debug-output "$out/$name-debug")
}

run_flow() {
  local name="$1"
  local flow="$root/.maestro/$2"
  maestro_test_args "$name"
  if (cd "$out" && maestro ${MAESTRO_DEVICE:+--device "$MAESTRO_DEVICE"} test "$flow" "${MAESTRO_TEST_ARGS[@]}" >"$out/$name.log" 2>&1); then
    echo "PASS $name"
    return 0
  fi
  echo "FAIL $name (see $out/$name.log)"
  return 1
}

run_flow_with_finger_auth() {
  local name="$1"
  local flow_file="$2"
  bash "$root/scripts/biometric-prompt-finger-touch.sh" &
  local touch_pid=$!
  run_flow "$name" "$flow_file"
  local rc=$?
  kill "$touch_pid" 2>/dev/null || true
  wait "$touch_pid" 2>/dev/null || true
  return "$rc"
}

case "$platform" in
  android)
    apk="${2:?apk path required}"
    adb_pkg=(adb)
    [ -n "${MAESTRO_DEVICE:-}" ] && adb_pkg+=(-s "$MAESTRO_DEVICE")
    timeout 300 bash -c 'until "${@}" shell service check package 2>/dev/null | grep -qE ": found$"; do sleep 2; done' _ "${adb_pkg[@]}"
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
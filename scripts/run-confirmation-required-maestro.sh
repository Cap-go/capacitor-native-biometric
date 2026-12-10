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

case "$platform" in
  android)
    apk="${2:?apk path required}"
    adb_pkg=(adb)
    [ -n "${MAESTRO_DEVICE:-}" ] && adb_pkg+=(-s "$MAESTRO_DEVICE")
    timeout 300 bash -c 'until "${@}" shell service check package 2>/dev/null | grep -q found; do sleep 2; done' _ "${adb_pkg[@]}"
    "${adb_pkg[@]}" uninstall app.capgo.plugin.NativeBiometric >/dev/null 2>&1 || true
    "${adb_pkg[@]}" install "$apk" >"$out/android-install.log" 2>&1 || {
      echo "FAIL install $apk"
      exit 1
    }
    sleep 3
    "${adb_pkg[@]}" shell locksettings set-pin 1234 >/dev/null 2>&1 || true
    "${adb_pkg[@]}" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
    "${adb_pkg[@]}" shell input keyevent 3 >/dev/null 2>&1 || true
    for flow_file in android-confirmation-required-default.yaml android-confirmation-required-false.yaml; do
      name="android-${flow_file%.yaml}"
      if ! run_flow "$name" "$flow_file"; then
        sleep 5
        run_flow "$name-retry" "$flow_file" || status=1
      fi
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
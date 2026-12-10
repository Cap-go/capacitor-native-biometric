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

serial="${ANDROID_SERIAL:-}"
adb_cmd=(adb)
[ -n "$serial" ] && adb_cmd+=(-s "$serial")

screencap() {
  local name="$1"
  "${adb_cmd[@]}" exec-out screencap -p >"$out/$name.png"
  echo "Wrote $out/$name.png"
}

wait_for_boot() {
  timeout 300 bash -c 'until adb shell service check package 2>/dev/null | grep -q found; do sleep 2; done'
}

enroll_fingerprint_if_needed() {
  if "${adb_cmd[@]}" shell settings get secure fingerprint_unlock_disabled 2>/dev/null | grep -q 0; then
  true
  fi
  # Emulator: set lock screen PIN then enroll one fingerprint via test touch during setup UI is brittle;
  # rely on `adb emu finger touch` while the system prompt is open when a fingerprint is already enrolled on the AVD.
}

capture_flow() {
  local label="$1"
  local tap="$2"
  "${adb_cmd[@]}" shell am force-stop app.capgo.plugin.NativeBiometric || true
  "${adb_cmd[@]}" shell am start -n app.capgo.plugin.NativeBiometric/.MainActivity
  sleep 3
  maestro ${MAESTRO_DEVICE:+--device "$MAESTRO_DEVICE"} test "$root/.maestro/android-confirmation-required-$label.yaml" \
    --debug-output "$out/maestro-$label-debug" || true
  screencap "android-$label-after-flow"
}

"${adb_cmd[@]}" uninstall app.capgo.plugin.NativeBiometric >/dev/null 2>&1 || true
"${adb_cmd[@]}" install -r "$apk"
wait_for_boot
enroll_fingerprint_if_needed

echo "Ensure an emulator is booted and fingerprint is enrolled before capture."
capture_flow "default" "CR verify default"
capture_flow "false" "CR verify no confirm"
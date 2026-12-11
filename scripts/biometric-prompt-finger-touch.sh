#!/usr/bin/env bash
# Refs #147: poll for BiometricPrompt on the emulator and send fingerprint touches until auth completes or timeout.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_base=(adb)
[ -n "$serial" ] && adb_base+=(-s "$serial")
adb_cmd=("${adb_base[@]}")
# shellcheck source=emulator-ui-lib.sh
source "$root/scripts/emulator-ui-lib.sh"

confirm_ui_dump=/tmp/cr-bio-confirm-ui.xml
# The runner kills this helper after each flow, so remove the UI dump on TERM/INT as well as on exit.
trap 'rm -f "$confirm_ui_dump"' EXIT
trap 'exit 143' TERM INT

timeout_sec="${BIOMETRIC_FINGER_TOUCH_TIMEOUT_SEC:-300}"
settle_sec="${BIOMETRIC_FINGER_TOUCH_SETTLE_SEC:-5}"
end=$((SECONDS + timeout_sec))
touched=0
settled=0

prompt_visible() {
  "${adb_base[@]}" shell dumpsys window 2>/dev/null | grep -qiE 'BiometricPrompt|BiometricFragment|FingerprintDialog|biometricprompt'
}

tap_post_auth_confirm() {
  local dest="$confirm_ui_dump"
  emulator_pull_ui "$dest" || return 0
  emulator_tap_from_dump "$dest" confirm 0 || true
  emulator_tap_from_dump "$dest" done 0 || true
  emulator_tap_from_dump "$dest" continue 0 || true
}

while [ "$SECONDS" -lt "$end" ]; do
  if prompt_visible; then
    touched=1
    if [ "$settled" -eq 0 ]; then
      sleep "$settle_sec"
      settled=1
    fi
    "${adb_base[@]}" emu finger touch 1 2>/dev/null || true
    tap_post_auth_confirm
    sleep 0.35
  fi
  sleep 0.25
done

if [ "$touched" -eq 0 ]; then
  exit 1
fi
exit 0
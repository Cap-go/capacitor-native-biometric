#!/usr/bin/env bash
# Refs #147: poll for BiometricPrompt on the emulator and send fingerprint touches until auth completes or timeout.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
# shellcheck source=emulator-target-guard.sh
source "$root/scripts/emulator-target-guard.sh"
serial="$(emulator_resolve_target_serial "$serial")" || exit 1
# Child helpers must stay on this exact target instead of discovering a new one.
export ANDROID_SERIAL="$serial" MAESTRO_DEVICE="$serial" EMULATOR_GUARD_VERIFIED_SERIAL="$serial"
adb_base=(adb -s "$serial")
adb_cmd=("${adb_base[@]}")
# shellcheck source=emulator-ui-lib.sh
source "$root/scripts/emulator-ui-lib.sh"

confirm_ui_dump=/tmp/cr-bio-confirm-ui.xml
# The runner kills this helper after each flow, so remove the UI dump on TERM/INT as well as on exit.
# Only screenshots written after this helper started can release the gate, so a file left by an earlier run
# in a reused debug directory never sends a touch before the current flow has captured its prompt.
gate_marker="$(mktemp "${TMPDIR:-/tmp}/cr-finger-gate.XXXXXX")"
trap 'rm -f "$confirm_ui_dump" "$gate_marker"' EXIT
trap 'exit 143' TERM INT

timeout_sec="${BIOMETRIC_FINGER_TOUCH_TIMEOUT_SEC:-300}"
gate_debug_dir="${BIOMETRIC_FINGER_TOUCH_DEBUG_DIR:-}"
gate_snapshot="${BIOMETRIC_FINGER_TOUCH_GATE_SNAPSHOT:-}"
end=$((SECONDS + timeout_sec))
touched=0

prompt_visible() {
  "${adb_base[@]}" shell dumpsys window 2>/dev/null | grep -iE 'BiometricPrompt|BiometricFragment|FingerprintDialog|biometricprompt' >/dev/null
}

# Maestro opens (creates) the screenshot file before it captures, so existence is not a completion signal.
# A PNG is complete only once its IEND trailer is written, which happens when the capture has finished.
png_complete() {
  [ "$(tail -c 8 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "49454e44ae426082" ]
}

maestro_prompt_screenshot_ready() {
  [ -n "$gate_snapshot" ] && [ -n "$gate_debug_dir" ] || return 1
  local shot
  while IFS= read -r shot; do
    if png_complete "$shot"; then
      return 0
    fi
  done < <(find "$gate_debug_dir" -name "${gate_snapshot}.png" -newer "$gate_marker" -print 2>/dev/null)
  return 1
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
    if [ -n "$gate_snapshot" ] && ! maestro_prompt_screenshot_ready; then
      sleep 0.25
      continue
    fi
    touched=1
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
#!/usr/bin/env bash
# Refs #147: enroll one emulator fingerprint (API 34+). UIAutomator + adb emu finger touch.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
# shellcheck source=emulator-target-guard.sh
source "$root/scripts/emulator-target-guard.sh"
serial="$(emulator_resolve_target_serial "$serial")" || exit 1
# Child helpers must stay on this exact target instead of discovering a new one.
export ANDROID_SERIAL="$serial" MAESTRO_DEVICE="$serial" EMULATOR_GUARD_VERIFIED_SERIAL="$serial"
adb_cmd=(adb -s "$serial")
# shellcheck source=emulator-ui-lib.sh
source "$root/scripts/emulator-ui-lib.sh"

# UI dump written by enroll-emulator-fingerprint-ui-fallback.sh. Failure paths copy it to
# MAESTRO_ENROLL_UI_COPY first; the dump itself is removed whenever this script exits.
enroll_ui_dump=/tmp/cr-enroll-ui.xml
remove_enroll_ui_dump() {
  rm -f "$enroll_ui_dump"
}
trap remove_enroll_ui_dump EXIT
trap 'exit 143' TERM INT

finger_touch() {
  "${adb_cmd[@]}" emu finger touch 1 >/dev/null 2>&1 || true
}

unlock_device() {
  "${adb_cmd[@]}" shell input keyevent 224 >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell wm dismiss-keyguard >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell input swipe 540 2000 540 800 250 >/dev/null 2>&1 || true
  sleep 1
}

enter_device_pin() {
  local ui_dump=/tmp/cr-unlock-pin-ui.xml
  emulator_pull_ui "$ui_dump" || true
  emulator_tap_resource_in_dump "$ui_dump" 'com.android.systemui:id/passwordEntry' 2>/dev/null ||
    emulator_tap_resource_in_dump "$ui_dump" 'com.android.settings:id/password_entry' 2>/dev/null ||
    true
  rm -f "$ui_dump"
  for key in 8 9 10 11; do "${adb_cmd[@]}" shell input keyevent "$key" >/dev/null 2>&1 || true; done
  sleep 0.4
  "${adb_cmd[@]}" shell input keyevent 66 >/dev/null 2>&1 || true
  sleep 1
}

prepare_device_for_maestro() {
  bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
  unlock_device
  enter_device_pin
}

# The helpers always touch emulator finger 1, so finger 1 itself must be enrolled; any other ID does not authenticate.
finger1_before="$(fingerprint_finger1_state)"
if [ "$finger1_before" = "yes" ]; then
  prepare_device_for_maestro
  echo "enroll-emulator-fingerprint: finger 1 already enrolled ($(fingerprint_prints_summary))"
  exit 0
fi
if ! FINGERPRINT_BASELINE_COUNT="$(fingerprint_user0_count)"; then
  FINGERPRINT_BASELINE_COUNT=unknown
fi
export FINGERPRINT_BASELINE_COUNT
if [ "$finger1_before" = "no" ]; then
  echo "enroll-emulator-fingerprint: enrolled IDs [$(fingerprint_enrolled_ids)] lack finger 1, enrolling finger 1"
elif [ "$FINGERPRINT_BASELINE_COUNT" = "unknown" ]; then
  echo "enroll-emulator-fingerprint: enrolled IDs and baseline count unreadable, finger 1 can only be confirmed by its ID"
elif [ "$FINGERPRINT_BASELINE_COUNT" -gt 0 ]; then
  echo "enroll-emulator-fingerprint: $FINGERPRINT_BASELINE_COUNT enrollment(s) with unreadable IDs (no root), enrolling finger 1 and requiring a new enrollment"
fi

echo "enroll-emulator-fingerprint: preparing device"
bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
"${adb_cmd[@]}" shell settings put global device_provisioned 1 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell settings put secure user_setup_complete 1 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell locksettings set-pin 1234 >/dev/null 2>&1 || true
unlock_device
enter_device_pin
bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true

feed_finger() {
  local end_feed=$((SECONDS + 175))
  while [ "$SECONDS" -lt "$end_feed" ]; do
    finger_touch
    sleep 0.55
  done
}

feed_finger &
feed_pid=$!
cleanup() {
  kill "$feed_pid" 2>/dev/null || true
  remove_enroll_ui_dump
}
trap cleanup EXIT

echo "enroll-emulator-fingerprint: running UIAutomator enrollment"
if ! bash "$root/scripts/enroll-emulator-fingerprint-ui-fallback.sh"; then
  kill "$feed_pid" 2>/dev/null || true
  wait "$feed_pid" 2>/dev/null || true
  trap remove_enroll_ui_dump EXIT
  echo "enroll-emulator-fingerprint: UIAutomator enrollment failed" >&2
  echo "enroll-emulator-fingerprint: $(fingerprint_prints_summary)" >&2
  cp "$enroll_ui_dump" "${MAESTRO_ENROLL_UI_COPY:-/tmp/cr-enroll-ui-last.xml}" 2>/dev/null || true
  "${adb_cmd[@]}" shell dumpsys fingerprint 2>&1 | head -n 25 >&2 || true
  exit 1
fi

kill "$feed_pid" 2>/dev/null || true
wait "$feed_pid" 2>/dev/null || true
trap remove_enroll_ui_dump EXIT

if fingerprint_finger1_confirmed; then
  # Leave Security/Settings before Maestro launches the example app (I AGREE can finish enrollment in-place).
  prepare_device_for_maestro
  "${adb_cmd[@]}" shell am force-stop com.android.settings >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell input keyevent 3 >/dev/null 2>&1 || true
  bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
  sleep 1
  echo "enroll-emulator-fingerprint: success (finger 1 state: $(fingerprint_finger1_state), $(fingerprint_prints_summary))"
  exit 0
fi

echo "enroll-emulator-fingerprint: finger 1 enrollment not confirmed after flow (finger 1 state: $(fingerprint_finger1_state), baseline count: $FINGERPRINT_BASELINE_COUNT)" >&2
echo "enroll-emulator-fingerprint: $(fingerprint_prints_summary)" >&2
cp "$enroll_ui_dump" "${MAESTRO_ENROLL_UI_COPY:-/tmp/cr-enroll-ui-last.xml}" 2>/dev/null || true
"${adb_cmd[@]}" shell dumpsys fingerprint 2>&1 | head -n 25 >&2 || true
exit 1
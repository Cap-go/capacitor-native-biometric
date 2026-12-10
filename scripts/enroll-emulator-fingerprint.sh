#!/usr/bin/env bash
# Refs #147: enroll one emulator fingerprint (API 34+). UIAutomator + adb emu finger touch.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_cmd=(adb)
[ -n "$serial" ] && adb_cmd+=(-s "$serial")
# shellcheck source=emulator-ui-lib.sh
source "$root/scripts/emulator-ui-lib.sh"

finger_touch() {
  "${adb_cmd[@]}" emu finger touch 1 >/dev/null 2>&1 || true
}

unlock_device() {
  "${adb_cmd[@]}" shell input keyevent 224 >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell wm dismiss-keyguard >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell input swipe 540 2000 540 800 250 >/dev/null 2>&1 || true
  sleep 1
  "${adb_cmd[@]}" shell input text 1234 >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell input keyevent 66 >/dev/null 2>&1 || true
  sleep 1
}

if fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: already enrolled ($(fingerprint_prints_summary))"
  exit 0
fi

echo "enroll-emulator-fingerprint: preparing device"
bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
"${adb_cmd[@]}" shell settings put global device_provisioned 1 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell settings put secure user_setup_complete 1 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell locksettings set-pin 1234 >/dev/null 2>&1 || true
unlock_device
bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true

feed_finger() {
  local end_feed=$((SECONDS + 200))
  while [ "$SECONDS" -lt "$end_feed" ]; do
    finger_touch
    sleep 0.55
  done
}

feed_finger &
feed_pid=$!
cleanup() {
  kill "$feed_pid" 2>/dev/null || true
}
trap cleanup EXIT

echo "enroll-emulator-fingerprint: running UIAutomator enrollment"
if ! bash "$root/scripts/enroll-emulator-fingerprint-ui-fallback.sh"; then
  kill "$feed_pid" 2>/dev/null || true
  wait "$feed_pid" 2>/dev/null || true
  trap - EXIT
  echo "enroll-emulator-fingerprint: UIAutomator enrollment failed" >&2
  echo "enroll-emulator-fingerprint: $(fingerprint_prints_summary)" >&2
  cp /tmp/cr-enroll-ui.xml "${MAESTRO_ENROLL_UI_COPY:-/tmp/cr-enroll-ui-last.xml}" 2>/dev/null || true
  "${adb_cmd[@]}" shell dumpsys fingerprint 2>&1 | head -n 25 >&2 || true
  exit 1
fi

kill "$feed_pid" 2>/dev/null || true
wait "$feed_pid" 2>/dev/null || true
trap - EXIT

if fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: success ($(fingerprint_prints_summary))"
  exit 0
fi

echo "enroll-emulator-fingerprint: no enrolled fingerprint after flow" >&2
echo "enroll-emulator-fingerprint: $(fingerprint_prints_summary)" >&2
cp /tmp/cr-enroll-ui.xml "${MAESTRO_ENROLL_UI_COPY:-/tmp/cr-enroll-ui-last.xml}" 2>/dev/null || true
"${adb_cmd[@]}" shell dumpsys fingerprint 2>&1 | head -n 25 >&2 || true
exit 1
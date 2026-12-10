#!/usr/bin/env bash
# Refs #147: enroll one emulator fingerprint (API 34+). Maestro settings flow + adb emu finger touch.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_cmd=(adb)
[ -n "$serial" ] && adb_cmd+=(-s "$serial")

finger_touch() {
  "${adb_cmd[@]}" emu finger touch 1 >/dev/null 2>&1 || true
}

fingerprint_enrolled() {
  if "${adb_cmd[@]}" shell cmd fingerprint has-enrolled 0 2>/dev/null | grep -qi 'true'; then
    return 0
  fi
  if "${adb_cmd[@]}" shell dumpsys fingerprint 2>/dev/null | grep -qiE 'numFingerprints=[1-9]|Enrolled fingerprint|fingerprintIds=\[[^]]+\]'; then
    return 0
  fi
  return 1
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
  echo "enroll-emulator-fingerprint: already enrolled"
  exit 0
fi

echo "enroll-emulator-fingerprint: preparing device"
bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
"${adb_cmd[@]}" shell settings put global device_provisioned 1 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell settings put secure user_setup_complete 1 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell locksettings set-pin 1234 >/dev/null 2>&1 || true
unlock_device
bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true

for action in android.settings.FINGERPRINT_ENROLL android.settings.BIOMETRIC_ENROLL android.settings.SECURITY_SETTINGS; do
  "${adb_cmd[@]}" shell am start -a "$action" >/dev/null 2>&1 || true
  sleep 2
done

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

enroll_log="${MAESTRO_ENROLL_LOG:-/tmp/maestro-enroll-fingerprint.log}"
maestro_rc=0
maestro ${MAESTRO_DEVICE:+--device "$MAESTRO_DEVICE"} test "$root/.maestro/android-enroll-fingerprint.yaml" >"$enroll_log" 2>&1 || maestro_rc=$?

if ! fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: running UIAutomator fallback"
  bash "$root/scripts/enroll-emulator-fingerprint-ui-fallback.sh" || true
fi

kill "$feed_pid" 2>/dev/null || true
wait "$feed_pid" 2>/dev/null || true
trap - EXIT

if fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: success"
  exit 0
fi

echo "enroll-emulator-fingerprint: failed (maestro exit $maestro_rc)" >&2
echo "enroll-emulator-fingerprint: dumpsys fingerprint (head):" >&2
"${adb_cmd[@]}" shell dumpsys fingerprint 2>&1 | head -n 25 >&2 || true
tail -n 30 "$enroll_log" >&2 || true
exit 1
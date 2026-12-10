#!/usr/bin/env bash
# Refs #147: enroll one emulator fingerprint (API 34+) after lock screen PIN is set. Uses Maestro + adb emu finger touch.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_cmd=(adb)
[ -n "$serial" ] && adb_cmd+=(-s "$serial")

fingerprint_enrolled() {
  if "${adb_cmd[@]}" shell cmd fingerprint has-enrolled 0 2>/dev/null | grep -q 'true'; then
    return 0
  fi
  if "${adb_cmd[@]}" shell dumpsys fingerprint 2>/dev/null | grep -qiE 'numFingerprints=[1-9]|Enrolled fingerprint|fingerprintIds=\[[^]]+\]'; then
    return 0
  fi
  return 1
}

if fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: already enrolled"
  exit 0
fi

echo "enroll-emulator-fingerprint: setting PIN and opening enrollment"
"${adb_cmd[@]}" shell locksettings set-pin 1234 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell am start -a android.settings.SECURITY_SETTINGS >/dev/null 2>&1 || true
sleep 2

feed_finger() {
  local secs="${1:-150}"
  local end_feed=$((SECONDS + secs))
  while [ "$SECONDS" -lt "$end_feed" ]; do
    "${adb_cmd[@]}" emu finger touch 1 2>/dev/null || true
    sleep 0.8
  done
}

feed_finger 150 &
feed_pid=$!
cleanup() {
  kill "$feed_pid" 2>/dev/null || true
}
trap cleanup EXIT

if ! maestro ${MAESTRO_DEVICE:+--device "$MAESTRO_DEVICE"} test "$root/.maestro/android-enroll-fingerprint.yaml" \
  >"${MAESTRO_ENROLL_LOG:-/tmp/maestro-enroll-fingerprint.log}" 2>&1; then
  echo "enroll-emulator-fingerprint: maestro enrollment flow failed (see log)" >&2
  kill "$feed_pid" 2>/dev/null || true
  wait "$feed_pid" 2>/dev/null || true
  trap - EXIT
  if fingerprint_enrolled; then
    echo "enroll-emulator-fingerprint: enrolled despite maestro exit code"
    exit 0
  fi
  exit 1
fi

kill "$feed_pid" 2>/dev/null || true
wait "$feed_pid" 2>/dev/null || true
trap - EXIT

if ! fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: no enrolled fingerprint after flow" >&2
  exit 1
fi

echo "enroll-emulator-fingerprint: success"
exit 0
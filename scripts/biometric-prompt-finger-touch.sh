#!/usr/bin/env bash
# Refs #147: poll for BiometricPrompt on the emulator and send fingerprint touches until auth completes or timeout.
set -uo pipefail

serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_base=(adb)
[ -n "$serial" ] && adb_base+=(-s "$serial")

timeout_sec="${BIOMETRIC_FINGER_TOUCH_TIMEOUT_SEC:-300}"
settle_sec="${BIOMETRIC_FINGER_TOUCH_SETTLE_SEC:-3}"
end=$((SECONDS + timeout_sec))
touched=0
settled=0

prompt_visible() {
  "${adb_base[@]}" shell dumpsys window 2>/dev/null | grep -qiE 'BiometricPrompt|BiometricFragment|FingerprintDialog|biometricprompt'
}

while [ "$SECONDS" -lt "$end" ]; do
  if prompt_visible; then
    touched=1
    if [ "$settled" -eq 0 ]; then
      sleep "$settle_sec"
      settled=1
    fi
    "${adb_base[@]}" emu finger touch 1 2>/dev/null || true
    sleep 0.35
  fi
  sleep 0.25
done

if [ "$touched" -eq 0 ]; then
  exit 1
fi
exit 0
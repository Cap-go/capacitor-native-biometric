#!/usr/bin/env bash
# Refs #147: enroll one emulator fingerprint (API 34+) after lock screen PIN. UIAutomator dump + adb emu finger touch.
set -euo pipefail

serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_cmd=(adb)
[ -n "$serial" ] && adb_cmd+=(-s "$serial")
ui_dump="/tmp/cr-enroll-ui.xml"

finger_touch() {
  "${adb_cmd[@]}" emu finger touch 1 >/dev/null 2>&1 || true
}

fingerprint_enrolled() {
  if "${adb_cmd[@]}" shell cmd fingerprint has-enrolled 0 2>/dev/null | grep -q 'true'; then
    return 0
  fi
  if "${adb_cmd[@]}" shell dumpsys fingerprint 2>/dev/null | grep -qiE 'numFingerprints=[1-9]|Enrolled fingerprint|fingerprintIds=\[[^]]+\]'; then
    return 0
  fi
  return 1
}

pull_ui() {
  local attempt
  for attempt in 1 2 3 4; do
    "${adb_cmd[@]}" shell uiautomator dump /sdcard/cr-enroll-ui.xml >/dev/null 2>&1 || return 1
    "${adb_cmd[@]}" pull /sdcard/cr-enroll-ui.xml "$ui_dump" >/dev/null 2>&1 || return 1
    [ -s "$ui_dump" ] || return 1
    if grep -qi "isn't responding" "$ui_dump"; then
      tap_resource_id 'android:id/aerr_wait' || tap_needle 'Wait' || true
      sleep 1
      "${adb_cmd[@]}" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
      continue
    fi
    return 0
  done
  return 1
}

tap_resource_id() {
  local rid="$1"
  pull_ui || return 1
  local bounds
  bounds="$(
    python3 - "$ui_dump" "$rid" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
pattern = re.compile(
    r'resource-id="' + re.escape(sys.argv[2]) + r'"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
)
match = pattern.search(text)
if not match:
    sys.exit(1)
print(match.group(1), match.group(2), match.group(3), match.group(4))
PY
  )" || return 1
  read -r x1 y1 x2 y2 <<<"$bounds"
  "${adb_cmd[@]}" shell input tap "$(( (x1 + x2) / 2 ))" "$(( (y1 + y2) / 2 ))"
}

enter_device_pin() {
  tap_resource_id 'com.android.settings:id/password_entry' || tap_needle 'PIN' || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    "${adb_cmd[@]}" shell input keyevent 67 >/dev/null 2>&1 || true
  done
  "${adb_cmd[@]}" shell input text 1234 >/dev/null 2>&1 || true
  sleep 0.5
  for label in Next NEXT Confirm Done; do
    tap_needle "$label" && return 0
  done
  "${adb_cmd[@]}" shell input keyevent 66 >/dev/null 2>&1 || true
}

tap_needle() {
  local needle="$1"
  pull_ui || return 1
  local bounds
  bounds="$(
    python3 - "$ui_dump" "$needle" <<'PY'
import re
import sys

path, needle = sys.argv[1], sys.argv[2].lower().strip()
text = open(path, encoding="utf-8", errors="ignore").read()
patterns = [
    re.compile(r'(?:text|content-desc)="([^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'),
    re.compile(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*(?:text|content-desc)="([^"]*)"'),
]

def matches(label: str) -> bool:
    lowered = label.lower().strip()
    if lowered == needle:
        return True
    if len(needle) >= 8 and needle in lowered:
        return True
    return False

for pattern in patterns:
    for m in pattern.finditer(text):
        if pattern is patterns[0]:
            label, x1, y1, x2, y2 = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        else:
            x1, y1, x2, y2, label = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        if matches(label):
            print(x1, y1, x2, y2)
            sys.exit(0)
sys.exit(1)
PY
  )" || return 1
  read -r x1 y1 x2 y2 <<<"$bounds"
  local cx cy
  cx=$(( (x1 + x2) / 2 ))
  cy=$(( (y1 + y2) / 2 ))
  "${adb_cmd[@]}" shell input tap "$cx" "$cy"
  return 0
}

ui_contains() {
  local needle="$1"
  pull_ui || return 1
  grep -qi "$needle" "$ui_dump"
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

prepare_device() {
  root="$(cd "$(dirname "$0")/.." && pwd)"
  bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
  "${adb_cmd[@]}" shell settings put global device_provisioned 1 >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell settings put secure user_setup_complete 1 >/dev/null 2>&1 || true
  "${adb_cmd[@]}" shell locksettings set-pin 1234 >/dev/null 2>&1 || true
  unlock_device
  bash "$root/scripts/dismiss-emulator-system-dialogs.sh" || true
}

open_fingerprint_enroll() {
  for action in android.settings.FINGERPRINT_ENROLL android.settings.BIOMETRIC_ENROLL; do
    "${adb_cmd[@]}" shell am start -a "$action" >/dev/null 2>&1 || true
    sleep 2
    if ui_contains 'Fingerprint' || ui_contains 'sensor' || ui_contains 'PIN'; then
      return 0
    fi
  done
  for component in \
    'com.android.settings/.biometrics.fingerprint.FingerprintEnrollIntroduction' \
    'com.android.settings/.biometrics.fingerprint.FingerprintEnroll' \
    'com.android.settings/.Settings\$FingerprintSettingsActivity'; do
    "${adb_cmd[@]}" shell am start -n "$component" >/dev/null 2>&1 || true
    sleep 2
    if ui_contains 'Fingerprint' || ui_contains 'sensor' || ui_contains 'PIN'; then
      return 0
    fi
  done
  "${adb_cmd[@]}" shell am start -a android.settings.SECURITY_SETTINGS >/dev/null 2>&1 || true
  sleep 2
}

if fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: already enrolled"
  exit 0
fi

echo "enroll-emulator-fingerprint: preparing device and opening enrollment"
prepare_device
open_fingerprint_enroll

end=$((SECONDS + 180))
taps=(
  'Fingerprint unlock'
  'Fingerprint'
  'Agree'
  'I agree'
  'Got it'
  'More'
  'NEXT'
  'Next'
  'Confirm'
  'Done'
)

while [ "$SECONDS" -lt "$end" ]; do
  if ui_contains 'Device locked'; then
    unlock_device
    sleep 1
    continue
  fi

  pull_ui && ! grep -q 'package="com.android.settings"' "$ui_dump" && {
    open_fingerprint_enroll
    sleep 2
    continue
  }

  if fingerprint_enrolled; then
    echo "enroll-emulator-fingerprint: success"
    exit 0
  fi

  if ui_contains 'I AGREE' || ui_contains 'NO THANKS'; then
    tap_needle 'I AGREE' || tap_needle 'I agree' || true
    sleep 1
    continue
  fi

  if ui_contains 'Pixel Imprint' || ui_contains 'Set up'; then
    for label in MORE More Next NEXT CONTINUE Continue Got it; do
      if tap_needle "$label"; then
        break
      fi
    done
    sleep 1
    continue
  fi

  if ui_contains 'Touch the sensor' || ui_contains 'Put your finger'; then
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      finger_touch
      sleep 0.4
    done
    sleep 2
    continue
  fi

  if ui_contains 'Fingerprint added' || ui_contains 'added successfully'; then
    tap_needle 'Done' || true
    sleep 2
    continue
  fi

  if ui_contains 'Re-enter your PIN' || ui_contains 'Enter your device PIN' || ui_contains 'Enter your PIN'; then
    enter_device_pin
    sleep 1
    continue
  fi

  tapped=0
  for label in "${taps[@]}"; do
    if tap_needle "$label"; then
      tapped=1
      sleep 1
      break
    fi
  done

  if [ "$tapped" -eq 0 ]; then
    "${adb_cmd[@]}" shell input swipe 500 1600 500 400 300 >/dev/null 2>&1 || true
    sleep 0.8
  fi
done

if fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: success"
  exit 0
fi

echo "enroll-emulator-fingerprint: timeout without enrolled fingerprint" >&2
if [ -f "$ui_dump" ]; then
  cp "$ui_dump" "${ui_dump}.last" 2>/dev/null || true
fi
exit 1
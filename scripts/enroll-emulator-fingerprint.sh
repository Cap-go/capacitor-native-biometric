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
  "${adb_cmd[@]}" shell uiautomator dump /sdcard/cr-enroll-ui.xml >/dev/null 2>&1 || return 1
  "${adb_cmd[@]}" pull /sdcard/cr-enroll-ui.xml "$ui_dump" >/dev/null 2>&1 || return 1
  [ -s "$ui_dump" ]
}

tap_text() {
  local needle="$1"
  pull_ui || return 1
  local bounds
  bounds="$(
    python3 - "$ui_dump" "$needle" <<'PY'
import re
import sys

path, needle = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8", errors="ignore").read()
pattern = re.compile(
    r'text="([^"]*' + re.escape(needle) + r'[^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
)
match = pattern.search(text)
if not match:
    pattern2 = re.compile(
        r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*text="([^"]*' + re.escape(needle) + r'[^"]*)"'
    )
    match = pattern2.search(text)
    if match:
        print(match.group(1), match.group(2), match.group(3), match.group(4))
        sys.exit(0)
    sys.exit(1)
print(match.group(2), match.group(3), match.group(4), match.group(5))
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

if fingerprint_enrolled; then
  echo "enroll-emulator-fingerprint: already enrolled"
  exit 0
fi

echo "enroll-emulator-fingerprint: setting PIN and opening security settings"
"${adb_cmd[@]}" shell locksettings set-pin 1234 >/dev/null 2>&1 || true
"${adb_cmd[@]}" shell am start -a android.settings.SECURITY_SETTINGS >/dev/null 2>&1 || true
sleep 3

end=$((SECONDS + 150))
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
  if fingerprint_enrolled; then
    echo "enroll-emulator-fingerprint: success"
    exit 0
  fi

  if ui_contains 'Touch the sensor'; then
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
      finger_touch
      sleep 0.45
    done
    sleep 2
    continue
  fi

  if ui_contains 'Fingerprint added'; then
    tap_text 'Done' || true
    sleep 2
    continue
  fi

  if ui_contains 'PIN' || ui_contains 'pin' || ui_contains 'Enter your PIN'; then
    "${adb_cmd[@]}" shell input text 1234 >/dev/null 2>&1 || true
    sleep 1
    for label in NEXT Next Confirm Done; do
      tap_text "$label" && break
    done
    sleep 1
    continue
  fi

  tapped=0
  for label in "${taps[@]}"; do
    if tap_text "$label"; then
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
exit 1
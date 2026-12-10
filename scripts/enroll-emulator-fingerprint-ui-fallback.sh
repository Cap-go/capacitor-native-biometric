#!/usr/bin/env bash
# Refs #147: UIAutomator fallback when Maestro enrollment does not finish.
set -uo pipefail

serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_cmd=(adb)
[ -n "$serial" ] && adb_cmd+=(-s "$serial")
ui_dump="/tmp/cr-enroll-ui.xml"

finger_touch() {
  "${adb_cmd[@]}" emu finger touch 1 >/dev/null 2>&1 || true
}

pull_ui() {
  "${adb_cmd[@]}" shell uiautomator dump /sdcard/cr-enroll-ui.xml >/dev/null 2>&1 || return 1
  "${adb_cmd[@]}" pull /sdcard/cr-enroll-ui.xml "$ui_dump" >/dev/null 2>&1 || return 1
  [ -s "$ui_dump" ]
}

tap_label() {
  local needle="$1"
  pull_ui || return 1
  local bounds
  bounds="$(
    python3 - "$ui_dump" "$needle" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
needle = sys.argv[2].lower().strip()
patterns = [
    re.compile(r'(?:text|content-desc)="([^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'),
    re.compile(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*(?:text|content-desc)="([^"]*)"'),
]
for index, pattern in enumerate(patterns):
    for m in pattern.finditer(text):
        if index == 0:
            label, x1, y1, x2, y2 = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        else:
            x1, y1, x2, y2, label = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        l = label.lower().strip()
        if l == needle or (len(needle) >= 8 and needle in l):
            print(x1, y1, x2, y2)
            sys.exit(0)
sys.exit(1)
PY
  )" || return 1
  read -r x1 y1 x2 y2 <<<"$bounds"
  "${adb_cmd[@]}" shell input tap "$(( (x1 + x2) / 2 ))" "$(( (y1 + y2) / 2 ))"
}

ui_has() {
  pull_ui && grep -qi "$1" "$ui_dump"
}

enter_pin() {
  tap_label 'PIN' || "${adb_cmd[@]}" shell input tap 540 1200
  for _ in 1 2 3 4 5 6 7 8 9 10; do "${adb_cmd[@]}" shell input keyevent 67 >/dev/null 2>&1 || true; done
  "${adb_cmd[@]}" shell input text 1234
  sleep 0.4
  tap_label 'NEXT' || tap_label 'Next' || tap_label 'Confirm' || "${adb_cmd[@]}" shell input keyevent 66
}

end=$((SECONDS + 120))
while [ "$SECONDS" -lt "$end" ]; do
  if ui_has 'Touch the sensor' || ui_has 'Put your finger'; then
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      finger_touch
      sleep 0.4
    done
    sleep 2
    continue
  fi
  if ui_has 'Fingerprint added'; then
    tap_label 'Done' || true
    exit 0
  fi
  if ui_has 'I AGREE'; then
    tap_label 'I AGREE'
    sleep 1
    continue
  fi
  if ui_has 'Re-enter your PIN' || ui_has 'Enter your device PIN'; then
    enter_pin
    sleep 1
    continue
  fi
  for label in MORE Next NEXT MORE 'Fingerprint unlock' Fingerprint; do
    tap_label "$label" && break
  done
  sleep 0.8
done
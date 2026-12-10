#!/usr/bin/env bash
# Refs #147: dismiss common emulator blocking dialogs (launcher ANR, etc.).
set -uo pipefail

serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
adb_cmd=(adb)
[ -n "$serial" ] && adb_cmd+=(-s "$serial")
ui_dump="/tmp/cr-dismiss-ui.xml"

pull_ui() {
  "${adb_cmd[@]}" shell uiautomator dump /sdcard/cr-dismiss-ui.xml >/dev/null 2>&1 || return 1
  "${adb_cmd[@]}" pull /sdcard/cr-dismiss-ui.xml "$ui_dump" >/dev/null 2>&1 || return 1
  [ -s "$ui_dump" ]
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

tap_text() {
  local needle="$1"
  pull_ui || return 1
  local bounds
  bounds="$(
    python3 - "$ui_dump" "$needle" <<'PY'
import re
import sys

path, needle = sys.argv[1], sys.argv[2].lower()
text = open(path, encoding="utf-8", errors="ignore").read()
patterns = [
    re.compile(r'(?:text|content-desc)="([^"]*)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'),
    re.compile(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*(?:text|content-desc)="([^"]*)"'),
]
for pattern in patterns:
    for m in pattern.finditer(text):
        if pattern is patterns[0]:
            label, x1, y1, x2, y2 = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        else:
            x1, y1, x2, y2, label = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        if needle in label.lower():
            print(x1, y1, x2, y2)
            sys.exit(0)
sys.exit(1)
PY
  )" || return 1
  read -r x1 y1 x2 y2 <<<"$bounds"
  "${adb_cmd[@]}" shell input tap "$(( (x1 + x2) / 2 ))" "$(( (y1 + y2) / 2 ))"
}

for _ in 1 2 3; do
  if pull_ui && grep -qi "isn't responding" "$ui_dump"; then
    tap_resource_id 'android:id/aerr_wait' || tap_text 'Wait' || true
    sleep 1
  fi
done

"${adb_cmd[@]}" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
sleep 1
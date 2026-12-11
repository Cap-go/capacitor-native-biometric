# Refs #147: shared emulator UIAutomator helpers (source from other scripts).
# Expects: adb_cmd=(adb ...) optional MAESTRO_DEVICE / ANDROID_SERIAL already applied.

emulator_pull_ui() {
  local dest="${1:?ui dump path}"
  rm -f "$dest"
  if ! "${adb_cmd[@]}" shell rm -f /sdcard/cr-ui-dump.xml >/dev/null 2>&1; then
    return 1
  fi
  if ! "${adb_cmd[@]}" shell uiautomator dump /sdcard/cr-ui-dump.xml >/dev/null 2>&1; then
    rm -f "$dest"
    return 1
  fi
  if ! "${adb_cmd[@]}" pull /sdcard/cr-ui-dump.xml "$dest" >/dev/null 2>&1; then
    rm -f "$dest"
    return 1
  fi
  if [ ! -s "$dest" ]; then
    rm -f "$dest"
    return 1
  fi
  return 0
}

emulator_dismiss_anr_in_dump() {
  local dump_path="${1:?ui dump path}"
  python3 - "$dump_path" <<'PY'
import re
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8", errors="ignore").read()
if "isn't responding" not in text:
    sys.exit(1)
patterns = [
    re.compile(r'resource-id="android:id/aerr_wait"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'),
    re.compile(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*resource-id="android:id/aerr_wait"'),
    re.compile(r'text="Wait"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'),
    re.compile(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*text="Wait"'),
]
for pattern in patterns:
    match = pattern.search(text)
    if match:
        x1, y1, x2, y2 = (int(match.group(1)), int(match.group(2)), int(match.group(3)), int(match.group(4)))
        print((x1 + x2) // 2, (y1 + y2) // 2)
        sys.exit(0)
sys.exit(1)
PY
}

emulator_tap_resource_in_dump() {
  local dump_path="${1:?ui dump path}"
  local resource_id="${2:?resource id}"
  local bounds
  bounds="$(
    python3 - "$dump_path" "$resource_id" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
pattern = re.compile(
    r'resource-id="' + re.escape(sys.argv[2]) + r'"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
)
match = pattern.search(text)
if not match:
    pattern2 = re.compile(
        r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*resource-id="' + re.escape(sys.argv[2]) + r'"'
    )
    match = pattern2.search(text)
if not match:
    sys.exit(1)
print(match.group(1), match.group(2), match.group(3), match.group(4))
PY
  )" || return 1
  read -r x1 y1 x2 y2 <<<"$bounds"
  "${adb_cmd[@]}" shell input tap "$(( (x1 + x2) / 2 ))" "$(( (y1 + y2) / 2 ))"
}

emulator_tap_from_dump() {
  local dump_path="${1:?ui dump path}"
  local needle="${2:?label}"
  local exact="${3:-0}"
  local bounds
  bounds="$(
    python3 - "$dump_path" "$needle" "$exact" <<'PY'
import re
import sys

import html

path, needle, exact = sys.argv[1], sys.argv[2].lower().strip(), sys.argv[3] == "1"
text = html.unescape(open(path, encoding="utf-8", errors="ignore").read())

def label_matches(lowered: str) -> bool:
    if exact:
        return lowered == needle
    if lowered == needle:
        return True
    if len(needle) >= 8 and needle in lowered and not lowered.startswith("more "):
        return True
    return False

for chunk in re.finditer(r"<node\b([^>]*)>", text):
    attrs = chunk.group(1)
    bound_match = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', attrs)
    if not bound_match:
        continue
    x1, y1, x2, y2 = bound_match.groups()
    labels = []
    for key in ("text", "content-desc"):
        label_match = re.search(rf'{re.escape(key)}="([^"]*)"', attrs)
        if label_match and label_match.group(1).strip():
            labels.append(label_match.group(1))
    for label in labels:
        if label_matches(label.lower().strip()):
            print(x1, y1, x2, y2)
            sys.exit(0)
sys.exit(1)
PY
  )" || return 1
  read -r x1 y1 x2 y2 <<<"$bounds"
  "${adb_cmd[@]}" shell input tap "$(( (x1 + x2) / 2 ))" "$(( (y1 + y2) / 2 ))"
}

emulator_tap_label_exact() {
  emulator_tap_from_dump "$1" "$2" 1
}

emulator_pull_ui_dismiss_anr() {
  local dest="${1:?ui dump path}"
  emulator_pull_ui "$dest" || return 1
  local tap_xy
  tap_xy="$(emulator_dismiss_anr_in_dump "$dest" 2>/dev/null || true)"
  if [ -n "$tap_xy" ]; then
    read -r tap_x tap_y <<<"$tap_xy"
    "${adb_cmd[@]}" shell input tap "$tap_x" "$tap_y"
    sleep 0.8
    emulator_pull_ui "$dest" || return 1
  fi
  return 0
}

fingerprint_enrolled() {
  local dumpsys_out
  dumpsys_out="$("${adb_cmd[@]}" shell dumpsys fingerprint 2>/dev/null || true)"
  if [ -z "$dumpsys_out" ]; then
    return 1
  fi
  if DUMPSYS_FINGERPRINT="$dumpsys_out" python3 <<'PY'
import json
import os
import re
import sys

text = os.environ.get("DUMPSYS_FINGERPRINT", "")
for line in text.splitlines():
    stripped = line.strip()
    if '"prints"' not in stripped:
        continue
    start = stripped.find("{")
    if start < 0:
        continue
    try:
        payload = json.loads(stripped[start:])
    except json.JSONDecodeError:
        continue
    prints = payload.get("prints")
    if isinstance(prints, list):
        for entry in prints:
            if (
                isinstance(entry, dict)
                and int(entry.get("id", -1)) == 0
                and int(entry.get("count", 0)) >= 1
            ):
                sys.exit(0)
for line in text.splitlines():
    if re.search(r"numFingerprints=[1-9]", line):
        sys.exit(0)
    if re.search(r"Enrolled fingerprint", line, re.I):
        sys.exit(0)
sys.exit(1)
PY
  then
    return 0
  fi
  return 1
}

fingerprint_prints_summary() {
  local dumpsys_out
  dumpsys_out="$("${adb_cmd[@]}" shell dumpsys fingerprint 2>/dev/null || true)"
  if [ -z "$dumpsys_out" ]; then
    echo "prints counts: unknown"
    return 0
  fi
  DUMPSYS_FINGERPRINT="$dumpsys_out" python3 <<'PY'
import json
import os
import sys

text = os.environ.get("DUMPSYS_FINGERPRINT", "")
for line in text.splitlines():
    stripped = line.strip()
    if '"prints"' not in stripped:
        continue
    start = stripped.find("{")
    if start < 0:
        continue
    try:
        payload = json.loads(stripped[start:])
    except json.JSONDecodeError:
        continue
    prints = payload.get("prints")
    if isinstance(prints, list):
        counts = [str(int(p.get("count", 0))) for p in prints if isinstance(p, dict)]
        if counts:
            print("prints counts:", ",".join(counts))
            sys.exit(0)
print("prints counts: unknown")
PY
}

# Prints the enrolled fingerprint IDs for user 0 (space separated) from the framework store
# /data/system/users/0/settings_fingerprint*.xml (fingerId attribute). On the goldfish/ranchu HAL the
# enrollment ID equals the value sent by `adb emu finger touch N`, so ID 1 is the finger the helpers touch.
# Android 12+ writes that store as binary XML (ABX), so it is decoded with abx2xml (plain XML falls back to cat).
# Needs root (su on google_apis images). Returns 1 when the store cannot be read.
fingerprint_enrolled_ids() {
  local store
  # shellcheck disable=SC2016
  store="$("${adb_cmd[@]}" shell 'su 0 sh -c '"'"'for f in /data/system/users/0/settings_fingerprint*.xml; do [ -f "$f" ] || continue; abx2xml "$f" - 2>/dev/null || cat "$f"; done'"'"' 2>/dev/null' 2>/dev/null | tr -d '\0' || true)"
  if ! printf '%s' "$store" | grep -q '<fingerprints'; then
    return 1
  fi
  printf '%s' "$store" | grep -o 'fingerId="[0-9-]*"' | grep -o '[0-9-]*' | tr '\n' ' ' | sed 's/ *$//'
  echo
}

# Echoes yes, no, or unknown: whether emulator finger 1 (the ID touched by the helpers) is enrolled.
fingerprint_finger1_state() {
  local ids
  if ! ids="$(fingerprint_enrolled_ids)"; then
    echo unknown
    return 0
  fi
  case " $ids " in
    *" 1 "*) echo yes ;;
    *) echo no ;;
  esac
}

# Echoes the enrollment count for user 0 from `dumpsys fingerprint`. Returns 1 with no output when the
# user 0 entry cannot be parsed, so callers can tell an unreadable count from a real zero.
fingerprint_user0_count() {
  local dumpsys_out
  dumpsys_out="$("${adb_cmd[@]}" shell dumpsys fingerprint 2>/dev/null || true)"
  DUMPSYS_FINGERPRINT="$dumpsys_out" python3 <<'PY'
import json
import os
import sys

total = None
for line in os.environ.get("DUMPSYS_FINGERPRINT", "").splitlines():
    stripped = line.strip()
    if '"prints"' not in stripped or "{" not in stripped:
        continue
    try:
        payload = json.loads(stripped[stripped.find("{"):])
    except json.JSONDecodeError:
        continue
    prints = payload.get("prints")
    if not isinstance(prints, list):
        continue
    for entry in prints:
        if isinstance(entry, dict) and int(entry.get("id", -1)) == 0:
            total = (total or 0) + int(entry.get("count", 0))
if total is None:
    sys.exit(1)
print(total)
PY
}

# Succeeds only when finger 1 is confirmed enrolled. When the IDs are unreadable (no root), it is confirmed
# only if FINGERPRINT_BASELINE_COUNT is a count read before the flow and the current user 0 count is readable
# and larger: the enrollment helpers only ever touch finger 1, so any new enrollment is ID 1. An unreadable
# baseline or current count never confirms.
fingerprint_finger1_confirmed() {
  local baseline current
  case "$(fingerprint_finger1_state)" in
    yes) return 0 ;;
    no) return 1 ;;
  esac
  baseline="${FINGERPRINT_BASELINE_COUNT:-unknown}"
  case "$baseline" in
    '' | *[!0-9]*) return 1 ;;
  esac
  current="$(fingerprint_user0_count)" || return 1
  [ "$current" -gt "$baseline" ]
}

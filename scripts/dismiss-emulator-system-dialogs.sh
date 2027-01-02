#!/usr/bin/env bash
# Refs #147: dismiss common emulator blocking dialogs (launcher ANR, etc.).
set -uo pipefail

serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=emulator-target-guard.sh
source "$root/scripts/emulator-target-guard.sh"
serial="$(emulator_resolve_target_serial "$serial")" || exit 1
# Child helpers must stay on this exact target instead of discovering a new one.
export ANDROID_SERIAL="$serial" MAESTRO_DEVICE="$serial" EMULATOR_GUARD_VERIFIED_SERIAL="$serial"
adb_cmd=(adb -s "$serial")
ui_dump="/tmp/cr-dismiss-ui.xml"
# shellcheck source=emulator-ui-lib.sh
source "$root/scripts/emulator-ui-lib.sh"
trap 'rm -f "$ui_dump"' EXIT
trap 'exit 143' TERM INT

for _ in 1 2 3; do
  if ! emulator_pull_ui_dismiss_anr "$ui_dump"; then
    break
  fi
  if ! grep -qi "isn't responding" "$ui_dump"; then
    break
  fi
done

"${adb_cmd[@]}" shell am force-stop com.google.android.apps.nexuslauncher >/dev/null 2>&1 || true
sleep 1
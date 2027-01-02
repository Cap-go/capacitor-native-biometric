#!/usr/bin/env bash
# Simulates a fingerprint read on the Android emulator while BiometricPrompt is visible.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
# shellcheck source=emulator-target-guard.sh
source "$root/scripts/emulator-target-guard.sh"
serial="$(emulator_resolve_target_serial "$serial")" || exit 1
# Child helpers must stay on this exact target instead of discovering a new one.
export ANDROID_SERIAL="$serial" MAESTRO_DEVICE="$serial" EMULATOR_GUARD_VERIFIED_SERIAL="$serial"
adb -s "$serial" emu finger touch 1
sleep 1
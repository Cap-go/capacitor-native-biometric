#!/usr/bin/env bash
# Simulates a fingerprint read on the Android emulator while BiometricPrompt is visible.
set -euo pipefail
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
if [ -n "$serial" ]; then
  adb -s "$serial" emu finger touch 1
else
  adb emu finger touch 1
fi
sleep 1
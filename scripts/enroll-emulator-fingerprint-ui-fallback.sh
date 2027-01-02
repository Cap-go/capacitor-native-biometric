#!/usr/bin/env bash
# Refs #147: UIAutomator fingerprint enrollment (Security / Pixel Imprint).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
serial="${ANDROID_SERIAL:-${MAESTRO_DEVICE:-}}"
# shellcheck source=emulator-target-guard.sh
source "$root/scripts/emulator-target-guard.sh"
serial="$(emulator_resolve_target_serial "$serial")" || exit 1
# Child helpers must stay on this exact target instead of discovering a new one.
export ANDROID_SERIAL="$serial" MAESTRO_DEVICE="$serial" EMULATOR_GUARD_VERIFIED_SERIAL="$serial"
adb_cmd=(adb -s "$serial")
ui_dump="/tmp/cr-enroll-ui.xml"
# shellcheck source=emulator-ui-lib.sh
source "$root/scripts/emulator-ui-lib.sh"

finger_touch() {
  "${adb_cmd[@]}" emu finger touch 1 >/dev/null 2>&1 || true
}

ui_has() {
  [ -f "$ui_dump" ] && grep -qi "$1" "$ui_dump"
}

tap_label() {
  emulator_tap_from_dump "$ui_dump" "$1"
}

tap_label_exact() {
  emulator_tap_label_exact "$ui_dump" "$1"
}

enter_pin() {
  emulator_tap_resource_in_dump "$ui_dump" 'com.android.settings:id/password_entry' || return 1
  sleep 0.3
  for _ in 1 2 3 4 5 6 7 8 9 10; do "${adb_cmd[@]}" shell input keyevent 67 >/dev/null 2>&1 || true; done
  for key in 8 9 10 11; do "${adb_cmd[@]}" shell input keyevent "$key" >/dev/null 2>&1 || true; done
  sleep 0.4
  tap_label 'NEXT' || tap_label 'Next' || tap_label 'Confirm' || "${adb_cmd[@]}" shell input keyevent 66
}

open_fingerprint_enrollment() {
  for component in \
    'com.android.settings/.biometrics.fingerprint.FingerprintEnrollIntroduction' \
    'com.android.settings/com.android.settings.biometrics.fingerprint.FingerprintEnrollIntroduction'; do
    "${adb_cmd[@]}" shell am start -n "$component" >/dev/null 2>&1 || true
    sleep 2
    emulator_pull_ui_dismiss_anr "$ui_dump" || true
    if ui_has 'Imprint' || ui_has 'I AGREE' || ui_has 'Touch the sensor' || ui_has 'Fingerprint'; then
      return 0
    fi
  done
  "${adb_cmd[@]}" shell am start -a android.settings.FINGERPRINT_ENROLL >/dev/null 2>&1 || true
  sleep 2
  emulator_pull_ui_dismiss_anr "$ui_dump" || true
  if ui_has 'Imprint' || ui_has 'I AGREE' || ui_has 'Touch the sensor'; then
    return 0
  fi
  "${adb_cmd[@]}" shell am start -a android.settings.LOCK_SCREEN_SETTINGS >/dev/null 2>&1 || true
  sleep 2
  emulator_pull_ui_dismiss_anr "$ui_dump" || true
  if ui_has 'Pixel Imprint' || ui_has 'Ways to unlock' || ui_has 'Touch the sensor' || ui_has 'Fingerprint'; then
    return 0
  fi
  "${adb_cmd[@]}" shell am start -a android.settings.SECURITY_SETTINGS >/dev/null 2>&1 || true
  sleep 2
  emulator_pull_ui_dismiss_anr "$ui_dump" || true
  for _ in 1 2 3 4 5; do
    if tap_label_exact 'Security & privacy'; then
      sleep 1
      break
    fi
    "${adb_cmd[@]}" shell input swipe 540 1800 540 600 350 >/dev/null 2>&1 || true
    sleep 0.4
    emulator_pull_ui_dismiss_anr "$ui_dump" || true
  done
  emulator_pull_ui_dismiss_anr "$ui_dump" || true
  for _ in 1 2 3 4 5; do
    if tap_label_exact 'Device unlock' || tap_label_exact 'Screen lock'; then
      sleep 1
      break
    fi
    "${adb_cmd[@]}" shell input swipe 540 1800 540 600 350 >/dev/null 2>&1 || true
    sleep 0.4
    emulator_pull_ui_dismiss_anr "$ui_dump" || true
  done
  sleep 1
  emulator_pull_ui_dismiss_anr "$ui_dump" || true
  # Never tap the "Set up Pixel Imprint" title: the main loop handles that setup screen.
  if ! ui_has 'Set up Pixel Imprint'; then
    tap_label 'Fingerprint unlock' || tap_label_exact 'Pixel Imprint' || tap_label 'Tap to set up fingerprint' || true
  fi
  sleep 1
}

open_fingerprint_enrollment

end=$((SECONDS + 150))
while [ "$SECONDS" -lt "$end" ]; do
  if ! emulator_pull_ui_dismiss_anr "$ui_dump"; then
    sleep 1
    continue
  fi

  if ui_has 'More security &amp; privacy' || ui_has 'More security & privacy'; then
    tap_label 'Navigate up' || "${adb_cmd[@]}" shell input keyevent 4
    sleep 1
    emulator_pull_ui_dismiss_anr "$ui_dump" || true
    tap_label_exact 'Device unlock' || tap_label_exact 'Screen lock' || true
    sleep 1
    continue
  fi

  if ui_has 'Google Search' || ui_has 'com.google.android.googlequicksearchbox'; then
    "${adb_cmd[@]}" shell am force-stop com.google.android.googlequicksearchbox >/dev/null 2>&1 || true
    "${adb_cmd[@]}" shell am force-stop com.android.chrome >/dev/null 2>&1 || true
    "${adb_cmd[@]}" shell input keyevent 3 >/dev/null 2>&1 || true
    sleep 0.5
    open_fingerprint_enrollment
    continue
  fi

  if (ui_has 'Network & internet' || ui_has 'Network &amp; internet' || ui_has 'Network &amp;amp; internet') && ui_has 'Battery'; then
    open_fingerprint_enrollment
    continue
  fi

  if fingerprint_finger1_confirmed; then
    exit 0
  fi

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
    sleep 2
    continue
  fi

  if ui_has 'Set up Pixel Imprint' || ui_has 'How it works'; then
    tap_label 'MORE' || tap_label 'More' || tap_label 'I AGREE' || "${adb_cmd[@]}" shell input tap 911 2242
    sleep 2
    continue
  fi

  if ui_has 'Ways to unlock' || ui_has 'Tap to set up fingerprint'; then
    tap_label_exact 'Pixel Imprint' || tap_label 'Tap to set up fingerprint' || tap_label 'Fingerprint unlock' || true
    sleep 1
    continue
  fi

  if ui_has 'I AGREE'; then
    tap_label 'I AGREE'
    sleep 1
    continue
  fi

  if ui_has 'Re-enter your PIN' || ui_has 'Enter your device PIN' || ui_has 'Enter your PIN' || ui_has 'Confirm your PIN' || ui_has 'Choose your PIN'; then
    enter_pin || tap_label '1' || true
    sleep 1
    continue
  fi

  if ui_has 'PIN' && ui_has 'Continue'; then
    enter_pin || true
    tap_label 'Continue' || tap_label 'NEXT' || true
    sleep 1
    continue
  fi

  tapped=0
  for label in MORE Next NEXT 'Add fingerprint' 'Fingerprint unlock' Fingerprint 'Set up'; do
    if tap_label "$label"; then
      tapped=1
      sleep 0.8
      break
    fi
  done

  if [ "$tapped" -eq 0 ]; then
    "${adb_cmd[@]}" shell input swipe 540 1800 540 600 350 >/dev/null 2>&1 || true
    sleep 0.6
  fi
done

if fingerprint_finger1_confirmed; then
  exit 0
fi
exit 1
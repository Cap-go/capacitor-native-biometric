# Refs #147: fail-closed target selection for the emulator helper scripts (source from other scripts).
# These helpers change device settings, set a PIN, uninstall apps and inject input, so they must never
# run against a physical phone. Resolve exactly one ADB target and require it to be an emulator.

emulator_target_is_emulator() {
  local serial="${1:?serial}" attempt prop value
  # Proof is the emulator's own properties or its console (`adb emu`); the serial name alone is not
  # enough because adb also names any forwarded local port emulator-<port>. Retry because adb can fail
  # transiently while another tool (Maestro) is using the adb server.
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    for prop in ro.kernel.qemu ro.boot.qemu; do
      value="$(adb -s "$serial" shell getprop "$prop" 2>/dev/null </dev/null | tr -d '\r[:space:]')"
      [ "$value" = "1" ] && return 0
    done
    value="$(adb -s "$serial" shell getprop ro.hardware 2>/dev/null </dev/null | tr -d '\r[:space:]')"
    case "$value" in
      ranchu | goldfish) return 0 ;;
      ?*) return 1 ;;
    esac
    [ "$attempt" -lt 10 ] && sleep 1
  done
  return 1
}

# Prints the pinned serial. Uses the given serial, or the single attached device when none is given.
emulator_resolve_target_serial() {
  local serial="${1:-}" devices count
  if [ -z "$serial" ]; then
    devices="$(adb devices 2>/dev/null | awk 'NR > 1 && $2 == "device" { print $1 }')"
    count="$(printf '%s\n' "$devices" | grep -c . || true)"
    if [ "$count" -ne 1 ]; then
      echo "emulator-target-guard: expected exactly one ADB device, found $count; set ANDROID_SERIAL to an emulator" >&2
      return 1
    fi
    serial="$devices"
  fi
  # A parent helper that already verified this exact serial exports it, so children do not re-probe
  # the device while Maestro holds the adb server.
  if [ "${EMULATOR_GUARD_VERIFIED_SERIAL:-}" = "$serial" ]; then
    printf '%s\n' "$serial"
    return 0
  fi
  if ! emulator_target_is_emulator "$serial"; then
    echo "emulator-target-guard: refusing to act on $serial, it is not an Android emulator" >&2
    return 1
  fi
  printf '%s\n' "$serial"
}

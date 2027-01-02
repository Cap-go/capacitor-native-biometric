// Refs #147: the emulator helpers refuse physical devices and ambiguous ADB targets, and prompt detection
// still works when `dumpsys window` output is large (fake adb, no emulator).
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const scripts = dirname(fileURLToPath(import.meta.url));
const work = mkdtempSync(join(tmpdir(), 'emu-guard-'));
after(() => rmSync(work, { recursive: true, force: true }));
const binDir = join(work, 'bin');
mkdirSync(binDir);
// Fake adb. FAKE_DEVICES lists attached serials; FAKE_EMULATORS lists the serials that report ro.kernel.qemu=1.
// Every mutating call is appended to FAKE_LOG. `dumpsys window` prints a BiometricPrompt line then FAKE_BIG bytes.
writeFileSync(
  join(binDir, 'adb'),
  `#!/usr/bin/env bash
serial=
if [ "$1" = "-s" ]; then serial="$2"; shift 2; fi
case "$*" in
  devices)
    echo "List of devices attached"
    # FAKE_SWAP_TO replaces the sole device after the first discovery (a different emulator took its place).
    if [ -n "\${FAKE_SWAP_TO:-}" ] && [ -e "$FAKE_LOG.discovered" ]; then FAKE_DEVICES="$FAKE_SWAP_TO"; FAKE_EMULATORS="$FAKE_SWAP_TO"; fi
    touch "$FAKE_LOG.discovered"
    for d in $FAKE_DEVICES; do printf '%s\\tdevice\\n' "$d"; done ;;
  "shell getprop ro.kernel.qemu")
    if [ -n "\${FAKE_SWAP_TO:-}" ] && [ "$serial" = "$FAKE_SWAP_TO" ]; then echo 1; exit 0; fi
    case " $FAKE_EMULATORS " in *" $serial "*) echo 1 ;; *) echo 0 ;; esac ;;
  "shell getprop ro.boot.qemu") echo ;;
  "shell getprop ro.hardware") echo qcom ;;
  *settings_fingerprint*) echo "$serial store-read" >>"$FAKE_LOG"; printf '%s' "\${FAKE_STORE:-}" ;;
  "shell dumpsys window")
    echo "mCurrentFocus=Window{1 u0 BiometricPrompt}"
    head -c "\${FAKE_BIG:-0}" /dev/zero | tr '\\0' 'x' ;;
  *) echo "$serial $*" >>"$FAKE_LOG"; exit 1 ;;
esac
`,
);
chmodSync(join(binDir, 'adb'), 0o755);

function run(script, env, args = []) {
  const log = join(work, `log-${Math.random().toString(36).slice(2)}`);
  const result = spawnSync('bash', [join(scripts, script), ...args], {
    env: { PATH: `${binDir}:${process.env.PATH}`, FAKE_LOG: log, TMPDIR: work, ...env },
    encoding: 'utf8',
    timeout: 30000,
  });
  const calls = existsSync(log) ? readFileSync(log, 'utf8') : '';
  return { ...result, calls };
}

for (const script of [
  'enroll-emulator-fingerprint.sh',
  'dismiss-emulator-system-dialogs.sh',
  'maestro-emulator-fingerprint.sh',
]) {
  test(`${script} refuses a single physical device`, () => {
    const r = run(script, { FAKE_DEVICES: 'R5CT12345', FAKE_EMULATORS: '' });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /not an Android emulator/);
    assert.equal(r.calls, '');
  });

  test(`${script} refuses an ambiguous target`, () => {
    const r = run(script, { FAKE_DEVICES: 'emulator-5554 R5CT12345', FAKE_EMULATORS: 'emulator-5554' });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /expected exactly one ADB device, found 2/);
    assert.equal(r.calls, '');
  });

  test(`${script} refuses an explicit physical serial`, () => {
    const r = run(script, {
      ANDROID_SERIAL: 'R5CT12345',
      FAKE_DEVICES: 'emulator-5554 R5CT12345',
      FAKE_EMULATORS: 'emulator-5554',
    });
    assert.notEqual(r.status, 0);
    assert.equal(r.calls, '');
  });
}

test('run-confirmation-required-maestro.sh stops when the boot wait times out', () => {
  // A fake `timeout` that reports expiry: nothing may run on the device afterwards.
  const tbin = join(work, 'timeout-bin');
  mkdirSync(tbin, { recursive: true });
  writeFileSync(join(tbin, 'timeout'), '#!/usr/bin/env bash\nexit 124\n');
  chmodSync(join(tbin, 'timeout'), 0o755);
  const r = spawnSync('bash', [join(scripts, 'run-confirmation-required-maestro.sh'), 'android', '/nonexistent.apk'], {
    env: {
      PATH: `${tbin}:${binDir}:${process.env.PATH}`,
      FAKE_LOG: join(work, 'boot-log'),
      FAKE_DEVICES: 'emulator-5554',
      FAKE_EMULATORS: 'emulator-5554',
      MAESTRO_OUT: join(work, 'boot-out'),
    },
    encoding: 'utf8',
    timeout: 30000,
  });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /boot wait timed out/);
  assert.equal(existsSync(join(work, 'boot-log')), false);
  assert.equal(existsSync(join(work, 'boot-out', 'android-enroll-fingerprint.log')), false);
});

test('finger touch helper detects the prompt in a large dumpsys window output', () => {
  const r = run('biometric-prompt-finger-touch.sh', {
    FAKE_DEVICES: 'emulator-5554',
    FAKE_EMULATORS: 'emulator-5554',
    FAKE_BIG: String(1024 * 1024),
    BIOMETRIC_FINGER_TOUCH_TIMEOUT_SEC: '4',
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.calls, /emulator-5554 emu finger touch 1/);
});

test('enroll-emulator-fingerprint.sh keeps child helpers on the pinned emulator', () => {
  // Finger 1 is already enrolled, so the script only prepares the device (dismiss child + unlock) and exits.
  const r = run('enroll-emulator-fingerprint.sh', {
    FAKE_DEVICES: 'emulator-5554',
    FAKE_EMULATORS: 'emulator-5554',
    FAKE_SWAP_TO: 'emulator-5556',
    FAKE_STORE: '<fingerprints><fingerprint fingerId="1" groupId="0" deviceId="0" /></fingerprints>',
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.calls, /^emulator-5554 /m);
  assert.doesNotMatch(r.calls, /emulator-5556/);
});

function resolve(serial, env) {
  return spawnSync(
    'bash',
    ['-c', 'source "$0"; emulator_resolve_target_serial "$1"', join(scripts, 'emulator-target-guard.sh'), serial],
    {
      env: { PATH: `${binDir}:${process.env.PATH}`, FAKE_LOG: join(work, 'resolve-log'), ...env },
      encoding: 'utf8',
      timeout: 30000,
    },
  );
}

test('guard rejects a forwarded phone named emulator-<port> and honours a parent verification', () => {
  // adb names any forwarded local port emulator-<port>, so the name alone proves nothing.
  assert.notEqual(resolve('emulator-5554', { FAKE_DEVICES: 'emulator-5554', FAKE_EMULATORS: '' }).status, 0);
  // A parent that verified this exact serial lets children skip re-probing while Maestro holds adb.
  const r = resolve('emulator-5554', { FAKE_EMULATORS: '', EMULATOR_GUARD_VERIFIED_SERIAL: 'emulator-5554' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), 'emulator-5554');
  assert.notEqual(
    resolve('emulator-5556', { FAKE_EMULATORS: '', EMULATOR_GUARD_VERIFIED_SERIAL: 'emulator-5554' }).status,
    0,
  );
});

test('guard accepts a host:port emulator by its qemu property and rejects lookalike serials', () => {
  assert.equal(resolve('127.0.0.1:5601', { FAKE_EMULATORS: '127.0.0.1:5601' }).status, 0);
  assert.notEqual(resolve('emulator-abc', { FAKE_EMULATORS: '' }).status, 0);
  assert.notEqual(resolve('127.0.0.1:5601', { FAKE_EMULATORS: '' }).status, 0);
});

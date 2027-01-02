// Refs #147: the finger touch helper only touches after this run's Maestro prompt screenshot is fully written
// (fake adb, no emulator).
import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const helper = join(dirname(fileURLToPath(import.meta.url)), 'biometric-prompt-finger-touch.sh');
const work = mkdtempSync(join(tmpdir(), 'finger-gate-'));
after(() => rmSync(work, { recursive: true, force: true }));
const binDir = join(work, 'bin');
mkdirSync(binDir);
// Fake adb: the BiometricPrompt window is always visible; each `emu finger touch` is appended to FAKE_TOUCH_LOG.
writeFileSync(
  join(binDir, 'adb'),
  `#!/usr/bin/env bash
[ "$1" = "-s" ] && shift 2
case "$*" in
  "devices") printf 'List of devices attached\nemulator-5554\tdevice\n' ;;
  "shell getprop ro.kernel.qemu") echo 1 ;;
  "shell dumpsys window") echo "mCurrentFocus=Window{1 u0 BiometricPrompt}" ;;
  "emu finger touch 1") echo touch >>"$FAKE_TOUCH_LOG" ;;
  *) exit 1 ;;
esac
`,
);
chmodSync(join(binDir, 'adb'), 0o755);

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_IEND = Buffer.from([0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
const completePng = Buffer.concat([PNG_SIGNATURE, Buffer.alloc(32, 1), PNG_IEND]);
const partialPng = Buffer.concat([PNG_SIGNATURE, Buffer.alloc(32, 1)]);

// One shared debug root for every run, like a reused maestro-artifacts directory.
const debugRoot = join(work, 'android-default-debug');
const shot = join(debugRoot, 'nested', 'cr-default-01-prompt.png');
mkdirSync(dirname(shot), { recursive: true });

function runHelper(name, steps) {
  const touchLog = join(work, `${name}-touches.log`);
  return new Promise((resolve) => {
    const child = spawn('bash', [helper], {
      env: {
        PATH: `${binDir}:${process.env.PATH}`,
        BIOMETRIC_FINGER_TOUCH_TIMEOUT_SEC: '4',
        BIOMETRIC_FINGER_TOUCH_DEBUG_DIR: debugRoot,
        BIOMETRIC_FINGER_TOUCH_GATE_SNAPSHOT: 'cr-default-01-prompt',
        FAKE_TOUCH_LOG: touchLog,
      },
    });
    for (const [afterMs, content] of steps) {
      setTimeout(() => writeFileSync(shot, content), afterMs);
    }
    child.on('exit', (code) => {
      const touches = existsSync(touchLog) ? readFileSync(touchLog, 'utf8').split('\n').filter(Boolean).length : 0;
      resolve({ code, touches });
    });
  });
}

test('first run: the complete prompt screenshot releases the gate', async () => {
  const result = await runHelper('first', [[1000, completePng]]);
  assert.equal(result.code, 0);
  assert.ok(result.touches > 0);
});

test('second run in the same root: the earlier run screenshot does not release the gate', async () => {
  const result = await runHelper('second-stale', []);
  assert.deepEqual(result, { code: 1, touches: 0 });
});

test('a screenshot file created but not yet fully written does not release the gate', async () => {
  const result = await runHelper('partial', [
    [500, Buffer.alloc(0)],
    [1000, partialPng],
  ]);
  assert.deepEqual(result, { code: 1, touches: 0 });
});

test('the screenshot finishing during this run releases the gate', async () => {
  const result = await runHelper('finish', [
    [500, Buffer.alloc(0)],
    [1500, completePng],
  ]);
  assert.equal(result.code, 0);
  assert.ok(result.touches > 0);
});

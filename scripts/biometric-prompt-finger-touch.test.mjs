// Refs #147: the finger touch helper only touches after this run's Maestro prompt screenshot (fake adb, no emulator).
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
  "shell dumpsys window") echo "mCurrentFocus=Window{1 u0 BiometricPrompt}" ;;
  "emu finger touch 1") echo touch >>"$FAKE_TOUCH_LOG" ;;
  *) exit 1 ;;
esac
`,
);
chmodSync(join(binDir, 'adb'), 0o755);

function runHelper(name, { staleShot, freshShotAfterMs }) {
  const debugDir = join(work, `${name}-debug`, 'nested');
  mkdirSync(debugDir, { recursive: true });
  const shot = join(debugDir, 'cr-default-01-prompt.png');
  if (staleShot) {
    writeFileSync(shot, 'old run');
  }
  const touchLog = join(work, `${name}-touches.log`);
  return new Promise((resolve) => {
    const child = spawn('bash', [helper], {
      env: {
        PATH: `${binDir}:${process.env.PATH}`,
        BIOMETRIC_FINGER_TOUCH_TIMEOUT_SEC: '4',
        BIOMETRIC_FINGER_TOUCH_DEBUG_DIR: join(work, `${name}-debug`),
        BIOMETRIC_FINGER_TOUCH_GATE_SNAPSHOT: 'cr-default-01-prompt',
        FAKE_TOUCH_LOG: touchLog,
      },
    });
    if (freshShotAfterMs !== undefined) {
      setTimeout(() => writeFileSync(shot, 'this run'), freshShotAfterMs);
    }
    child.on('exit', (code) => {
      const touches = existsSync(touchLog) ? readFileSync(touchLog, 'utf8').split('\n').filter(Boolean).length : 0;
      resolve({ code, touches });
    });
  });
}

test('a screenshot left by an earlier run does not release the gate', async () => {
  const result = await runHelper('stale', { staleShot: true });
  assert.deepEqual(result, { code: 1, touches: 0 });
});

test('the screenshot written during this run releases the gate', async () => {
  const result = await runHelper('fresh', { staleShot: true, freshShotAfterMs: 1500 });
  assert.equal(result.code, 0);
  assert.ok(result.touches > 0);
});

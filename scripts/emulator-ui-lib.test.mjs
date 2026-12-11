// Refs #147: fingerprint helpers in emulator-ui-lib.sh, driven by a fake adb (no emulator needed).
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const lib = join(dirname(fileURLToPath(import.meta.url)), 'emulator-ui-lib.sh');
const binDir = mkdtempSync(join(tmpdir(), 'fake-adb-'));
after(() => rmSync(binDir, { recursive: true, force: true }));
// Fake adb: `shell dumpsys fingerprint` prints FAKE_DUMPSYS, the root store read prints FAKE_STORE.
writeFileSync(
  join(binDir, 'adb'),
  `#!/usr/bin/env bash
[ "$1" = "-s" ] && shift 2
[ "$1" = "shell" ] || exit 0
shift
case "$*" in
  "dumpsys fingerprint") printf '%s' "\${FAKE_DUMPSYS:-}" ;;
  *settings_fingerprint*) printf '%b' "\${FAKE_STORE:-}" ;;
esac
`,
);
chmodSync(join(binDir, 'adb'), 0o755);

const dumpsys = (count) => `{"service":"FingerprintProvider","prints":[{"id":0,"count":${count},"accept":0}]}`;
const store = (...ids) =>
  `ABX\\0<fingerprints>${ids.map((id) => `<fingerprint fingerId="${id}" groupId="0" deviceId="0" />`).join('')}</fingerprints>`;

function run(fn, env) {
  const result = spawnSync('bash', ['-c', 'adb_cmd=(adb); source "$0"; $1', lib, fn], {
    env: { PATH: `${binDir}:${process.env.PATH}`, ...env },
    encoding: 'utf8',
  });
  return { code: result.status, out: result.stdout.trim() };
}

const confirmed = (env) => run('fingerprint_finger1_confirmed', env).code === 0;

test('enrolled IDs are read from the store, NUL bytes stripped', () => {
  assert.deepEqual(run('fingerprint_enrolled_ids', { FAKE_STORE: store(12, 1) }), { code: 0, out: '12 1' });
  assert.equal(run('fingerprint_enrolled_ids', {}).code, 1);
});

test('finger 1 state reflects the enrolled IDs', () => {
  assert.equal(run('fingerprint_finger1_state', { FAKE_STORE: store(1) }).out, 'yes');
  assert.equal(run('fingerprint_finger1_state', { FAKE_STORE: store(2) }).out, 'no');
  assert.equal(run('fingerprint_finger1_state', {}).out, 'unknown');
});

test('user 0 count distinguishes unreadable from zero', () => {
  assert.deepEqual(run('fingerprint_user0_count', { FAKE_DUMPSYS: dumpsys(0) }), { code: 0, out: '0' });
  assert.deepEqual(run('fingerprint_user0_count', { FAKE_DUMPSYS: dumpsys(2) }), { code: 0, out: '2' });
  assert.deepEqual(run('fingerprint_user0_count', { FAKE_DUMPSYS: 'Can\'t find service' }), { code: 1, out: '' });
});

test('readable IDs decide confirmation regardless of count growth', () => {
  assert.equal(confirmed({ FAKE_STORE: store(1), FAKE_DUMPSYS: dumpsys(1) }), true);
  assert.equal(confirmed({ FAKE_STORE: store(2), FAKE_DUMPSYS: dumpsys(1), FINGERPRINT_BASELINE_COUNT: '0' }), false);
});

test('unreadable IDs confirm only on growth past a readable baseline', () => {
  assert.equal(confirmed({ FAKE_DUMPSYS: dumpsys(1), FINGERPRINT_BASELINE_COUNT: '0' }), true);
  assert.equal(confirmed({ FAKE_DUMPSYS: dumpsys(1), FINGERPRINT_BASELINE_COUNT: '1' }), false);
  assert.equal(confirmed({ FAKE_DUMPSYS: 'garbage', FINGERPRINT_BASELINE_COUNT: '0' }), false);
});

test('failed baseline read followed by an existing enrollment does not confirm', () => {
  assert.equal(confirmed({ FAKE_DUMPSYS: dumpsys(1), FINGERPRINT_BASELINE_COUNT: 'unknown' }), false);
  assert.equal(confirmed({ FAKE_DUMPSYS: dumpsys(1) }), false);
});

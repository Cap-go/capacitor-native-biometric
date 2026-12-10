// confirmationRequired Maestro harness (Refs #147). Flows assert on text written from plugin outcomes only.
import { NativeBiometric } from '@capgo/capacitor-native-biometric';

export function initConfirmationRequiredE2e() {
  const status = document.getElementById('cr-status');
  if (!status) {
    return;
  }

  async function run(label, action) {
    status.textContent = 'CR pending';
    try {
      const detail = await action();
      status.textContent = `${label} ok ${detail}`;
    } catch (error) {
      status.textContent = `${label} error code=${error?.code ?? 'none'} message=${error?.message ?? String(error)}`;
    }
  }

  document.getElementById('cr-verify-default')?.addEventListener('click', () =>
    run('CR verify default', async () => {
      await NativeBiometric.verifyIdentity({
        title: 'CR default',
        reason: 'Maestro default confirmationRequired omitted',
      });
      return 'confirmationRequired=omitted';
    }),
  );

  document.getElementById('cr-verify-no-confirm')?.addEventListener('click', () =>
    run('CR verify no confirm', async () => {
      await NativeBiometric.verifyIdentity({
        title: 'CR no confirm',
        reason: 'Maestro confirmationRequired false',
        confirmationRequired: false,
      });
      return 'confirmationRequired=false';
    }),
  );

  void NativeBiometric.getPluginVersion()
    .catch(() => {})
    .finally(() => {
      status.textContent = 'CR ready';
    });
}
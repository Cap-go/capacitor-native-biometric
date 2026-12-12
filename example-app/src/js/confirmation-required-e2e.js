// confirmationRequired Maestro harness (Refs #147). Status lines use CR outcome * only (never button labels).
import { NativeBiometric } from '@capgo/capacitor-native-biometric';

export function initConfirmationRequiredE2e() {
  const status = document.getElementById('cr-status');
  if (!status) {
    return;
  }

  let verificationActive = false;

  async function run(outcomePrefix, action) {
    verificationActive = true;
    status.textContent = 'CR pending';
    try {
      const detail = await action();
      status.textContent = `${outcomePrefix} ok ${detail}`;
    } catch (error) {
      status.textContent = `${outcomePrefix} error code=${error?.code ?? 'none'} message=${error?.message ?? String(error)}`;
    }
  }

  document.getElementById('cr-verify-default')?.addEventListener('click', () =>
    run('CR outcome default', async () => {
      await NativeBiometric.verifyIdentity({
        title: 'CR default',
        reason: 'Maestro default confirmationRequired omitted',
      });
      return 'confirmationRequired=omitted';
    }),
  );

  document.getElementById('cr-verify-no-confirm')?.addEventListener('click', () =>
    run('CR outcome no_confirm', async () => {
      await NativeBiometric.verifyIdentity({
        title: 'CR no confirm',
        reason: 'Maestro confirmationRequired false',
        confirmationRequired: false,
      });
      return 'confirmationRequired=false';
    }),
  );

  status.textContent = 'CR ready';
  void (async () => {
    try {
      const availability = await NativeBiometric.isAvailable();
      if (!verificationActive) {
        status.textContent = `CR ready biometry=${availability.biometryType} strong=${availability.strongBiometryIsAvailable}`;
      }
    } catch {
      if (!verificationActive) {
        status.textContent = 'CR ready biometry=unknown';
      }
    }
  })();
}
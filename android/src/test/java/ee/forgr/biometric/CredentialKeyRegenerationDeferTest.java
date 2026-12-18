package ee.forgr.biometric;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Documents that deferred credential key regeneration must finish before {@code BiometricPrompt}
 * authenticates the encrypt cipher, not after the prompt in the commit path.
 */
public class CredentialKeyRegenerationDeferTest {

    @Test
    public void deferredRegenerationBelongsInEncryptCryptoObjectPath() {
        assertTrue(CredentialKeyRegenerationDefer.regenerationBeforeBiometricPrompt(true));
        assertFalse(CredentialKeyRegenerationDefer.regenerationBeforeBiometricPrompt(false));
    }
}

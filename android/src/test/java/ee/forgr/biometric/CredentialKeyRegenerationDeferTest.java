package ee.forgr.biometric;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Regeneration must be detected before choosing the encrypt cipher, not after encrypt starts. */
public class CredentialKeyRegenerationDeferTest {

    @Test
    public void regenerationIsRequiredBeforeEncryptWhenAccessControlChanges() {
        assertTrue(CredentialKeyRegeneration.needsRegenerationForExistingAlias(0, 0, 2, 1));
    }

    @Test
    public void validityWindowRetryMustRegenerateWhenAuthValidityDurationChanges() {
        assertTrue(CredentialKeyRegeneration.needsRegenerationForExistingAlias(0, 30, 2, 2));
        assertTrue(CredentialKeyRegeneration.needsRegenerationForExistingAlias(30, 0, 2, 2));
    }
}

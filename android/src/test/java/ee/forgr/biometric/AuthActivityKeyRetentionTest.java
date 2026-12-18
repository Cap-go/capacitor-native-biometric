package ee.forgr.biometric;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class AuthActivityKeyRetentionTest {

    @Test
    public void replacementKeyKeptWhenCiphertextInstalledBeforeCommitFails() {
        assertFalse(AuthActivity.shouldDeleteReplacementCredentialKeyOnRestore(false, true));
    }

    @Test
    public void replacementKeyDeletedWhenEncryptionNeverReachedPreferences() {
        assertTrue(AuthActivity.shouldDeleteReplacementCredentialKeyOnRestore(false, false));
    }

    @Test
    public void replacementKeyKeptAfterDiskPersistSucceeds() {
        assertFalse(AuthActivity.shouldDeleteReplacementCredentialKeyOnRestore(true, false));
    }
}

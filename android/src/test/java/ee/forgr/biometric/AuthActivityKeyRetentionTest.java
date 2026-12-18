package ee.forgr.biometric;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class AuthActivityKeyRetentionTest {

    private Context context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    @Test
    public void replacementKeyKeptWhenCiphertextInstalledBeforeCommitFails() {
        assertFalse(AuthActivity.shouldDeleteReplacementCredentialKeyOnRestore(false, true, null, null, null));
    }

    @Test
    public void replacementKeyDeletedWhenEncryptionNeverReachedPreferences() {
        assertTrue(AuthActivity.shouldDeleteReplacementCredentialKeyOnRestore(false, false, null, null, null));
    }

    @Test
    public void replacementKeyKeptAfterDiskPersistSucceeds() {
        assertFalse(AuthActivity.shouldDeleteReplacementCredentialKeyOnRestore(true, false, null, null, null));
    }

    @Test
    public void replacementKeyKeptWhenPreferencesStillHoldIntendedCiphertext() {
        String prefsName = "AuthActivityKeyRetentionTest_ciphertext";
        SharedPreferences prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
        prefs.edit().putString("secure_example.com", "new-cipher").commit();
        assertFalse(AuthActivity.shouldDeleteReplacementCredentialKeyOnRestore(false, false, prefs, "example.com", "new-cipher"));
    }
}

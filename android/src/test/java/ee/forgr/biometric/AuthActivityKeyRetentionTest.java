package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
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
    public void timedCredentialEncrypt_mustNotPersistSymmetricFormatMarker() {
        assertFalse(AuthActivity.shouldPersistSymmetricFormatMarker("setCredentials", 60));
        assertFalse(AuthActivity.shouldPersistSymmetricFormatMarker("setCredentials", 0));
    }

    @Test
    public void timedSecureDataEncrypt_mayPersistSymmetricFormatMarker() {
        assertTrue(AuthActivity.shouldPersistSymmetricFormatMarker("setSecureData", 60));
        assertFalse(AuthActivity.shouldPersistSymmetricFormatMarker("setSecureData", 0));
    }

    @Test
    public void symmetricFormatKey_forServerSite_collidesWithSecurePayloadOfSiteFormatServer() {
        String collidingFormatKey = SecureCredentialPreferences.legacyFormatKey("site");
        String otherServerPayloadKey = "secure_" + "site_format";
        assertEquals(otherServerPayloadKey, collidingFormatKey);
        assertFalse(otherServerPayloadKey.equals(AsymmetricSecureDataHelper.secureFormatKey("site")));
    }

    @Test
    public void isProtectedPayloadPreferenceKey_excludesTimedFormatMarkerFromPayloadScan() {
        assertFalse(LegacyItemCleanup.isProtectedPayloadPreferenceKey(AsymmetricSecureDataHelper.secureFormatKey("timed-server")));
    }

    @Test
    public void timedSecureData_mustNotPersistFormatMarkerWhenSlotHoldsCredentialCiphertext() {
        String prefsName = "AuthActivityKeyRetentionTest_format_collision";
        SharedPreferences prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE);
        String collidingKey = AsymmetricSecureDataHelper.secureFormatKey("data_site");
        prefs.edit().clear().commit();
        prefs.edit().putString(collidingKey, "protected-credential-ciphertext").commit();
        assertFalse(AuthActivity.symmetricFormatMetadataSlotAvailable(prefs, "data_site"));
        assertFalse(AuthActivity.shouldPersistSymmetricFormatMarker("setSecureData", 60, prefs, "data_site"));
        assertTrue(AuthActivity.shouldPersistSymmetricFormatMarker("setSecureData", 60, prefs, "data_other"));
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

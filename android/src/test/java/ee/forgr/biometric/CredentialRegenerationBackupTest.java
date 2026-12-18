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
public class CredentialRegenerationBackupTest {

    private SharedPreferences prefs;

    @Before
    public void setUp() {
        Context context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences("CredentialRegenerationBackupTest", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @Test
    public void captureAndRestorePreferences_roundTripsProtectedEntryMetadata() {
        prefs
            .edit()
            .putString("secure_example.com", "cipher")
            .putInt("secure_example.com_access_control", 2)
            .putInt("secure_example.com_validity", 30)
            .putInt("secure_example.com_auth_scheme", 3)
            .commit();

        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        assertTrue(backup.hasRecoverableCiphertext());

        prefs.edit().clear().commit();
        backup.restorePreferences(prefs, "example.com");

        assertEquals("cipher", prefs.getString("secure_example.com", null));
        assertEquals(2, prefs.getInt("secure_example.com_access_control", -1));
        assertEquals(30, prefs.getInt("secure_example.com_validity", -1));
        assertEquals(3, prefs.getInt("secure_example.com_auth_scheme", -1));
    }

    @Test
    public void hasRecoverableCiphertext_isFalseWhenNothingWasStored() {
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        assertFalse(backup.hasRecoverableCiphertext());
    }

    @Test
    public void canRestorePreferences_isFalseAfterPlainCredentialsSave() {
        prefs.edit().putString("secure_example.com", "old").commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        prefs.edit().remove("secure_example.com").putString("example.com-username", "u").putString("example.com-password", "p").commit();
        assertFalse(backup.canRestorePreferences(prefs, "example.com"));
    }

    @Test
    public void canRestorePreferences_isTrueWhileCiphertextMatchesBackup() {
        prefs.edit().putString("secure_example.com", "old").commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        assertTrue(backup.canRestorePreferences(prefs, "example.com"));
    }
}

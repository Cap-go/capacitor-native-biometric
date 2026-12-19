package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import java.security.GeneralSecurityException;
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
    public void captureAndRestorePreferences_preservesEmbeddedKeyAliasPayload() throws GeneralSecurityException {
        String server = "example.com";
        String suffixAlias = CredentialKeyRegeneration.numberedRotationAlias(server, 2);
        String stored = ProtectedCredentialPreferences.formatStoredCredentialPayload(server, suffixAlias, "cipher");
        prefs.edit().putString("secure_" + server, stored).putInt("secure_" + server + "_access_control", 2).commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, server);
        prefs.edit().remove("secure_" + server).commit();
        backup.restorePreferences(prefs, server);
        assertEquals(stored, ProtectedCredentialPreferences.readStoredPayload(prefs, server));
    }

    @Test
    public void captureAndRestorePreferences_roundTripsProtectedEntryMetadata() throws GeneralSecurityException {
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
    public void restorePreferences_removesAuthSchemeSlotWhenItWasAbsentAtCapture() throws GeneralSecurityException {
        prefs.edit().putString("secure_example.com", "cipher").putInt("secure_example.com_access_control", 2).commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        prefs.edit().putInt("secure_example.com_auth_scheme", 0).commit();
        backup.restorePreferences(prefs, "example.com");
        assertFalse(prefs.contains("secure_example.com_auth_scheme"));
    }

    @Test
    public void hasRecoverableCiphertext_isFalseWhenNothingWasStored() throws GeneralSecurityException {
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        assertFalse(backup.hasRecoverableCiphertext());
    }

    @Test
    public void canRestorePreferences_isFalseAfterPlainCredentialsSave() throws GeneralSecurityException {
        prefs.edit().putString("secure_example.com", "old").commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        prefs.edit().remove("secure_example.com").putString("example.com-username", "u").putString("example.com-password", "p").commit();
        assertFalse(backup.canRestorePreferences(prefs, "example.com"));
    }

    @Test
    public void canRestorePreferences_refusesWhenPlainFieldsAddedButCiphertextStillMatchesBackup() throws GeneralSecurityException {
        prefs
            .edit()
            .putString("secure_example.com", "old")
            .putString("example.com-username", "u")
            .putString("example.com-password", "p")
            .commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        assertEquals("old", backup.ciphertext);
        assertFalse(backup.canRestorePreferences(prefs, "example.com"));
    }

    @Test
    public void canRestorePreferences_isTrueWhileCiphertextMatchesBackup() throws GeneralSecurityException {
        prefs.edit().putString("secure_example.com", "old").commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "example.com");
        assertTrue(backup.canRestorePreferences(prefs, "example.com"));
    }

    @Test
    public void canRestorePreferences_refusesWhenMetadataSlotChanged() throws GeneralSecurityException {
        prefs.edit().putString("secure_data_token", "old").putInt("secure_data_token_validity", 30).commit();
        CredentialRegenerationBackup backup = CredentialRegenerationBackup.capture(prefs, "data_token");
        prefs.edit().putString("secure_data_token_validity", "other-item-ciphertext").commit();
        assertFalse(backup.canRestorePreferences(prefs, "data_token"));
    }

    @Test
    public void capture_throwsWhenValidityKeyHoldsUnexpectedType() {
        prefs.edit().putString("secure_site_validity", "not-an-int").commit();
        boolean threw = false;
        try {
            CredentialRegenerationBackup.capture(prefs, "site");
        } catch (GeneralSecurityException expected) {
            threw = true;
        }
        assertTrue(threw);
    }
}

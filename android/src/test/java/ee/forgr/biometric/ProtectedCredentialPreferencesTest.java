package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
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
public class ProtectedCredentialPreferencesTest {

    private SharedPreferences prefs;

    @Before
    public void setUp() {
        Context context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences("ProtectedCredentialPreferencesTest", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @Test
    public void readMetadataInt_readsIntegerMetadata() throws GeneralSecurityException {
        prefs.edit().putInt("secure_example.com_access_control", 2).commit();
        assertEquals(2, ProtectedCredentialPreferences.readMetadataInt(prefs, "secure_example.com_access_control", 0));
    }

    @Test
    public void embeddedAliasPayload_roundTripsAliasAndCiphertext() throws GeneralSecurityException {
        String server = "example.com";
        String suffixAlias = CredentialKeyRegeneration.CREDENTIAL_ROTATION_PREFIX + server + "_2";
        String ciphertext = "dGVzdA==";
        String stored = ProtectedCredentialPreferences.formatStoredCredentialPayload(server, suffixAlias, ciphertext);
        prefs.edit().putString("secure_" + server, stored).commit();
        assertEquals(suffixAlias, ProtectedCredentialPreferences.resolveCredentialKeyAlias(prefs, server));
        assertEquals(ciphertext, ProtectedCredentialPreferences.readCiphertext(prefs, server));
        assertEquals(stored, ProtectedCredentialPreferences.readStoredPayload(prefs, server));
    }

    @Test
    public void readMetadataInt_throwsWhenValidityKeyHoldsStringPayload() {
        prefs.edit().putString("secure_site_validity", "ciphertext").commit();
        boolean threw = false;
        try {
            ProtectedCredentialPreferences.readMetadataInt(prefs, "secure_site_validity", 0);
        } catch (GeneralSecurityException expected) {
            threw = true;
        }
        assertTrue(threw);
    }
}

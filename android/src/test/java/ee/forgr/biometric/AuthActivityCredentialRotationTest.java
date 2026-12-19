package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class AuthActivityCredentialRotationTest {

    private SharedPreferences prefs;

    @Before
    public void setUp() {
        Context context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences("AuthActivityCredentialRotationTest", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @Test
    public void failedStagedRotationRestore_doesNotRegenerateCanonicalKey() {
        assertFalse(AuthActivity.shouldRegenerateCanonicalKeyAfterFailedRotationRestore("NativeBiometricCredentialRotation_example.com"));
        assertTrue(AuthActivity.shouldRegenerateCanonicalKeyAfterFailedRotationRestore(null));
    }

    @Test
    public void suffixedRotationAlias_persistsInPreferencesForLaterReadsAndRotations() throws Exception {
        String server = "example.com";
        String staged = CredentialKeyRegeneration.stagedAlias(server);
        prefs
            .edit()
            .putString(LegacyItemCleanup.credentialUsernameKey(staged), "plain-user")
            .putString(LegacyItemCleanup.credentialPasswordKey(staged), "plain-pass")
            .commit();
        String suffix2 = CredentialKeyRegeneration.CREDENTIAL_ROTATION_PREFIX + server + "_2";
        String picked = CredentialKeyRegeneration.pickRotationDestination(prefs, server, CredentialKeyRegeneration.canonicalAlias(server));
        assertEquals(suffix2, picked);

        String ciphertext = "c2VjcmV0";
        String stored = ProtectedCredentialPreferences.formatStoredCredentialPayload(server, suffix2, ciphertext);
        prefs.edit().putString("secure_" + server, stored).commit();
        assertEquals(suffix2, CredentialKeyRegeneration.resolveCredentialKeyAlias(prefs, server, null));
        assertEquals(ciphertext, ProtectedCredentialPreferences.readCiphertext(prefs, server));

        String nextRotation = CredentialKeyRegeneration.pickRotationDestination(prefs, server, suffix2);
        assertEquals(CredentialKeyRegeneration.canonicalAlias(server), nextRotation);
    }

    @Test
    public void exampleComPolicyRewrite_doesNotTargetRotationExampleComCanonicalAlias() throws Exception {
        String other = "Rotation_example.com";
        prefs.edit().putString("secure_" + other, "ciphertext").commit();
        String otherCanonical = CredentialKeyRegeneration.canonicalAlias(other);
        String picked = CredentialKeyRegeneration.pickRotationDestination(
            prefs,
            "example.com",
            CredentialKeyRegeneration.canonicalAlias("example.com")
        );
        assertNotEquals(otherCanonical, picked);
        assertFalse(AuthActivity.mayDeleteCredentialKeystoreAliasForRotation(prefs, otherCanonical, "example.com"));
    }
}

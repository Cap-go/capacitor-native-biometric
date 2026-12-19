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
    public void predecessorKeyInvalidatedForCommit_falseForStagedRotation() {
        assertFalse(AuthActivity.predecessorKeyInvalidatedForCommit(true, true));
        assertTrue(AuthActivity.predecessorKeyInvalidatedForCommit(true, false));
        assertFalse(AuthActivity.predecessorKeyInvalidatedForCommit(false, false));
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
        String suffix2 = CredentialKeyRegeneration.numberedRotationAlias(server, 2);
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

    @Test
    public void deletingExample_preservesExample2ActiveRotationAlias() throws Exception {
        String example2 = "example_2";
        String example2Staged = CredentialKeyRegeneration.stagedAlias(example2);
        prefs
            .edit()
            .putString(
                "secure_" + example2,
                ProtectedCredentialPreferences.formatStoredCredentialPayload(example2, example2Staged, "cipher2")
            )
            .commit();
        assertTrue(CredentialKeyRegeneration.isAliasReservedByOtherProtectedServer(prefs, example2Staged, "example"));
        assertFalse(CredentialKeyRegeneration.mayDeleteCredentialKeystoreAlias(prefs, example2Staged, "example"));
    }

    @Test
    public void rotatingExample_neverSelectsExample2OwnedAliases() throws Exception {
        String example2 = "example_2";
        prefs
            .edit()
            .putString(
                "secure_" + example2,
                ProtectedCredentialPreferences.formatStoredCredentialPayload(
                    example2,
                    CredentialKeyRegeneration.stagedAlias(example2),
                    "cipher2"
                )
            )
            .commit();
        String picked = CredentialKeyRegeneration.pickRotationDestination(
            prefs,
            "example",
            CredentialKeyRegeneration.canonicalAlias("example")
        );
        assertNotEquals(CredentialKeyRegeneration.stagedAlias(example2), picked);
        assertNotEquals(CredentialKeyRegeneration.legacyNumberedRotationAlias("example", 2), picked);
        assertEquals(CredentialKeyRegeneration.stagedAlias("example"), picked);
    }
}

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
    public void secureDataPredecessorInvalidatedForCommit_rsaPredecessorStaysRestorableWhenTimedKeyGenerated() {
        java.util.Map<String, Object> before = new java.util.HashMap<>();
        before.put("secure_data_token", "rsa-cipher");
        before.put(AsymmetricSecureDataHelper.secureFormatKey("data_token"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC);
        before.put(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA);

        assertFalse(AuthActivity.secureDataPredecessorInvalidatedForCommit(before, "data_token", true, false, false));
    }

    @Test
    public void secureDataPredecessorInvalidatedForCommit_timedPredecessorInvalidatedWhenKeyGenerated() {
        prefs
            .edit()
            .putString("secure_data_token", "old-timed")
            .putInt("secure_data_token_validity", 30)
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);

        assertTrue(AuthActivity.secureDataPredecessorInvalidatedForCommit(before, "data_token", true, false, false));
    }

    @Test
    public void failedStagedRotationRestore_doesNotRegenerateCanonicalKey() {
        assertFalse(AuthActivity.shouldRegenerateCanonicalKeyAfterFailedRotationRestore("NativeBiometricCredentialRotation_example.com"));
        assertTrue(AuthActivity.shouldRegenerateCanonicalKeyAfterFailedRotationRestore(null));
    }

    @Test
    public void failedRestoreMustNotRecreateCanonicalKeyWhenAliasSharedWithPlainCredentials() {
        prefs
            .edit()
            .putString("NativeBiometricSecure_example.com-username", "u")
            .putString("NativeBiometricSecure_example.com-password", "p")
            .commit();
        assertFalse(AuthActivity.shouldRecreateCanonicalCredentialKeyAfterFailedRestore(prefs, "example.com", null));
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
        assertFalse(
            AuthActivity.mayDeleteCredentialKeystoreAliasForRotation(
                prefs,
                otherCanonical,
                "example.com",
                CredentialKeyRegeneration.stagedAlias("example.com")
            )
        );
    }

    @Test
    public void stagedRotationAllowsPredecessorDeleteWhilePendingProtectedWriteActive() throws Exception {
        String server = "example.com";
        String canonical = CredentialKeyRegeneration.canonicalAlias(server);
        String staged = CredentialKeyRegeneration.stagedAlias(server);
        prefs
            .edit()
            .putString("secure_" + server, ProtectedCredentialPreferences.formatStoredCredentialPayload(server, staged, "cipher"))
            .commit();
        LegacyItemCleanup.beginProtectedWrite(server);
        try {
            assertTrue(AuthActivity.mayDeleteCredentialKeystoreAliasForRotation(prefs, canonical, server, staged));
            assertFalse(CredentialKeyRegeneration.mayDeleteCredentialKeystoreAlias(prefs, canonical, server));
        } finally {
            LegacyItemCleanup.endProtectedWrite(server);
        }
    }

    @Test
    public void failedStagedKeyGeneration_mustNotDeleteActiveCredentialKeyOnRestore() {
        assertFalse(AuthActivity.shouldDeleteActiveCredentialKeyAfterFailedRegeneration(true, false));
        assertTrue(AuthActivity.shouldDeleteActiveCredentialKeyAfterFailedRegeneration(false, false));
        assertTrue(AuthActivity.shouldDeleteActiveCredentialKeyAfterFailedRegeneration(true, true));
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
    public void pickRotationDestination_skipsReservedRotationDestination() throws Exception {
        String server = "example.com";
        String staged = CredentialKeyRegeneration.stagedAlias(server);
        CredentialKeyRegeneration.reserveCredentialRotationDestination(staged);
        try {
            String picked = CredentialKeyRegeneration.pickRotationDestination(
                prefs,
                server,
                CredentialKeyRegeneration.canonicalAlias(server)
            );
            assertNotEquals(staged, picked);
        } finally {
            CredentialKeyRegeneration.releaseCredentialRotationDestination(staged);
        }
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

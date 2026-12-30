package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import java.nio.ByteBuffer;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class SecureCredentialPreferencesTest {

    @Before
    public void setUp() {
        rawPreferences().edit().clear().apply();
    }

    @Test
    public void migrationPreservesLegacyPayloadAndDoesNotOverwriteOtherAliases() {
        Context context = RuntimeEnvironment.getApplication();
        SharedPreferences legacy = rawPreferences();
        legacy
            .edit()
            .putString("secure_first", "first ciphertext")
            .putString("secure_first_validity", "second ciphertext")
            .putInt("secure_first_auth_scheme", 1)
            .putInt("secure_first_access_control", 2)
            .putInt("secure_data_existing_format", 1)
            .apply();

        SharedPreferences preferences = SecureCredentialPreferences.open(context);
        assertEquals("first ciphertext", preferences.getString("secure_first", null));
        assertEquals(1, preferences.getInt(SecureCredentialPreferences.authSchemeKey("first"), 0));
        assertEquals(2, preferences.getInt(SecureCredentialPreferences.accessControlKey("first"), 0));
        assertEquals(1, preferences.getInt(SecureCredentialPreferences.formatKey("data_existing"), 0));
        assertFalse(preferences.contains("secure_first_auth_scheme"));
        assertFalse(preferences.contains("secure_first_access_control"));
        assertFalse(preferences.contains("secure_data_existing_format"));

        preferences.edit().putInt(SecureCredentialPreferences.validityKey("first"), 5).apply();
        SharedPreferences.Editor editor = preferences.edit().remove("secure_first");
        SecureCredentialPreferences.removeMetadata(editor, "first");
        editor.apply();

        assertEquals("second ciphertext", preferences.getString("secure_first_validity", null));
        assertFalse(preferences.contains("secure_first"));
        assertFalse(preferences.contains(SecureCredentialPreferences.validityKey("first")));
        assertEquals(1, preferences.getInt(SecureCredentialPreferences.formatKey("data_existing"), 0));
    }

    @Test
    public void cleanupAfterMigrationPreservesSiblingPayload() {
        SharedPreferences prefs = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        prefs
            .edit()
            .putString("secure_site", "ciphertext")
            .putString("secure_site_format", "sibling")
            .putInt(SecureCredentialPreferences.formatKey("site"), 0)
            .putInt(SecureCredentialPreferences.validityKey("site"), 30)
            .putInt(SecureCredentialPreferences.authSchemeKey("site"), 1)
            .putInt(SecureCredentialPreferences.accessControlKey("site"), 2)
            .apply();
        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeProtected(prefs, editor, "site", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.apply();
        assertEquals("sibling", prefs.getString("secure_site_format", null));
        assertFalse(prefs.contains("secure_site"));
        assertFalse(prefs.contains(SecureCredentialPreferences.formatKey("site")));
        assertFalse(prefs.contains(SecureCredentialPreferences.validityKey("site")));
        assertFalse(prefs.contains(SecureCredentialPreferences.authSchemeKey("site")));
        assertFalse(prefs.contains(SecureCredentialPreferences.accessControlKey("site")));
    }

    @Test
    public void migrationPreservesEmbeddedAliasDuringLegacyCleanup() {
        String key = "data_site";
        String payload = AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(
            key,
            AsymmetricSecureDataHelper.stagedAsymmetricAlias(key),
            encodeAsymmetricLayoutPayload(32)
        );
        rawPreferences()
            .edit()
            .putString("secure_data_site", payload)
            .putInt("secure_data_site_format", 1)
            .putInt("secure_data_site_validity", 30)
            .apply();
        SharedPreferences prefs = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(prefs, key));
        assertEquals(payload, prefs.getString("secure_data_site", null));
    }

    @Test
    public void migrationDropsPositiveValidityMarkerForAesOrAbsentPayload() {
        String aes = Base64.encodeToString(new byte[12 + 32], Base64.DEFAULT);
        rawPreferences()
            .edit()
            .putString("secure_data_token", aes)
            .putInt("secure_data_token_validity", 30)
            .putInt("secure_data_token_format", AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putInt("secure_data_absent_validity", 15)
            .putInt("secure_data_absent_format", AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .apply();

        SharedPreferences preferences = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertFalse(preferences.contains(SecureCredentialPreferences.formatKey("data_token")));
        assertFalse(preferences.contains("secure_data_token_format"));
        assertEquals(30, preferences.getInt(SecureCredentialPreferences.validityKey("data_token"), 0));
        assertFalse(preferences.contains(SecureCredentialPreferences.formatKey("data_absent")));
        assertFalse(preferences.contains("secure_data_absent_format"));
        assertEquals(15, preferences.getInt(SecureCredentialPreferences.validityKey("data_absent"), 0));
    }

    @Test
    public void migrationResetsAsymmetricValidityRegardlessOfMetadataOrder() {
        String payload = encodeAsymmetricLayoutPayload(32);
        rawPreferences()
            .edit()
            .putString("secure_data_first", payload)
            .putInt("secure_data_first_format", AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putInt("secure_data_first_validity", 30)
            .putString("secure_data_rsa", payload)
            .putInt("secure_data_rsa_validity", 30)
            .putInt("secure_data_rsa_format", AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .apply();

        SharedPreferences preferences = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        for (String alias : new String[] { "data_first", "data_rsa" }) {
            assertEquals(0, preferences.getInt(SecureCredentialPreferences.validityKey(alias), -1));
            assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences, alias));
            assertFalse(preferences.contains("secure_" + alias + "_validity"));
            assertFalse(preferences.contains("secure_" + alias + "_format"));
        }
    }

    @Test
    public void migrationDropsStaleFormatMarkerForValidityZeroAesPayload() {
        byte[] aesPayload = new byte[12 + 40];
        rawPreferences()
            .edit()
            .putString("secure_data_token", Base64.encodeToString(aesPayload, Base64.DEFAULT))
            .putInt("secure_data_token_validity", 0)
            .putInt("secure_data_token_format", AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .apply();

        SharedPreferences preferences = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertFalse(preferences.contains(SecureCredentialPreferences.formatKey("data_token")));
        assertFalse(preferences.contains("secure_data_token_format"));
        assertFalse(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences, "data_token"));
    }

    @Test
    public void migrationPreservesFormatMarkerForAsymmetricLayoutEvenWithCollidingValidityKey() {
        String asymmetricZero = encodeAsymmetricLayoutPayload(24);
        String asymmetricColliding = encodeAsymmetricLayoutPayload(24);
        rawPreferences()
            .edit()
            .putString("secure_data_zero", asymmetricZero)
            .putInt("secure_data_zero_validity", 0)
            .putInt("secure_data_zero_format", AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putString("secure_data_collide", asymmetricColliding)
            .putString("secure_data_collide_validity", "other-alias-ciphertext")
            .putInt("secure_data_collide_format", AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .apply();

        SharedPreferences preferences = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences, "data_zero"));
        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences, "data_collide"));
        assertFalse(preferences.contains(SecureCredentialPreferences.validityKey("data_collide")));
        assertEquals("other-alias-ciphertext", preferences.getString("secure_data_collide_validity", null));
    }

    @Test
    public void alreadyMigratedPreferencesNormalizeStaleFormatMarkersOnce() {
        String asymmetric = encodeAsymmetricLayoutPayload(24);
        String aes = Base64.encodeToString(new byte[12 + 32], Base64.DEFAULT);
        rawPreferences()
            .edit()
            .putBoolean("secureMetadata:migrated", true)
            .putInt(SecureCredentialPreferences.validityKey("data_absent"), 30)
            .putInt(SecureCredentialPreferences.formatKey("data_absent"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putString("secure_data_collide", asymmetric)
            .putString(SecureCredentialPreferences.validityKey("data_collide"), "other-alias-ciphertext")
            .putInt(SecureCredentialPreferences.formatKey("data_collide"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putString("secure_data_pos", asymmetric)
            .putInt(SecureCredentialPreferences.validityKey("data_pos"), 30)
            .putInt(SecureCredentialPreferences.formatKey("data_pos"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putString("secure_data_zero_aes", aes)
            .putInt(SecureCredentialPreferences.validityKey("data_zero_aes"), 0)
            .putInt(SecureCredentialPreferences.formatKey("data_zero_aes"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putString("secure_data_aes", aes)
            .putInt(SecureCredentialPreferences.validityKey("data_aes"), 30)
            .putInt(SecureCredentialPreferences.formatKey("data_aes"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putString("secure_data_rsa", asymmetric)
            .putInt(SecureCredentialPreferences.validityKey("data_rsa"), 0)
            .putInt(SecureCredentialPreferences.formatKey("data_rsa"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .apply();

        SharedPreferences preferences = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertFalse(preferences.contains(SecureCredentialPreferences.formatKey("data_absent")));
        assertEquals(30, preferences.getInt(SecureCredentialPreferences.validityKey("data_absent"), -1));
        assertEquals("other-alias-ciphertext", preferences.getString(SecureCredentialPreferences.validityKey("data_collide"), null));
        assertEquals(
            AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC,
            preferences.getInt(SecureCredentialPreferences.formatKey("data_collide"), -1)
        );
        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences, "data_pos"));
        assertEquals(0, preferences.getInt(SecureCredentialPreferences.validityKey("data_pos"), -1));
        assertEquals(30, preferences.getInt(SecureCredentialPreferences.validityKey("data_aes"), -1));
        assertFalse(preferences.contains(SecureCredentialPreferences.formatKey("data_zero_aes")));
        assertFalse(preferences.contains(SecureCredentialPreferences.formatKey("data_aes")));
        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences, "data_rsa"));

        preferences.edit().putInt(SecureCredentialPreferences.validityKey("data_pos"), 30).apply();
        SharedPreferences reopened = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertEquals(30, reopened.getInt(SecureCredentialPreferences.validityKey("data_pos"), -1));
    }

    @Test
    public void migrationHandlesOverlappingSecureFormatKeyWithoutCrashing() {
        rawPreferences().edit().putInt("secure_format", 1).apply();

        SharedPreferences preferences = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertTrue(preferences.contains("secure_format"));
        assertEquals(1, preferences.getInt("secure_format", 0));
        assertFalse(preferences.contains(SecureCredentialPreferences.formatKey("")));
    }

    private static SharedPreferences rawPreferences() {
        return RuntimeEnvironment.getApplication().getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
    }

    private static String encodeAsymmetricLayoutPayload(int ciphertextLength) {
        byte[] bytes = ByteBuffer.allocate(12 + 2 + 256 + ciphertextLength)
            .put(new byte[12])
            .putShort((short) 256)
            .put(new byte[256])
            .put(new byte[ciphertextLength])
            .array();
        return Base64.encodeToString(bytes, Base64.DEFAULT);
    }
}

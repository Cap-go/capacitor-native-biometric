package ee.forgr.biometric;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Base64;
import androidx.biometric.BiometricPrompt;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowActivity;
import org.robolectric.util.ReflectionHelpers;
import org.robolectric.util.ReflectionHelpers.ClassParameter;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class AuthActivityCredentialRecoveryTest {

    private static final KeyStore.PasswordProtection EMPTY_PROTECTION = new KeyStore.PasswordProtection(new char[0]);

    private KeyStore keyStore;
    private Set<String> invalidatedKeyFingerprints;

    @Before
    public void setUp() throws Exception {
        keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null);
        invalidatedKeyFingerprints = new HashSet<>();

        Context app = RuntimeEnvironment.getApplication();
        app.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE).edit().clear().apply();
    }

    @Test
    public void invalidatedKeyReadThenCancelledReplacementWrite_stillReturnsCode21AndPreservesOtherAliases() throws Exception {
        writeCredentials("target", "alice", "secret-1", 1);
        writeCredentials("other", "bob", "secret-2", 2);

        Intent initialRead = readCredentials("target");
        assertEquals("success", initialRead.getStringExtra("result"));
        assertEquals("alice", initialRead.getStringExtra("username"));
        assertEquals("secret-1", initialRead.getStringExtra("password"));

        SecretKey originalTargetKey = AuthActivity.findCredentialKey(keyStore, "target");
        assertNotNull(originalTargetKey);
        invalidateKey(originalTargetKey);

        // Read after invalidation returns code 21 with method-specific message and stays read-only.
        Map<String, ?> beforeRead = preferences().getAll();
        Intent readAfterInvalidation = readCredentials("target");
        assertEquals("error", readAfterInvalidation.getStringExtra("result"));
        assertEquals("21", readAfterInvalidation.getStringExtra("errorCode"));
        assertEquals("No protected credentials found", readAfterInvalidation.getStringExtra("errorDetails"));
        assertArrayEquals(originalTargetKey.getEncoded(), AuthActivity.findCredentialKey(keyStore, "target").getEncoded());
        assertEquals(beforeRead, preferences().getAll());

        // Replacement write creates a new key, clears obsolete target payload/metadata, then user cancels before saving.
        TestAuthActivity cancelledWrite = newActivity(credentialsWriteIntent("target", "alice", "secret-new", 1, 0), 0);
        BiometricPrompt.CryptoObject writeCrypto = cancelledWrite.createCredentialEncryptCryptoObject();
        assertNotNull(writeCrypto);
        // Simulate prompt cancellation: do NOT call encryptAndStoreCredentials.

        SharedPreferences prefs = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertFalse(prefs.contains("secure_target"));
        assertTrue(prefs.contains("secure_other"));
        assertEquals(2, prefs.getInt(SecureCredentialPreferences.accessControlKey("other"), 0));

        // Subsequent read must still return code 21 instead of pairing the replacement key with old ciphertext (code 0).
        Intent readAfterCancelledWrite = readCredentials("target");
        assertEquals("error", readAfterCancelledWrite.getStringExtra("result"));
        assertEquals("21", readAfterCancelledWrite.getStringExtra("errorCode"));
        assertEquals("No protected credentials found", readAfterCancelledWrite.getStringExtra("errorDetails"));

        // Unrelated alias remains fully intact and readable.
        Intent otherRead = readCredentials("other");
        assertEquals("success", otherRead.getStringExtra("result"));
        assertEquals("bob", otherRead.getStringExtra("username"));
        assertEquals("secret-2", otherRead.getStringExtra("password"));
    }

    @Test
    public void missingKeyReadThenCancelledReplacementWrite_stillReturnsCode21AndPreservesOtherAliases() throws Exception {
        writeCredentials("target", "alice", "secret-1", 1);
        writeCredentials("other", "bob", "secret-2", 2);

        keyStore.deleteEntry("NativeBiometricSecure_target");

        Map<String, ?> beforeRead = preferences().getAll();
        Intent readWhileMissing = readCredentials("target");
        assertEquals("error", readWhileMissing.getStringExtra("result"));
        assertEquals("21", readWhileMissing.getStringExtra("errorCode"));
        assertEquals("No protected credentials found", readWhileMissing.getStringExtra("errorDetails"));
        assertNull(AuthActivity.findCredentialKey(keyStore, "target"));
        assertEquals(beforeRead, preferences().getAll());

        // Start replacement write when key is missing, then cancel before encrypting/storing.
        TestAuthActivity cancelledWrite = newActivity(credentialsWriteIntent("target", "alice", "secret-new", 1, 0), 0);
        BiometricPrompt.CryptoObject writeCrypto = cancelledWrite.createCredentialEncryptCryptoObject();
        assertNotNull(writeCrypto);

        SharedPreferences prefs = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertFalse(prefs.contains("secure_target"));
        assertTrue(prefs.contains("secure_other"));

        Intent readAfterCancelledWrite = readCredentials("target");
        assertEquals("error", readAfterCancelledWrite.getStringExtra("result"));
        assertEquals("21", readAfterCancelledWrite.getStringExtra("errorCode"));
        assertEquals("No protected credentials found", readAfterCancelledWrite.getStringExtra("errorDetails"));

        Intent otherRead = readCredentials("other");
        assertEquals("success", otherRead.getStringExtra("result"));
        assertEquals("bob", otherRead.getStringExtra("username"));
        assertEquals("secret-2", otherRead.getStringExtra("password"));
    }

    @Test
    public void validityWindowInvalidatedKeyReadThenCancelledReplacementWrite_stillReturnsCode21ForSecureData() throws Exception {
        String storageKey = "data_token";
        TestAuthActivity writeActivity = newActivity(dataWriteIntent(storageKey, "token-v1", 1, 30), 30);
        Cipher writeCipher = writeActivity.createCredentialCipherForEncrypt(storageKey, 1, 30);
        writeActivity.encryptAndStoreCredentials(writeCipher);
        assertEquals("success", resultIntentOf(writeActivity).getStringExtra("result"));

        TestAuthActivity initialReadActivity = newActivity(dataReadIntent(storageKey), 30);
        initialReadActivity.readCredentialWithinValidityWindow(storageKey);
        Intent initialRead = resultIntentOf(initialReadActivity);
        assertEquals("success", initialRead.getStringExtra("result"));
        assertEquals("token-v1", initialRead.getStringExtra("value"));

        SecretKey originalKey = AuthActivity.findCredentialKey(keyStore, storageKey);
        assertNotNull(originalKey);
        invalidateKey(originalKey);

        Map<String, ?> beforeRead = preferences().getAll();
        TestAuthActivity readAfterInvalidationActivity = newActivity(dataReadIntent(storageKey), 30);
        readAfterInvalidationActivity.readCredentialWithinValidityWindow(storageKey);
        Intent readAfterInvalidation = resultIntentOf(readAfterInvalidationActivity);
        assertEquals("error", readAfterInvalidation.getStringExtra("result"));
        assertEquals("21", readAfterInvalidation.getStringExtra("errorCode"));
        assertEquals("No protected data found", readAfterInvalidation.getStringExtra("errorDetails"));
        assertArrayEquals(originalKey.getEncoded(), AuthActivity.findCredentialKey(keyStore, storageKey).getEncoded());
        assertEquals(beforeRead, preferences().getAll());

        // Replacement write in validity-window mode replaces the key and clears obsolete payload before user cancels.
        TestAuthActivity cancelledWriteActivity = newActivity(dataWriteIntent(storageKey, "token-v2", 1, 30), 30);
        Cipher replacementCipher = cancelledWriteActivity.createCredentialCipherForEncrypt(storageKey, 1, 30);
        assertNotNull(replacementCipher);

        SharedPreferences prefs = SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
        assertFalse(prefs.contains("secure_" + storageKey));

        TestAuthActivity readAfterCancelActivity = newActivity(dataReadIntent(storageKey), 30);
        readAfterCancelActivity.readCredentialWithinValidityWindow(storageKey);
        Intent readAfterCancel = resultIntentOf(readAfterCancelActivity);
        assertEquals("error", readAfterCancel.getStringExtra("result"));
        assertEquals("21", readAfterCancel.getStringExtra("errorCode"));
        assertEquals("No protected data found", readAfterCancel.getStringExtra("errorDetails"));
    }

    @Test
    public void downgradedKeyRotationPreservesOldCredentialsUntilSuccessfulWrite() throws Exception {
        writeCredentials("target", "alice", "old", 1);
        Intent intent = credentialsWriteIntent("target", "alice", "new", 1, 0);
        TestAuthActivity cancelled = newActivity(intent, 0);
        cancelled.downgraded = true;
        cancelled.invalidateNextEncryptKey = true;
        assertNotNull(cancelled.createCredentialEncryptCryptoObject());
        assertTrue(keyStore.containsAlias("NativeBiometricSecurePending_target"));
        cancelled.finishActivity("error", 16, "Cancelled");
        assertFalse(keyStore.containsAlias("NativeBiometricSecurePending_target"));
        assertEquals("old", readCredentials("target").getStringExtra("password"));

        TestAuthActivity replacement = newActivity(intent, 0);
        replacement.downgraded = true;
        BiometricPrompt.CryptoObject crypto = replacement.createCredentialEncryptCryptoObject();
        assertNotNull(crypto);
        replacement.encryptAndStoreCredentials(crypto.getCipher());
        assertEquals("success", resultIntentOf(replacement).getStringExtra("result"));
        assertEquals(KeystoreKeySecurityHelper.KEY_SECURITY_SOFTWARE, resultIntentOf(replacement).getIntExtra("keySecurityLevel", -1));
        assertNull(AuthActivity.findCredentialKey(keyStore, "target"));
        assertEquals("new", readCredentials("target").getStringExtra("password"));
    }

    @Test
    public void cancelledOverwriteWithValidKey_preservesExistingCredentials() throws Exception {
        writeCredentials("target", "alice", "secret-1", 1);

        // Start a normal overwrite while the existing key is still valid, then cancel before saving.
        TestAuthActivity cancelledOverwrite = newActivity(credentialsWriteIntent("target", "alice", "secret-2", 1, 0), 0);
        BiometricPrompt.CryptoObject writeCrypto = cancelledOverwrite.createCredentialEncryptCryptoObject();
        assertNotNull(writeCrypto);

        Intent readResult = readCredentials("target");
        assertEquals("success", readResult.getStringExtra("result"));
        assertEquals("alice", readResult.getStringExtra("username"));
        assertEquals("secret-1", readResult.getStringExtra("password"));
    }

    @Test
    public void getSecureDataCode21MessagesMatchDocumentedApi() throws Exception {
        String storageKey = "data_missing";
        TestAuthActivity cryptoRead = newActivity(dataReadIntent(storageKey), 0);
        assertNull(cryptoRead.createCredentialDecryptCryptoObject());
        Intent cryptoResult = resultIntentOf(cryptoRead);
        assertEquals("21", cryptoResult.getStringExtra("errorCode"));
        assertEquals("No protected data found", cryptoResult.getStringExtra("errorDetails"));

        TestAuthActivity decryptRead = newActivity(dataReadIntent(storageKey), 0);
        decryptRead.decryptAndReturnCredentials(null);
        Intent decryptResult = resultIntentOf(decryptRead);
        assertEquals("21", decryptResult.getStringExtra("errorCode"));
        assertEquals("No protected data found", decryptResult.getStringExtra("errorDetails"));
    }

    private SharedPreferences preferences() {
        return SecureCredentialPreferences.open(RuntimeEnvironment.getApplication());
    }

    private SharedPreferences rawLegacyPreferences() {
        return RuntimeEnvironment.getApplication().getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
    }

    @Test
    public void transientReadFailureReportsKeystoreErrorAndAllowsRetry() throws Exception {
        TestAuthActivity write = newActivity(credentialsWriteIntent("target", "alice", "secret", 1, 30), 30);
        write.encryptAndStoreCredentials(write.createCredentialCipherForEncrypt("target", 1, 30));
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity read = newActivity(credentialsReadIntent("target"), 30);
        read.lookupFailure = new UnrecoverableKeyException();
        read.lookupFailure.initCause(new GeneralSecurityException("Temporarily unavailable"));
        read.startAuthentication();
        assertEquals("0", resultIntentOf(read).getStringExtra("errorCode"));
        assertEquals(before, preferences().getAll());

        TestAuthActivity retry = newActivity(credentialsReadIntent("target"), 30);
        retry.startAuthentication();
        assertEquals("secret", resultIntentOf(retry).getStringExtra("password"));
    }

    @Test
    public void causeFreeReadFailureStillReturnsCode21() throws Exception {
        writeCredentials("target", "alice", "secret", 1);
        TestAuthActivity read = newActivity(credentialsReadIntent("target"), 0);
        read.lookupFailure = new UnrecoverableKeyException();
        assertNull(read.createCredentialDecryptCryptoObject());
        assertEquals("21", resultIntentOf(read).getStringExtra("errorCode"));
    }

    @Test
    public void transientLookupFailurePreservesCredentials() throws Exception {
        writeCredentials("target", "alice", "secret", 1);
        SecretKey original = AuthActivity.findCredentialKey(keyStore, "target");
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity write = newActivity(credentialsWriteIntent("target", "bob", "new", 1, 0), 0);
        write.lookupFailure = new UnrecoverableKeyException();
        write.lookupFailure.initCause(new GeneralSecurityException("Temporarily unavailable"));

        assertSame(
            write.lookupFailure,
            assertThrows(UnrecoverableKeyException.class, () -> write.createCredentialCipherForEncrypt("target", 1, 0))
        );
        assertArrayEquals(original.getEncoded(), AuthActivity.findCredentialKey(keyStore, "target").getEncoded());
        assertEquals(before, preferences().getAll());
        assertEquals("secret", readCredentials("target").getStringExtra("password"));
    }

    @Test
    public void causeFreeLookupFailureReplacesKeyAndClearsObsoletePayload() throws Exception {
        writeCredentials("target", "alice", "secret", 1);
        SecretKey original = AuthActivity.findCredentialKey(keyStore, "target");
        TestAuthActivity write = newActivity(credentialsWriteIntent("target", "bob", "new", 1, 0), 0);
        write.lookupFailure = new UnrecoverableKeyException();

        assertNotNull(write.createCredentialCipherForEncrypt("target", 1, 0));
        SecretKey replacement = AuthActivity.findCredentialKey(keyStore, "target");
        assertFalse(Arrays.equals(original.getEncoded(), replacement.getEncoded()));
        assertFalse(preferences().contains("secure_target"));
    }

    @Test
    public void asymmetricPayloadSurvivesFailedValidityWindowKeyGeneration() throws Exception {
        assertAsymmetricPayloadSurvivesFailedGeneration("data_target");
    }

    @Test
    public void asymmetricPayloadSurvivesFailedGenerationWithLeftoverSymmetricKey() throws Exception {
        writeCredentials("data_target", "alice", "secret", 1);
        assertAsymmetricPayloadSurvivesFailedGeneration("data_target");
    }

    @Test
    public void cancelledZeroDurationCredentialCollisionKeepsAsymmetricDataReadable() throws Exception {
        String server = "data_token";
        Cipher decrypt = seedReadableAsymmetricPayload(server);
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity write = newActivity(credentialsWriteIntent(server, "alice", "secret", 1, 0), 0);

        assertNotNull(write.createCredentialEncryptCryptoObject());
        write.finishActivity("error", 16, "Cancelled");

        assertEquals(before, preferences().getAll());
        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server));
        assertEquals("token-v1", AsymmetricSecureDataHelper.decryptPayload(decrypt, preferences().getString("secure_" + server, null)));
    }

    @Test
    public void cancelledCredentialCollisionReportsMissingCredentialsAndStillReturnsSecureData() throws Exception {
        String server = "data_token";
        Cipher decrypt = seedReadableAsymmetricPayload(server);
        TestAuthActivity write = newActivity(credentialsWriteIntent(server, "alice", "secret", 1, 0), 0);
        assertNotNull(write.createCredentialEncryptCryptoObject());
        write.finishActivity("error", 16, "Cancelled");

        Intent credentials = readCredentials(server);
        assertEquals("error", credentials.getStringExtra("result"));
        assertEquals(credentials.getStringExtra("errorDetails"), "21", credentials.getStringExtra("errorCode"));
        assertEquals("No protected credentials found", credentials.getStringExtra("errorDetails"));

        Intent data = readSecureData(server, decrypt);
        assertEquals("success", data.getStringExtra("result"));
        assertEquals("token-v1", data.getStringExtra("value"));
    }

    @Test
    public void legacyMainAsymmetricDataOverwrittenByValidityWindowSetDataRemainsReadableAfterMigration() throws Exception {
        assertCompletedMainOverwriteReadable(false);
    }

    @Test
    public void migratedMainValidityWindowSetDataRemainsReadableAfterNormalization() throws Exception {
        assertCompletedMainOverwriteReadable(true);
    }

    private void assertCompletedMainOverwriteReadable(boolean migrated) throws Exception {
        String server = "data_token";
        seedMainSymmetricPayload(server, "token-v2", 30, migrated);

        TestAuthActivity read = newActivity(dataReadIntent(server), 0);
        read.startAuthentication();
        Intent data = resultIntentOf(read);
        assertEquals(data.getStringExtra("errorDetails"), "success", data.getStringExtra("result"));
        assertEquals("token-v2", data.getStringExtra("value"));
        assertEquals(30, preferences().getInt(SecureCredentialPreferences.validityKey(server), -1));
        assertFalse(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server));
        assertFalse(preferences().contains(SecureCredentialPreferences.formatKey(server)));
        assertFalse(rawLegacyPreferences().contains("secure_" + server + "_format"));
    }

    @Test
    public void legacyMainAsymmetricDataOverwrittenByZeroDurationSetCredentialsRemainsReadableAfterMigration() throws Exception {
        String server = "data_token";
        seedMainSymmetricPayload(server, "{\"u\":\"alice\",\"p\":\"secret\"}", 0, false);

        Intent credentials = readCredentials(server);
        assertEquals(credentials.getStringExtra("errorDetails"), "success", credentials.getStringExtra("result"));
        assertEquals("alice", credentials.getStringExtra("username"));
        assertEquals("secret", credentials.getStringExtra("password"));
        assertFalse(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server));
        assertFalse(preferences().contains(SecureCredentialPreferences.formatKey(server)));
        assertFalse(rawLegacyPreferences().contains("secure_" + server + "_format"));
    }

    @Test
    public void legacyMainGenuineAsymmetricDataSurvivesMigrationAndRejectsCredentialRead() throws Exception {
        String server = "data_token";
        AsymmetricFixture fixture = createAsymmetricFixture();
        seedSymmetricKey(server);
        seedMainPayload(server, fixture.encodedPayload, 0, false);

        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server));
        assertFalse(rawLegacyPreferences().contains("secure_" + server + "_format"));

        Intent credentials = readCredentials(server);
        assertEquals("error", credentials.getStringExtra("result"));
        assertEquals(credentials.getStringExtra("errorDetails"), "21", credentials.getStringExtra("errorCode"));
        assertEquals("No protected credentials found", credentials.getStringExtra("errorDetails"));

        Intent data = readSecureData(server, fixture.decryptCipher);
        assertEquals("success", data.getStringExtra("result"));
        assertEquals("token-v1", data.getStringExtra("value"));
    }

    @Test
    public void cancelledMainValidityWindowOverwritePreservesLegacyAsymmetricData() throws Exception {
        assertCancelledMainOverwriteReadable(false);
    }

    @Test
    public void cancelledMainValidityWindowOverwritePreservesMigratedAsymmetricData() throws Exception {
        assertCancelledMainOverwriteReadable(true);
    }

    private void assertCancelledMainOverwriteReadable(boolean migrated) throws Exception {
        String server = "data_token";
        AsymmetricFixture fixture = createAsymmetricFixture();
        // main creates the AES key and saves the new validity before the user cancels.
        seedSymmetricKey(server);
        seedMainPayload(server, fixture.encodedPayload, 30, migrated);

        Intent data = readSecureData(server, fixture.decryptCipher);
        assertEquals(
            "code " + data.getStringExtra("errorCode") + ": " + data.getStringExtra("errorDetails"),
            "success",
            data.getStringExtra("result")
        );
        assertEquals("token-v1", data.getStringExtra("value"));
        assertTrue(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server));
        assertEquals(0, preferences().getInt(SecureCredentialPreferences.validityKey(server), -1));
        assertFalse(rawLegacyPreferences().contains("secure_" + server + "_format"));
    }

    private Intent readSecureData(String server, Cipher rsaDecrypt) {
        TestAuthActivity read = newActivity(dataReadIntent(server), 0);
        if (!AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server)) {
            read.startAuthentication();
            return resultIntentOf(read);
        }
        // Supply the authenticated RSA cipher in place of the Android Keystore prompt.
        BiometricPrompt.AuthenticationResult result = ReflectionHelpers.callConstructor(
            BiometricPrompt.AuthenticationResult.class,
            ClassParameter.from(BiometricPrompt.CryptoObject.class, new BiometricPrompt.CryptoObject(rsaDecrypt)),
            ClassParameter.from(int.class, BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC)
        );
        ReflectionHelpers.callInstanceMethod(
            read,
            "handleGetSecureDataAsymmetric",
            ClassParameter.from(BiometricPrompt.AuthenticationResult.class, result)
        );
        return resultIntentOf(read);
    }

    @Test
    public void zeroDurationCredentialCollisionReplacesPayloadAndMetadataOnlyAfterEncryption() throws Exception {
        String server = "data_token";
        seedAsymmetricPayload(server);
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity write = newActivity(credentialsWriteIntent(server, "alice", "secret", 1, 0), 0);
        BiometricPrompt.CryptoObject crypto = write.createCredentialEncryptCryptoObject();
        assertNotNull(crypto);
        assertEquals(before, preferences().getAll());

        write.encryptAndStoreCredentials(crypto.getCipher());
        assertEquals("success", resultIntentOf(write).getStringExtra("result"));
        assertFalse(preferences().contains(SecureCredentialPreferences.formatKey(server)));
        assertEquals(0, preferences().getInt(SecureCredentialPreferences.validityKey(server), -1));
        assertEquals(1, preferences().getInt(SecureCredentialPreferences.accessControlKey(server), 0));
        assertEquals(
            BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION,
            preferences().getInt(SecureCredentialPreferences.authSchemeKey(server), 0)
        );
        Intent read = readCredentials(server);
        assertEquals("alice", read.getStringExtra("username"));
        assertEquals("secret", read.getStringExtra("password"));
    }

    @Test
    public void perOperationKeyRecoveryKeepsAsymmetricPayloadAndMetadataOnCancellation() throws Exception {
        String server = "data_token";
        seedAsymmetricPayload(server);
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity write = newActivity(credentialsWriteIntent(server, "alice", "secret", 1, 0), 0);
        write.invalidateNextEncryptKey = true;

        assertNotNull(write.createCredentialEncryptCryptoObject());
        assertFalse(write.invalidateNextEncryptKey);
        write.finishActivity("error", 16, "Cancelled");
        assertEquals(before, preferences().getAll());
    }

    @Test
    public void validityWindowFailsClosedBeforeReplacingAsymmetricData() throws Exception {
        String server = "data_target";
        seedAsymmetricPayload(server);
        Map<String, ?> before = preferences().getAll();
        Intent intent = dataWriteIntent(server, "new", 1, 30);
        intent.removeExtra("allowBiometricBindingDowngrade");
        TestAuthActivity write = newActivity(intent, 30);
        write.startAuthentication();
        assertEquals("22", resultIntentOf(write).getStringExtra("errorCode"));
        assertEquals(before, preferences().getAll());
    }

    @Test
    public void cancelledValidityWindowOverwriteKeepsAsymmetricPayloadAndMetadata() throws Exception {
        String server = "data_target";
        seedAsymmetricPayload(server);
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity write = newActivity(dataWriteIntent(server, "new", 1, 30), 30);
        write.authenticationRequired = true;
        assertThrows(UserNotAuthenticatedException.class, () -> write.createCredentialCipherForEncrypt(server, 1, 30));
        write.finishActivity("error", 16, "Cancelled");
        assertEquals(before, preferences().getAll());
    }

    @Test
    public void authenticatedRetryUsesPreparedKeyAndReplacesAsymmetricPayload() throws Exception {
        String server = "data_target";
        seedAsymmetricPayload(server);
        TestAuthActivity write = newActivity(dataWriteIntent(server, "new", 1, 30), 30);
        write.authenticationRequired = true;
        assertThrows(UserNotAuthenticatedException.class, () -> write.createCredentialCipherForEncrypt(server, 1, 30));
        write.authenticationRequired = false;
        write.generationFailure = new GeneralSecurityException("Must reuse the prepared key");
        write.retryAfterPrompt();
        assertEquals("success", resultIntentOf(write).getStringExtra("result"));
        assertFalse(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server));
        TestAuthActivity read = newActivity(dataReadIntent(server), 30);
        read.startAuthentication();
        assertEquals("new", resultIntentOf(read).getStringExtra("value"));
    }

    @Test
    public void failedEncryptionKeepsAsymmetricPayloadAndMetadata() throws Exception {
        String server = "data_target";
        seedAsymmetricPayload(server);
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity write = newActivity(dataWriteIntent(server, "new", 1, 30), 30);
        assertNotNull(write.createCredentialCipherForEncrypt(server, 1, 30));
        write.encryptAndStoreCredentials(Cipher.getInstance("AES/GCM/NoPadding"));
        assertEquals("0", resultIntentOf(write).getStringExtra("errorCode"));
        assertEquals(before, preferences().getAll());
    }

    // Build a real wrapped payload with JVM keys in place of AndroidKeyStore.
    private Cipher seedReadableAsymmetricPayload(String server) throws Exception {
        AsymmetricFixture fixture = createAsymmetricFixture();
        seedAsymmetricPayload(server, fixture.encodedPayload);
        return fixture.decryptCipher;
    }

    private static AsymmetricFixture createAsymmetricFixture() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, key);
        byte[] ciphertext = aes.doFinal("token-v1".getBytes(StandardCharsets.UTF_8));

        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair pair = rsa.generateKeyPair();
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, pair.getPublic());
        byte[] wrapped = cipher.doFinal(key.getEncoded());
        byte[] iv = aes.getIV();
        byte[] payload = ByteBuffer.allocate(iv.length + Short.BYTES + wrapped.length + ciphertext.length)
            .put(iv)
            .putShort((short) wrapped.length)
            .put(wrapped)
            .put(ciphertext)
            .array();
        cipher.init(Cipher.DECRYPT_MODE, pair.getPrivate());
        return new AsymmetricFixture(Base64.encodeToString(payload, Base64.DEFAULT), cipher);
    }

    private static final class AsymmetricFixture {

        final String encodedPayload;
        final Cipher decryptCipher;

        AsymmetricFixture(String encodedPayload, Cipher decryptCipher) {
            this.encodedPayload = encodedPayload;
            this.decryptCipher = decryptCipher;
        }
    }

    private SecretKey seedSymmetricKey(String server) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();
        keyStore.setEntry("NativeBiometricSecure_" + server, new KeyStore.SecretKeyEntry(key), EMPTY_PROTECTION);
        return key;
    }

    private void seedMainSymmetricPayload(String server, String plaintext, int validity, boolean migrated) throws Exception {
        SecretKey key = seedSymmetricKey(server);
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = aes.getIV();
        byte[] ciphertext = aes.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        byte[] combined = ByteBuffer.allocate(iv.length + ciphertext.length).put(iv).put(ciphertext).array();

        seedMainPayload(server, Base64.encodeToString(combined, Base64.DEFAULT), validity, migrated);
    }

    private void seedMainPayload(String server, String payload, int validity, boolean migrated) {
        String key = "secure_" + server;
        rawLegacyPreferences()
            .edit()
            .putBoolean("secureMetadata:migrated", migrated)
            .putString(key, payload)
            .putInt(migrated ? SecureCredentialPreferences.validityKey(server) : key + "_validity", validity)
            .putInt(
                migrated ? SecureCredentialPreferences.authSchemeKey(server) : key + "_auth_scheme",
                BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION
            )
            .putInt(migrated ? SecureCredentialPreferences.accessControlKey(server) : key + "_access_control", 2)
            .putInt(
                migrated ? SecureCredentialPreferences.formatKey(server) : key + "_format",
                AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC
            )
            .apply();
    }

    private void seedAsymmetricPayload(String server) {
        seedAsymmetricPayload(server, "wrapped-payload");
    }

    private void seedAsymmetricPayload(String server, String payload) {
        preferences()
            .edit()
            .putString("secure_" + server, payload)
            .putInt(SecureCredentialPreferences.formatKey(server), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putInt(SecureCredentialPreferences.validityKey(server), 0)
            .putInt(SecureCredentialPreferences.accessControlKey(server), 2)
            .apply();
    }

    private void assertAsymmetricPayloadSurvivesFailedGeneration(String server) throws Exception {
        seedAsymmetricPayload(server);
        Map<String, ?> before = preferences().getAll();
        TestAuthActivity write = newActivity(dataWriteIntent(server, "new", 1, 30), 30);
        write.generationFailure = new GeneralSecurityException("Generation failed");
        assertSame(
            write.generationFailure,
            assertThrows(GeneralSecurityException.class, () -> write.createCredentialCipherForEncrypt(server, 1, 30))
        );
        assertEquals(before, preferences().getAll());

        write.generationFailure = null;
        Cipher cipher = write.createCredentialCipherForEncrypt(server, 1, 30);
        assertEquals(before, preferences().getAll());
        write.encryptAndStoreCredentials(cipher);
        assertEquals("success", resultIntentOf(write).getStringExtra("result"));
        assertEquals(1, preferences().getInt(SecureCredentialPreferences.accessControlKey(server), 0));
        assertEquals(
            BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION,
            preferences().getInt(SecureCredentialPreferences.authSchemeKey(server), 0)
        );
        assertFalse(AsymmetricSecureDataHelper.isAsymmetricFormat(preferences(), server));
        assertEquals(30, preferences().getInt(SecureCredentialPreferences.validityKey(server), 0));
        TestAuthActivity read = newActivity(dataReadIntent(server), 30);
        read.readCredentialWithinValidityWindow(server);
        assertEquals("new", resultIntentOf(read).getStringExtra("value"));
    }

    private void writeCredentials(String server, String username, String password, int accessControl) {
        TestAuthActivity writeActivity = newActivity(credentialsWriteIntent(server, username, password, accessControl, 0), 0);
        BiometricPrompt.CryptoObject crypto = writeActivity.createCredentialEncryptCryptoObject();
        assertNotNull(crypto);
        writeActivity.encryptAndStoreCredentials(crypto.getCipher());
        assertEquals("success", resultIntentOf(writeActivity).getStringExtra("result"));
    }

    private Intent readCredentials(String server) {
        TestAuthActivity readActivity = newActivity(credentialsReadIntent(server), 0);
        BiometricPrompt.CryptoObject crypto = readActivity.createCredentialDecryptCryptoObject();
        if (crypto != null) {
            readActivity.decryptAndReturnCredentials(crypto.getCipher());
        }
        return resultIntentOf(readActivity);
    }

    private TestAuthActivity newActivity(Intent intent, int validityDuration) {
        TestAuthActivity activity = new TestAuthActivity(keyStore, invalidatedKeyFingerprints);
        activity.attachTestContext(RuntimeEnvironment.getApplication());
        activity.setIntent(intent);
        activity.mode = intent.getStringExtra("mode");
        activity.authValidityDuration = validityDuration;
        return activity;
    }

    private static Intent resultIntentOf(Activity activity) {
        ShadowActivity shadow = Shadow.extract(activity);
        assertEquals(Activity.RESULT_OK, shadow.getResultCode());
        Intent result = shadow.getResultIntent();
        assertNotNull(result);
        return result;
    }

    private static Intent credentialsWriteIntent(String server, String username, String password, int accessControl, int validity) {
        Intent intent = new Intent();
        intent.putExtra("mode", "setSecureCredentials");
        intent.putExtra("server", server);
        intent.putExtra("username", username);
        intent.putExtra("password", password);
        intent.putExtra("accessControl", accessControl);
        intent.putExtra("authValidityDuration", validity);
        if (validity > 0 && accessControl == 1) {
            intent.putExtra("allowBiometricBindingDowngrade", true);
        }
        return intent;
    }

    private static Intent credentialsReadIntent(String server) {
        Intent intent = new Intent();
        intent.putExtra("mode", "getSecureCredentials");
        intent.putExtra("server", server);
        return intent;
    }

    private static Intent dataWriteIntent(String storageKey, String value, int accessControl, int validity) {
        Intent intent = new Intent();
        intent.putExtra("mode", "setSecureData");
        intent.putExtra("server", storageKey);
        intent.putExtra("value", value);
        intent.putExtra("accessControl", accessControl);
        intent.putExtra("authValidityDuration", validity);
        if (validity > 0 && accessControl == 1) {
            intent.putExtra("allowBiometricBindingDowngrade", true);
        }
        return intent;
    }

    private static Intent dataReadIntent(String storageKey) {
        Intent intent = new Intent();
        intent.putExtra("mode", "getSecureData");
        intent.putExtra("server", storageKey);
        return intent;
    }

    private void invalidateKey(SecretKey key) {
        invalidatedKeyFingerprints.add(Arrays.toString(key.getEncoded()));
    }

    static final class TestAuthActivity extends AuthActivity {

        UnrecoverableKeyException lookupFailure;
        GeneralSecurityException generationFailure;
        boolean authenticationRequired;
        boolean invalidateNextEncryptKey;
        boolean downgraded;
        private final KeyStore testKeyStore;

        @Override
        SecretKey lookupCredentialKey(KeyStore store, String server) throws GeneralSecurityException {
            if (lookupFailure != null) {
                throw lookupFailure;
            }
            return super.lookupCredentialKey(store, server);
        }

        private final Set<String> invalidatedKeys;

        TestAuthActivity(KeyStore testKeyStore, Set<String> invalidatedKeys) {
            this.testKeyStore = testKeyStore;
            this.invalidatedKeys = invalidatedKeys;
        }

        void attachTestContext(Context context) {
            attachBaseContext(context);
        }

        @Override
        int credentialSecurityLevel(SecretKey key) {
            return KeystoreKeySecurityHelper.KEY_SECURITY_SOFTWARE;
        }

        @Override
        boolean enrollmentInvalidated(SecretKey key) {
            return !downgraded;
        }

        @Override
        KeyStore loadCredentialKeyStore() {
            return testKeyStore;
        }

        @Override
        SecretKey buildCredentialKey(String alias, boolean invalidatedByEnrollment, int authValidityDuration)
            throws GeneralSecurityException {
            if (generationFailure != null) {
                throw generationFailure;
            }
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            SecretKey key = generator.generateKey();
            testKeyStore.setEntry(alias, new KeyStore.SecretKeyEntry(key), EMPTY_PROTECTION);
            return key;
        }

        @Override
        Cipher initCredentialEncryptCipher(SecretKey key) throws GeneralSecurityException {
            if (invalidateNextEncryptKey) {
                invalidateNextEncryptKey = false;
                throw new KeyPermanentlyInvalidatedException();
            }
            if (authenticationRequired) {
                throw new UserNotAuthenticatedException();
            }
            if (invalidatedKeys.contains(Arrays.toString(key.getEncoded()))) {
                throw new KeyPermanentlyInvalidatedException();
            }
            return super.initCredentialEncryptCipher(key);
        }

        @Override
        Cipher initCredentialDecryptCipher(SecretKey key, byte[] combined) throws GeneralSecurityException {
            if (invalidatedKeys.contains(Arrays.toString(key.getEncoded()))) {
                throw new KeyPermanentlyInvalidatedException();
            }
            return super.initCredentialDecryptCipher(key, combined);
        }
    }
}

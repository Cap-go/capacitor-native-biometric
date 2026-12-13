package ee.forgr.biometric;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import androidx.biometric.BiometricPrompt;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/**
 * Asymmetric Keystore storage for secure data ({@code setData}/{@code getSecureData}) when
 * {@code authValidityDuration} is 0. Writes use the RSA public key (no biometric prompt);
 * reads unwrap the AES key with the authenticated private key via BiometricPrompt.
 */
final class AsymmetricSecureDataHelper {

    static final String ASYMMETRIC_KEY_PREFIX = "NativeBiometricAsymmetric_";
    static final String ASYMMETRIC_STAGING_PREFIX = "NativeBiometricAsymmetricPending_";
    private static final String LEGACY_MAIN_PREFS_ASYMMETRIC_ALIAS_PREFIX = "NativeBiometricAsymmetricAlias_";
    private static final String LEGACY_ASYMMETRIC_PENDING_SUFFIX = "__pending";
    static final String KEYSTORE_ALIAS_METADATA_PREFS = "NativeBiometricKeystoreAliasMetadata";
    static final String FORMAT_SUFFIX = "_format";
    static final int FORMAT_SYMMETRIC = 0;
    static final int FORMAT_ASYMMETRIC = 1;

    private static final String ANDROID_KEY_STORE = "AndroidKeyStore";
    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int AES_KEY_SIZE_BYTES = 32;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int WRAPPED_KEY_LENGTH_BYTES = 2;

    private AsymmetricSecureDataHelper() {}

    static boolean isAsymmetricFormat(SharedPreferences prefs, String storageKey) {
        return prefs.getInt(secureFormatKey(storageKey), FORMAT_SYMMETRIC) == FORMAT_ASYMMETRIC;
    }

    static String secureFormatKey(String storageKey) {
        return "secure_" + storageKey + FORMAT_SUFFIX;
    }

    static String asymmetricAlias(String storageKey) {
        return ASYMMETRIC_KEY_PREFIX + storageKey;
    }

    static String asymmetricStagingKeystoreAlias(String storageKey) {
        return ASYMMETRIC_STAGING_PREFIX + storageKey;
    }

    static String legacyAsymmetricPendingAlias(String storageKey) {
        return ASYMMETRIC_KEY_PREFIX + storageKey + LEGACY_ASYMMETRIC_PENDING_SUFFIX;
    }

    private static String asymmetricStagingAlias(String storageKey, String activeAlias) {
        String staging = asymmetricStagingKeystoreAlias(storageKey);
        String defaultAlias = asymmetricAlias(storageKey);
        if (activeAlias.equals(staging) || activeAlias.equals(legacyAsymmetricPendingAlias(storageKey))) {
            return defaultAlias;
        }
        return staging;
    }

    static SharedPreferences keystoreAliasMetadataPrefs(Context context) {
        return context.getSharedPreferences(KEYSTORE_ALIAS_METADATA_PREFS, Context.MODE_PRIVATE);
    }

    static String asymmetricActiveAliasPrefsKey(String storageKey) {
        return "asymmetric_" + storageKey;
    }

    static String credentialActiveAliasPrefsKey(String server) {
        return "credential_" + server;
    }

    private static String legacyMainPrefsAsymmetricAliasKey(String storageKey) {
        return LEGACY_MAIN_PREFS_ASYMMETRIC_ALIAS_PREFIX + storageKey;
    }

    static String readAsymmetricActiveAliasOverride(Context context, String storageKey) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        String override = metadata.getString(asymmetricActiveAliasPrefsKey(storageKey), null);
        if (isAsymmetricKeystoreAliasPreferenceValue(override)) {
            return override;
        }
        SharedPreferences prefs = context.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
        String fromMainPrefs = prefs.getString(legacyMainPrefsAsymmetricAliasKey(storageKey), null);
        if (isAsymmetricKeystoreAliasPreferenceValue(fromMainPrefs)) {
            return fromMainPrefs;
        }
        String legacy = prefs.getString(legacyAsymmetricActiveAliasPrefsKey(storageKey), null);
        if (isAsymmetricKeystoreAliasPreferenceValue(legacy)) {
            return legacy;
        }
        return null;
    }

    static void removeAsymmetricActiveAliasOverrides(Context context, String storageKey) {
        keystoreAliasMetadataPrefs(context).edit().remove(asymmetricActiveAliasPrefsKey(storageKey)).apply();
        SharedPreferences prefs = context.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
        SharedPreferences.Editor editor = prefs.edit();
        editor.remove(legacyMainPrefsAsymmetricAliasKey(storageKey));
        String legacyAlias = prefs.getString(legacyAsymmetricActiveAliasPrefsKey(storageKey), null);
        if (isAsymmetricKeystoreAliasPreferenceValue(legacyAlias)) {
            editor.remove(legacyAsymmetricActiveAliasPrefsKey(storageKey));
        }
        editor.apply();
    }

    static void removeLegacyMainPrefsAsymmetricAliasKeys(
        SharedPreferences prefs,
        SharedPreferences.Editor mainPrefsEditor,
        String storageKey
    ) {
        String newNamespaceKey = legacyMainPrefsAsymmetricAliasKey(storageKey);
        if (isAsymmetricKeystoreAliasPreferenceValue(prefs.getString(newNamespaceKey, null))) {
            mainPrefsEditor.remove(newNamespaceKey);
        }
        String secureKeystoreKey = legacyAsymmetricActiveAliasPrefsKey(storageKey);
        if (isAsymmetricKeystoreAliasPreferenceValue(prefs.getString(secureKeystoreKey, null))) {
            mainPrefsEditor.remove(secureKeystoreKey);
        }
    }

    static boolean hasLegacyMainPrefsAsymmetricAlias(Context context, String storageKey) {
        SharedPreferences prefs = context.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
        return (
            isAsymmetricKeystoreAliasPreferenceValue(prefs.getString(legacyMainPrefsAsymmetricAliasKey(storageKey), null)) ||
            isAsymmetricKeystoreAliasPreferenceValue(prefs.getString(legacyAsymmetricActiveAliasPrefsKey(storageKey), null))
        );
    }

    static String readCredentialActiveAliasOverride(Context context, String server) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        String override = metadata.getString(credentialActiveAliasPrefsKey(server), null);
        if (isCredentialKeystoreAliasPreferenceValue(override)) {
            return override;
        }
        SharedPreferences prefs = context.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
        String fromMainPrefs = prefs.getString(LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server, null);
        if (isCredentialKeystoreAliasPreferenceValue(fromMainPrefs)) {
            return fromMainPrefs;
        }
        String legacy = prefs.getString(legacyCredentialKeystoreAliasPrefsKey(server), null);
        if (isCredentialKeystoreAliasPreferenceValue(legacy)) {
            return legacy;
        }
        return null;
    }

    private static final String LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX = "NativeBiometricCredentialAlias_";

    static String legacyCredentialKeystoreAliasPrefsKey(String server) {
        return "secure_" + server + "_keystore_alias";
    }

    static boolean isCredentialKeystoreAliasPreferenceValue(String value) {
        return (value != null && (value.startsWith("NativeBiometricSecure_") || value.startsWith("NativeBiometricSecurePending_")));
    }

    static void removeCredentialActiveAliasOverrides(Context context, String server) {
        keystoreAliasMetadataPrefs(context).edit().remove(credentialActiveAliasPrefsKey(server)).apply();
        SharedPreferences prefs = context.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
        SharedPreferences.Editor editor = prefs.edit();
        editor.remove(LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server);
        String legacy = prefs.getString(legacyCredentialKeystoreAliasPrefsKey(server), null);
        if (isCredentialKeystoreAliasPreferenceValue(legacy)) {
            editor.remove(legacyCredentialKeystoreAliasPrefsKey(server));
        }
        editor.apply();
    }

    static void removeLegacyMainPrefsCredentialAliasKeys(SharedPreferences prefs, SharedPreferences.Editor mainPrefsEditor, String server) {
        String newNamespaceKey = LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server;
        if (isCredentialKeystoreAliasPreferenceValue(prefs.getString(newNamespaceKey, null))) {
            mainPrefsEditor.remove(newNamespaceKey);
        }
        String secureKeystoreKey = legacyCredentialKeystoreAliasPrefsKey(server);
        if (isCredentialKeystoreAliasPreferenceValue(prefs.getString(secureKeystoreKey, null))) {
            mainPrefsEditor.remove(secureKeystoreKey);
        }
    }

    static boolean hasLegacyMainPrefsCredentialAlias(Context context, String server) {
        SharedPreferences prefs = context.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
        return (
            isCredentialKeystoreAliasPreferenceValue(prefs.getString(LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server, null)) ||
            isCredentialKeystoreAliasPreferenceValue(prefs.getString(legacyCredentialKeystoreAliasPrefsKey(server), null))
        );
    }

    static final class LegacyMainPrefsAliasSnap {

        String credentialAliasNewNamespace;
        boolean hadCredentialAliasNewNamespace;
        String credentialAliasSecureKeystore;
        boolean hadCredentialAliasSecureKeystore;
        String asymmetricAliasNewNamespace;
        boolean hadAsymmetricAliasNewNamespace;
        String asymmetricAliasSecureKeystore;
        boolean hadAsymmetricAliasSecureKeystore;
    }

    static LegacyMainPrefsAliasSnap snapshotLegacyMainPrefsCredentialAlias(SharedPreferences prefs, String server) {
        LegacyMainPrefsAliasSnap snap = new LegacyMainPrefsAliasSnap();
        snap.credentialAliasNewNamespace = prefs.getString(LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server, null);
        snap.hadCredentialAliasNewNamespace = prefs.contains(LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server);
        snap.credentialAliasSecureKeystore = prefs.getString(legacyCredentialKeystoreAliasPrefsKey(server), null);
        snap.hadCredentialAliasSecureKeystore = prefs.contains(legacyCredentialKeystoreAliasPrefsKey(server));
        return snap;
    }

    static void restoreLegacyMainPrefsCredentialAlias(SharedPreferences.Editor editor, String server, LegacyMainPrefsAliasSnap snap) {
        if (snap.hadCredentialAliasNewNamespace) {
            if (isCredentialKeystoreAliasPreferenceValue(snap.credentialAliasNewNamespace)) {
                editor.putString(LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server, snap.credentialAliasNewNamespace);
            } else {
                editor.remove(LEGACY_CREDENTIAL_ALIAS_PREFS_PREFIX + server);
            }
        }
        if (snap.hadCredentialAliasSecureKeystore) {
            if (isCredentialKeystoreAliasPreferenceValue(snap.credentialAliasSecureKeystore)) {
                editor.putString(legacyCredentialKeystoreAliasPrefsKey(server), snap.credentialAliasSecureKeystore);
            } else {
                editor.remove(legacyCredentialKeystoreAliasPrefsKey(server));
            }
        }
    }

    static LegacyMainPrefsAliasSnap snapshotLegacyMainPrefsAsymmetricAlias(SharedPreferences prefs, String storageKey) {
        LegacyMainPrefsAliasSnap snap = new LegacyMainPrefsAliasSnap();
        snap.asymmetricAliasNewNamespace = prefs.getString(legacyMainPrefsAsymmetricAliasKey(storageKey), null);
        snap.hadAsymmetricAliasNewNamespace = prefs.contains(legacyMainPrefsAsymmetricAliasKey(storageKey));
        snap.asymmetricAliasSecureKeystore = prefs.getString(legacyAsymmetricActiveAliasPrefsKey(storageKey), null);
        snap.hadAsymmetricAliasSecureKeystore = prefs.contains(legacyAsymmetricActiveAliasPrefsKey(storageKey));
        return snap;
    }

    static void restoreLegacyMainPrefsAsymmetricAlias(SharedPreferences.Editor editor, String storageKey, LegacyMainPrefsAliasSnap snap) {
        if (snap.hadAsymmetricAliasNewNamespace) {
            if (isAsymmetricKeystoreAliasPreferenceValue(snap.asymmetricAliasNewNamespace)) {
                editor.putString(legacyMainPrefsAsymmetricAliasKey(storageKey), snap.asymmetricAliasNewNamespace);
            } else {
                editor.remove(legacyMainPrefsAsymmetricAliasKey(storageKey));
            }
        }
        if (snap.hadAsymmetricAliasSecureKeystore) {
            if (isAsymmetricKeystoreAliasPreferenceValue(snap.asymmetricAliasSecureKeystore)) {
                editor.putString(legacyAsymmetricActiveAliasPrefsKey(storageKey), snap.asymmetricAliasSecureKeystore);
            } else {
                editor.remove(legacyAsymmetricActiveAliasPrefsKey(storageKey));
            }
        }
    }

    static String legacyAsymmetricActiveAliasPrefsKey(String storageKey) {
        return "secure_" + storageKey + "_asymmetric_keystore_alias";
    }

    static boolean isAsymmetricKeystoreAliasPreferenceValue(String value) {
        return (value != null && (value.startsWith(ASYMMETRIC_KEY_PREFIX) || value.startsWith(ASYMMETRIC_STAGING_PREFIX)));
    }

    static String resolveActiveAsymmetricAlias(Context context, String storageKey) throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
        ks.load(null);
        String override = readAsymmetricActiveAliasOverride(context, storageKey);
        if (override != null && ks.containsAlias(override)) {
            return override;
        }
        if (override != null) {
            removeAsymmetricActiveAliasOverrides(context, storageKey);
        }
        return asymmetricAlias(storageKey);
    }

    /**
     * Encrypts {@code plaintext} with a fresh AES-256-GCM key, wraps that key with the RSA public
     * key (no user authentication), and returns the Base64-encoded blob.
     */
    static final class EncryptResult {

        final String encoded;
        final int keySecurityLevel;
        final boolean pendingKeyRotation;
        final String rotationKeyAlias;

        EncryptResult(String encoded, int keySecurityLevel, boolean pendingKeyRotation, String rotationKeyAlias) {
            this.encoded = encoded;
            this.keySecurityLevel = keySecurityLevel;
            this.pendingKeyRotation = pendingKeyRotation;
            this.rotationKeyAlias = rotationKeyAlias;
        }
    }

    static EncryptResult encryptAndEncode(
        Context context,
        String storageKey,
        byte[] plaintext,
        int accessControl,
        boolean allowBiometricBindingDowngrade
    ) throws GeneralSecurityException, IOException {
        byte[] aesKey = new byte[AES_KEY_SIZE_BYTES];
        new SecureRandom().nextBytes(aesKey);

        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher aesCipher = Cipher.getInstance(AES_TRANSFORMATION);
        aesCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        byte[] ciphertext = aesCipher.doFinal(plaintext);

        KeyPairResolution resolution = getOrCreateKeyPair(context, storageKey, accessControl, allowBiometricBindingDowngrade);
        try {
            byte[] wrappedKey = rsaWrap(aesKey, resolution.entry.getCertificate().getPublicKey());
            int keySecurityLevel = KeystoreKeySecurityHelper.readPrivateKeySecurityLevel(resolution.entry.getPrivateKey());

            String encoded = Base64.encodeToString(packBlob(iv, wrappedKey, ciphertext), Base64.DEFAULT);
            return new EncryptResult(
                encoded,
                keySecurityLevel,
                resolution.pendingKeyRotation,
                resolution.pendingKeyRotation ? resolution.generationAlias : null
            );
        } catch (GeneralSecurityException e) {
            if (resolution.pendingKeyRotation) {
                discardAttemptedAsymmetricKeystoreAlias(resolution.generationAlias);
            }
            throw e;
        }
    }

    /**
     * Deletes retired asymmetric keys after the new active alias and ciphertext were persisted.
     */
    static void retirePreviousAsymmetricKeys(Context context, String storageKey, String previousActiveAlias, String newActiveAlias)
        throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
        ks.load(null);
        if (previousActiveAlias != null && !previousActiveAlias.equals(newActiveAlias) && ks.containsAlias(previousActiveAlias)) {
            ks.deleteEntry(previousActiveAlias);
        }
        String defaultAlias = asymmetricAlias(storageKey);
        if (!defaultAlias.equals(newActiveAlias) && ks.containsAlias(defaultAlias)) {
            ks.deleteEntry(defaultAlias);
        }
        String stagingAlias = asymmetricStagingKeystoreAlias(storageKey);
        if (!stagingAlias.equals(newActiveAlias) && ks.containsAlias(stagingAlias)) {
            ks.deleteEntry(stagingAlias);
        }
        String legacyStaging = legacyAsymmetricPendingAlias(storageKey);
        if (
            previousActiveAlias != null &&
            legacyStaging.equals(previousActiveAlias) &&
            !legacyStaging.equals(newActiveAlias) &&
            ks.containsAlias(legacyStaging)
        ) {
            ks.deleteEntry(legacyStaging);
        }
    }

    static void discardAttemptedAsymmetricKeystoreAlias(String attemptedAlias) {
        if (attemptedAlias == null) {
            return;
        }
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            if (ks.containsAlias(attemptedAlias)) {
                ks.deleteEntry(attemptedAlias);
            }
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    /**
     * Builds a {@link BiometricPrompt.CryptoObject} whose RSA cipher unwraps the stored AES key.
     * The caller must finish decryption with {@link #decryptPayload}.
     */
    static BiometricPrompt.CryptoObject createDecryptCryptoObject(Context context, String storageKey)
        throws GeneralSecurityException, IOException {
        KeyStore.PrivateKeyEntry entry = getExistingPrivateKeyEntry(context, storageKey);
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        try {
            cipher.init(Cipher.DECRYPT_MODE, entry.getPrivateKey(), oaepSpec());
        } catch (InvalidKeyException e) {
            if (e instanceof KeyPermanentlyInvalidatedException) {
                throw e;
            }
            throw new GeneralSecurityException("Failed to init RSA decrypt cipher", e);
        }
        return new BiometricPrompt.CryptoObject(cipher);
    }

    /**
     * Completes decryption after BiometricPrompt succeeds: unwraps the AES key and decrypts the payload.
     */
    static String decryptPayload(Cipher rsaCipher, String encodedData) throws GeneralSecurityException {
        ParsedBlob parsed = parseBlob(Base64.decode(encodedData, Base64.DEFAULT));
        byte[] aesKey = rsaCipher.doFinal(parsed.wrappedKey);
        Cipher aesCipher = Cipher.getInstance(AES_TRANSFORMATION);
        aesCipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_LENGTH_BITS, parsed.iv));
        byte[] plaintext = aesCipher.doFinal(parsed.ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    static void deleteAsymmetricKey(Context context, String storageKey) {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            String active = resolveActiveAsymmetricAlias(context, storageKey);
            ks.deleteEntry(active);
            String defaultAlias = asymmetricAlias(storageKey);
            if (!defaultAlias.equals(active)) {
                ks.deleteEntry(defaultAlias);
            }
            String stagingAlias = asymmetricStagingKeystoreAlias(storageKey);
            if (!stagingAlias.equals(active)) {
                ks.deleteEntry(stagingAlias);
            }
            removeAsymmetricActiveAliasOverrides(context, storageKey);
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    static void deleteSymmetricLegacyKey(Context context, String storageKey) {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            ks.deleteEntry("NativeBiometricSecure_" + storageKey);
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    private static final class KeyPairResolution {

        final KeyStore.PrivateKeyEntry entry;
        final boolean pendingKeyRotation;
        final String generationAlias;

        KeyPairResolution(KeyStore.PrivateKeyEntry entry, boolean pendingKeyRotation, String generationAlias) {
            this.entry = entry;
            this.pendingKeyRotation = pendingKeyRotation;
            this.generationAlias = generationAlias;
        }
    }

    private static KeyPairResolution getOrCreateKeyPair(
        Context context,
        String storageKey,
        int accessControl,
        boolean allowBiometricBindingDowngrade
    ) throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
        ks.load(null);

        SharedPreferences prefs = context.getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE);
        int storedAccessControl = prefs.getInt("secure_" + storageKey + "_access_control", 0);
        String activeAlias = resolveActiveAsymmetricAlias(context, storageKey);
        boolean stagedRotation = false;

        if (ks.containsAlias(activeAlias)) {
            KeyStore.PrivateKeyEntry entry = requirePrivateKeyEntry(ks, activeAlias);
            if (accessControl > 0 && storedAccessControl != accessControl) {
                stagedRotation = true;
            } else if (
                KeystoreKeySecurityHelper.shouldRegenerateDowngradedEnrollmentKey(
                    accessControl,
                    allowBiometricBindingDowngrade,
                    KeystoreKeySecurityHelper.readPrivateKeyEnrollmentInvalidated(entry.getPrivateKey())
                )
            ) {
                stagedRotation = true;
            } else {
                try {
                    Cipher probe = Cipher.getInstance(RSA_TRANSFORMATION);
                    probe.init(Cipher.DECRYPT_MODE, entry.getPrivateKey(), oaepSpec());
                    return new KeyPairResolution(entry, false, activeAlias);
                } catch (KeyPermanentlyInvalidatedException e) {
                    stagedRotation = true;
                }
            }
        }

        String generationAlias = stagedRotation ? asymmetricStagingAlias(storageKey, activeAlias) : activeAlias;
        if (stagedRotation && ks.containsAlias(generationAlias)) {
            ks.deleteEntry(generationAlias);
        }

        int effectiveAccessControl = accessControl > 0 ? accessControl : storedAccessControl;
        boolean invalidatedByEnrollment = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && effectiveAccessControl == 1;
        boolean generated = false;
        try {
            generateKeyPair(generationAlias, invalidatedByEnrollment);
            generated = true;
        } catch (ProviderException e) {
            String targetAlias = generationAlias;
            try {
                KeystoreKeySecurityHelper.handleProviderExceptionOnKeyGeneration(
                    invalidatedByEnrollment,
                    allowBiometricBindingDowngrade,
                    e,
                    () -> {
                        try {
                            KeyStore ksDelete = KeyStore.getInstance(ANDROID_KEY_STORE);
                            ksDelete.load(null);
                            ksDelete.deleteEntry(targetAlias);
                        } catch (GeneralSecurityException | IOException ignored) {
                            // Best effort
                        }
                    }
                );
            } catch (KeystoreKeySecurityHelper.EnrollmentBindingRetryWithoutInvalidationSignal retrySignal) {
                try {
                    generateKeyPair(generationAlias, false);
                    generated = true;
                } catch (ProviderException retryError) {
                    discardAttemptedAsymmetricKeystoreAlias(generationAlias);
                    throw new GeneralSecurityException("Keystore key generation failed", retryError);
                }
            }
        }
        if (!generated) {
            if (stagedRotation) {
                discardAttemptedAsymmetricKeystoreAlias(generationAlias);
            }
            throw new GeneralSecurityException("Keystore key generation failed");
        }
        return new KeyPairResolution(requirePrivateKeyEntry(ks, generationAlias), stagedRotation, generationAlias);
    }

    private static KeyStore.PrivateKeyEntry getExistingPrivateKeyEntry(Context context, String storageKey)
        throws GeneralSecurityException, IOException {
        String alias = resolveActiveAsymmetricAlias(context, storageKey);
        KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
        ks.load(null);
        if (!ks.containsAlias(alias)) {
            throw new GeneralSecurityException("Asymmetric key not found");
        }
        return requirePrivateKeyEntry(ks, alias);
    }

    private static KeyStore.PrivateKeyEntry requirePrivateKeyEntry(KeyStore ks, String alias) throws GeneralSecurityException {
        try {
            KeyStore.Entry entry = ks.getEntry(alias, null);
            if (!(entry instanceof KeyStore.PrivateKeyEntry)) {
                throw new GeneralSecurityException("Invalid key entry type");
            }
            return (KeyStore.PrivateKeyEntry) entry;
        } catch (GeneralSecurityException e) {
            throw e;
        } catch (Exception e) {
            throw new GeneralSecurityException("Failed to load keystore key", e);
        }
    }

    private static void generateKeyPair(String alias, boolean invalidatedByEnrollment) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEY_STORE);
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setKeySize(2048)
            .setUserAuthenticationRequired(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1);
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(invalidatedByEnrollment);
        }

        generator.initialize(builder.build());
        generator.generateKeyPair();
    }

    private static byte[] rsaWrap(byte[] secret, java.security.PublicKey publicKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepSpec());
        return cipher.doFinal(secret);
    }

    private static OAEPParameterSpec oaepSpec() {
        return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
    }

    private static byte[] packBlob(byte[] iv, byte[] wrappedKey, byte[] ciphertext) {
        ByteBuffer buffer = ByteBuffer.allocate(GCM_IV_LENGTH + WRAPPED_KEY_LENGTH_BYTES + wrappedKey.length + ciphertext.length);
        buffer.put(iv);
        buffer.putShort((short) wrappedKey.length);
        buffer.put(wrappedKey);
        buffer.put(ciphertext);
        return buffer.array();
    }

    private static ParsedBlob parseBlob(byte[] combined) throws GeneralSecurityException {
        if (combined.length < GCM_IV_LENGTH + WRAPPED_KEY_LENGTH_BYTES + 1) {
            throw new GeneralSecurityException("Invalid asymmetric secure data blob");
        }
        ByteBuffer buffer = ByteBuffer.wrap(combined);
        byte[] iv = new byte[GCM_IV_LENGTH];
        buffer.get(iv);
        int wrappedLen = buffer.getShort() & 0xFFFF;
        if (buffer.remaining() < wrappedLen + 1) {
            throw new GeneralSecurityException("Invalid asymmetric secure data blob");
        }
        byte[] wrappedKey = new byte[wrappedLen];
        buffer.get(wrappedKey);
        byte[] ciphertext = new byte[buffer.remaining()];
        buffer.get(ciphertext);
        return new ParsedBlob(iv, wrappedKey, ciphertext);
    }

    private static final class ParsedBlob {

        final byte[] iv;
        final byte[] wrappedKey;
        final byte[] ciphertext;

        ParsedBlob(byte[] iv, byte[] wrappedKey, byte[] ciphertext) {
            this.iv = iv;
            this.wrappedKey = wrappedKey;
            this.ciphertext = ciphertext;
        }
    }
}

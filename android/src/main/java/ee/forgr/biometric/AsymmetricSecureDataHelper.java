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
    static final String ASYMMETRIC_ROTATION_KEY_PREFIX = "NativeBiometricAsymmetricRotation_";
    private static final String NUMBERED_ROTATION_SEPARATOR = "~";
    static final String STORED_EMBEDDED_ALIAS_PREFIX = "nb_rsa_alias:";

    static final int FORMAT_SYMMETRIC = 0;
    static final int FORMAT_ASYMMETRIC = 1;

    private static final String ANDROID_KEY_STORE = "AndroidKeyStore";
    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int AES_KEY_SIZE_BYTES = 32;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH_BITS / 8;
    private static final int WRAPPED_KEY_LENGTH_BYTES = 2;
    private static final int RSA_KEY_SIZE_BITS = 2048;
    private static final int RSA_WRAPPED_KEY_LENGTH_BYTES = RSA_KEY_SIZE_BITS / 8;

    private AsymmetricSecureDataHelper() {}

    static String secureFormatKey(String storageKey) {
        return SecureCredentialPreferences.formatKey(storageKey);
    }

    static boolean isAsymmetricFormat(SharedPreferences prefs, String storageKey) {
        return (
            Integer.valueOf(FORMAT_ASYMMETRIC).equals(prefs.getAll().get(secureFormatKey(storageKey))) &&
            prefs.getInt(SecureCredentialPreferences.validityKey(storageKey), 0) <= 0
        );
    }

    /**
     * Checks whether a Base64-encoded payload matches the asymmetric envelope written by
     * {@link #encryptAndEncode}: 12-byte GCM IV, 2-byte big-endian RSA-2048 wrapped-key length
     * (256), 256-byte wrapped key, and AES-GCM ciphertext including at least the 16-byte tag.
     */
    static boolean hasAsymmetricPayloadLayout(String encodedData) {
        if (encodedData == null) {
            return false;
        }
        try {
            return hasAsymmetricPayloadLayout(
                Base64.decode(parseStoredAsymmetricPayload("", encodedData).base64Ciphertext, Base64.DEFAULT)
            );
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            return false;
        }
    }

    static boolean hasAsymmetricPayloadLayout(byte[] combined) {
        if (combined == null) {
            return false;
        }
        int minLength = GCM_IV_LENGTH + WRAPPED_KEY_LENGTH_BYTES + RSA_WRAPPED_KEY_LENGTH_BYTES + GCM_TAG_LENGTH_BYTES;
        if (combined.length < minLength) {
            return false;
        }
        int wrappedLen = ((combined[GCM_IV_LENGTH] & 0xFF) << 8) | (combined[GCM_IV_LENGTH + 1] & 0xFF);
        return wrappedLen == RSA_WRAPPED_KEY_LENGTH_BYTES;
    }

    static String asymmetricAlias(String storageKey) {
        return ASYMMETRIC_KEY_PREFIX + storageKey;
    }

    /**
     * Encrypts {@code plaintext} with a fresh AES-256-GCM key, wraps that key with the RSA public
     * key (no user authentication), and returns the Base64-encoded blob.
     */
    static final class EncryptResult {

        final String encoded;
        final boolean keyReplaced;
        final String retireAliasAfterCommit;
        final String aliasOverrideForCommit;
        final boolean uncommittedStagedAliasCreated;

        EncryptResult(
            String encoded,
            boolean keyReplaced,
            String retireAliasAfterCommit,
            String aliasOverrideForCommit,
            boolean uncommittedStagedAliasCreated
        ) {
            this.encoded = encoded;
            this.keyReplaced = keyReplaced;
            this.retireAliasAfterCommit = retireAliasAfterCommit;
            this.aliasOverrideForCommit = aliasOverrideForCommit;
            this.uncommittedStagedAliasCreated = uncommittedStagedAliasCreated;
        }
    }

    static boolean requiresAsymmetricAccessControlRotation(SharedPreferences prefs, String storageKey, int accessControl) {
        if (accessControl <= 0) {
            return false;
        }
        int storedAccessControl = prefs.getInt(SecureCredentialPreferences.accessControlKey(storageKey), 0);
        return storedAccessControl != accessControl;
    }

    static final class AccessControlRotationPlan {

        final boolean rotate;
        final String activeAlias;
        final String stagedAlias;

        AccessControlRotationPlan(boolean rotate, String activeAlias, String stagedAlias) {
            this.rotate = rotate;
            this.activeAlias = activeAlias;
            this.stagedAlias = stagedAlias;
        }
    }

    static final class StoredAsymmetricPayload {

        final String alias;
        final String base64Ciphertext;

        StoredAsymmetricPayload(String alias, String base64Ciphertext) {
            this.alias = alias;
            this.base64Ciphertext = base64Ciphertext;
        }
    }

    static StoredAsymmetricPayload parseStoredAsymmetricPayload(String storageKey, String storedPayload) throws GeneralSecurityException {
        if (storedPayload == null) {
            return new StoredAsymmetricPayload(asymmetricAlias(storageKey), null);
        }
        if (storedPayload.startsWith(STORED_EMBEDDED_ALIAS_PREFIX)) {
            int aliasEnd = storedPayload.lastIndexOf(':');
            if (aliasEnd <= STORED_EMBEDDED_ALIAS_PREFIX.length()) {
                throw new GeneralSecurityException("Invalid embedded asymmetric alias payload");
            }
            String alias = storedPayload.substring(STORED_EMBEDDED_ALIAS_PREFIX.length(), aliasEnd);
            String base64Ciphertext = storedPayload.substring(aliasEnd + 1);
            return new StoredAsymmetricPayload(alias, base64Ciphertext);
        }
        return new StoredAsymmetricPayload(asymmetricAlias(storageKey), storedPayload);
    }

    static String formatStoredAsymmetricPayload(String storageKey, String activeAlias, String base64Ciphertext) {
        if (activeAlias.equals(asymmetricAlias(storageKey))) {
            return base64Ciphertext;
        }
        return STORED_EMBEDDED_ALIAS_PREFIX + activeAlias + ":" + base64Ciphertext;
    }

    static AccessControlRotationPlan accessControlRotationPlan(
        Context context,
        SharedPreferences prefs,
        String storageKey,
        int accessControl,
        boolean activeAliasExists
    ) throws GeneralSecurityException {
        String activeAlias = resolveAsymmetricAlias(context, storageKey);
        if (requiresAsymmetricAccessControlRotation(prefs, storageKey, accessControl) && activeAliasExists) {
            String destinationAlias = pickAsymmetricRotationDestination(prefs, storageKey, activeAlias);
            return new AccessControlRotationPlan(true, activeAlias, destinationAlias);
        }
        return new AccessControlRotationPlan(false, activeAlias, null);
    }

    static boolean shouldAbortStagedAliasAfterFailure(Context context, String storageKey, EncryptResult result) {
        if (result == null || !result.uncommittedStagedAliasCreated) {
            return false;
        }
        if (result.aliasOverrideForCommit == null) {
            return true;
        }
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        String encoded = LegacyItemCleanup.readSecurePayloadStringOrNull(prefs, storageKey);
        if (result.encoded.equals(encoded)) {
            return false;
        }
        return true;
    }

    static String stagedAsymmetricAlias(String storageKey) {
        return ASYMMETRIC_ROTATION_KEY_PREFIX + storageKey;
    }

    static String numberedAsymmetricRotationAlias(String storageKey, int suffix) {
        return ASYMMETRIC_ROTATION_KEY_PREFIX + storageKey + NUMBERED_ROTATION_SEPARATOR + suffix;
    }

    static String legacyNumberedAsymmetricRotationAlias(String storageKey, int suffix) {
        return ASYMMETRIC_ROTATION_KEY_PREFIX + storageKey + "_" + suffix;
    }

    static String resolveAsymmetricAlias(Context context, String storageKey) throws GeneralSecurityException {
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        return parseStoredAsymmetricPayload(storageKey, LegacyItemCleanup.readSecurePayloadStringOrNull(prefs, storageKey)).alias;
    }

    static void putStoredAsymmetricPayloadForTests(
        SharedPreferences prefs,
        String storageKey,
        String activeAlias,
        String base64Ciphertext
    ) {
        prefs.edit().putString("secure_" + storageKey, formatStoredAsymmetricPayload(storageKey, activeAlias, base64Ciphertext)).commit();
    }

    static void refuseRotationDestinationReservedByPlainCredentials(SharedPreferences prefs, String destinationAlias)
        throws GeneralSecurityException {
        if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, destinationAlias)) {
            throw new GeneralSecurityException("Cannot rotate asymmetric key while plain credentials reserve the destination alias");
        }
    }

    static void refuseRotationDestinationReservedByOtherProtectedEntry(SharedPreferences prefs, String destinationAlias, String storageKey)
        throws GeneralSecurityException {
        if (isAliasReservedByOtherProtectedAsymmetricData(prefs, destinationAlias, storageKey)) {
            throw new GeneralSecurityException("Asymmetric key rotation destination belongs to another stored entry");
        }
    }

    static String pickAsymmetricRotationDestination(SharedPreferences prefs, String storageKey, String activeAlias)
        throws GeneralSecurityException {
        java.util.ArrayList<String> candidates = new java.util.ArrayList<>();
        String canonical = asymmetricAlias(storageKey);
        String staged = stagedAsymmetricAlias(storageKey);
        if (canonical.equals(activeAlias)) {
            candidates.add(staged);
        } else {
            candidates.add(canonical);
            candidates.add(staged);
        }
        for (int suffix = 2; suffix <= 4; suffix++) {
            candidates.add(numberedAsymmetricRotationAlias(storageKey, suffix));
        }
        for (int suffix = 2; suffix <= 4; suffix++) {
            candidates.add(legacyNumberedAsymmetricRotationAlias(storageKey, suffix));
        }
        for (String candidate : candidates) {
            if (candidate.equals(activeAlias)) {
                continue;
            }
            if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, candidate)) {
                continue;
            }
            if (isAliasReservedByOtherProtectedAsymmetricData(prefs, candidate, storageKey)) {
                continue;
            }
            return candidate;
        }
        throw new GeneralSecurityException("Cannot rotate asymmetric key while every staging alias is reserved");
    }

    static boolean isAliasReservedByOtherProtectedAsymmetricData(SharedPreferences prefs, String alias, String thisStorageKey) {
        for (String otherStorageKey : listProtectedAsymmetricStorageKeys(prefs)) {
            if (otherStorageKey.equals(thisStorageKey)) {
                continue;
            }
            if (aliasesAssociatedWithProtectedAsymmetricData(prefs, otherStorageKey).contains(alias)) {
                return true;
            }
        }
        return false;
    }

    static boolean mayDeleteAsymmetricKeystoreAlias(SharedPreferences prefs, String alias, String storageKey) {
        if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, alias)) {
            return false;
        }
        if (isAliasReservedByOtherProtectedAsymmetricData(prefs, alias, storageKey)) {
            return false;
        }
        return aliasesAssociatedWithProtectedAsymmetricData(prefs, storageKey).contains(alias);
    }

    static java.util.Set<String> aliasesAssociatedWithProtectedDataFromSnapshot(java.util.Map<String, ?> snapshot, String storageKey) {
        java.util.LinkedHashSet<String> aliases = new java.util.LinkedHashSet<>();
        aliases.add(symmetricLegacyAlias(storageKey));
        Object raw = snapshot.get("secure_" + storageKey);
        String payload = raw instanceof String ? (String) raw : null;
        addProtectedAsymmetricAliases(aliases, storageKey, payload);
        return aliases;
    }

    static java.util.Set<String> aliasesAssociatedWithProtectedAsymmetricData(SharedPreferences prefs, String storageKey) {
        java.util.LinkedHashSet<String> aliases = new java.util.LinkedHashSet<>();
        String payload = LegacyItemCleanup.readSecurePayloadStringOrNull(prefs, storageKey);
        addProtectedAsymmetricAliases(aliases, storageKey, payload);
        return aliases;
    }

    private static void addProtectedAsymmetricAliases(java.util.LinkedHashSet<String> aliases, String storageKey, String securePayload) {
        aliases.add(asymmetricAlias(storageKey));
        aliases.add(stagedAsymmetricAlias(storageKey));
        for (int suffix = 2; suffix <= 4; suffix++) {
            aliases.add(numberedAsymmetricRotationAlias(storageKey, suffix));
            aliases.add(legacyNumberedAsymmetricRotationAlias(storageKey, suffix));
        }
        if (securePayload != null) {
            try {
                aliases.add(parseStoredAsymmetricPayload(storageKey, securePayload).alias);
            } catch (GeneralSecurityException ignored) {
                // Omit pref-derived alias when unreadable.
            }
        }
    }

    static void deleteAsymmetricKeystoreAliasesForStorageKey(KeyStore ks, SharedPreferences prefs, String storageKey)
        throws GeneralSecurityException {
        for (String alias : aliasesAssociatedWithProtectedAsymmetricData(prefs, storageKey)) {
            if (!mayDeleteAsymmetricKeystoreAlias(prefs, alias, storageKey)) {
                continue;
            }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias);
            }
        }
    }

    private static java.util.Set<String> listProtectedAsymmetricStorageKeys(SharedPreferences prefs) {
        java.util.LinkedHashSet<String> keys = new java.util.LinkedHashSet<>();
        for (java.util.Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
            String name = entry.getKey();
            if (!LegacyItemCleanup.isSecureStringPayloadPreferenceEntry(name, entry.getValue())) {
                continue;
            }
            String storageKey = name.substring("secure_".length());
            if (hasAsymmetricProtectedPayload(prefs, storageKey)) {
                keys.add(storageKey);
            }
        }
        return keys;
    }

    private static boolean hasAsymmetricProtectedPayload(SharedPreferences prefs, String storageKey) {
        return hasAsymmetricProtectedPayloadInSnapshot(prefs.getAll(), storageKey);
    }

    static boolean hasAsymmetricProtectedPayloadInSnapshot(java.util.Map<String, ?> snapshot, String storageKey) {
        Object raw = snapshot.get("secure_" + storageKey);
        if (!(raw instanceof String)) {
            return false;
        }
        Object format = snapshot.get(secureFormatKey(storageKey));
        if (format instanceof Integer && (Integer) format == FORMAT_ASYMMETRIC) {
            return true;
        }
        return ((String) raw).startsWith(STORED_EMBEDDED_ALIAS_PREFIX);
    }

    /**
     * Rejects a write when the format slot of this key holds something other than one of this key's own format
     * markers. A timed protected write records FORMAT_SYMMETRIC and a per-use write records FORMAT_ASYMMETRIC, so both
     * are replaceable by the next write of the same key. Any other value (a String payload, an unknown integer) belongs
     * to another entry.
     */
    static void refuseStorageKeyCollidingWithCredentialFormatSlot(SharedPreferences prefs, String storageKey)
        throws GeneralSecurityException {
        Object existing = prefs.getAll().get(secureFormatKey(storageKey));
        if (existing == null || isRecognizedFormatMarker(existing)) {
            return;
        }
        throw new GeneralSecurityException("Storage key conflicts with an existing protected entry");
    }

    static boolean isRecognizedFormatMarker(Object value) {
        return value instanceof Integer && ((Integer) value == FORMAT_SYMMETRIC || (Integer) value == FORMAT_ASYMMETRIC);
    }

    /**
     * Rejects a write when the payload slot `secure_<storageKey>` is held by another entry. A String payload of this
     * data key (owner marker OWNER_DATA, or an unmarked payload of an earlier release that is not one half of a plain
     * credential pair) is replaced by the write, so callers do not need to delete it first. Non-String values and
     * payloads recorded as credentials are kept and the write fails.
     */
    static void refuseStorageKeyCollidingWithOccupiedPayloadSlot(SharedPreferences prefs, String storageKey)
        throws GeneralSecurityException {
        java.util.Map<String, ?> all = prefs.getAll();
        Object existing = all.get(LegacyItemCleanup.securePayloadPreferenceKey(storageKey));
        if (existing == null) {
            return;
        }
        if (existing instanceof String && isReplaceableDataPayload(prefs, all, storageKey)) {
            return;
        }
        throw new GeneralSecurityException("Storage key conflicts with an existing protected entry");
    }

    private static boolean isReplaceableDataPayload(SharedPreferences prefs, java.util.Map<String, ?> all, String storageKey) {
        Object owner = all.get(LegacyItemCleanup.ownerKey(storageKey));
        if (owner != null) {
            return owner instanceof Integer && (Integer) owner == LegacyItemCleanup.OWNER_DATA;
        }
        return !LegacyItemCleanup.hasCredentialSibling(prefs, LegacyItemCleanup.securePayloadPreferenceKey(storageKey));
    }

    static EncryptResult encryptAndEncode(Context context, String storageKey, byte[] plaintext, int accessControl)
        throws GeneralSecurityException, IOException {
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        refuseStorageKeyCollidingWithOccupiedPayloadSlot(prefs, storageKey);
        refuseStorageKeyCollidingWithCredentialFormatSlot(prefs, storageKey);
        byte[] aesKey = new byte[AES_KEY_SIZE_BYTES];
        new SecureRandom().nextBytes(aesKey);

        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher aesCipher = Cipher.getInstance(AES_TRANSFORMATION);
        aesCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        byte[] ciphertext = aesCipher.doFinal(plaintext);

        KeyPairCreation creation = getOrCreateKeyPair(context, storageKey, accessControl);
        byte[] wrappedKey;
        try {
            wrappedKey = rsaWrap(aesKey, creation.entry.getCertificate().getPublicKey());
        } catch (GeneralSecurityException | RuntimeException e) {
            deleteUncommittedStagedAliasIfNeeded(creation);
            throw e;
        }

        String base64Ciphertext = Base64.encodeToString(packBlob(iv, wrappedKey, ciphertext), Base64.DEFAULT);
        String storedPayload = formatStoredAsymmetricPayload(storageKey, creation.aliasUsedForEncryption, base64Ciphertext);
        return new EncryptResult(
            storedPayload,
            creation.keyReplaced,
            creation.retireAliasAfterCommit,
            creation.aliasOverrideForCommit,
            creation.uncommittedStagedAliasCreated
        );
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
    static String decryptPayload(Cipher rsaCipher, String storedPayload, String storageKey) throws GeneralSecurityException {
        String encodedData = parseStoredAsymmetricPayload(storageKey, storedPayload).base64Ciphertext;
        ParsedBlob parsed = parseBlob(Base64.decode(encodedData, Base64.DEFAULT));
        byte[] aesKey = rsaCipher.doFinal(parsed.wrappedKey);
        Cipher aesCipher = Cipher.getInstance(AES_TRANSFORMATION);
        aesCipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_LENGTH_BITS, parsed.iv));
        byte[] plaintext = aesCipher.doFinal(parsed.ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    static void deleteAsymmetricKey(Context context, String storageKey) {
        try {
            SharedPreferences prefs = SecureCredentialPreferences.open(context);
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            deleteAsymmetricKeystoreAliasesForStorageKey(ks, prefs, storageKey);
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    static void deleteKeystoreAliasIfUnused(KeyStore ks, SharedPreferences prefs, String alias, String storageKey)
        throws GeneralSecurityException {
        if (!mayDeleteAsymmetricKeystoreAlias(prefs, alias, storageKey)) {
            return;
        }
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias);
        }
    }

    static void finishPendingAsymmetricRotation(Context context, String storageKey, EncryptResult result) {
        if (result.retireAliasAfterCommit == null) {
            return;
        }
        if (result.aliasOverrideForCommit != null && result.retireAliasAfterCommit.equals(result.aliasOverrideForCommit)) {
            return;
        }
        try {
            SharedPreferences prefs = SecureCredentialPreferences.open(context);
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            if (
                mayDeleteAsymmetricKeystoreAlias(prefs, result.retireAliasAfterCommit, storageKey) &&
                ks.containsAlias(result.retireAliasAfterCommit)
            ) {
                ks.deleteEntry(result.retireAliasAfterCommit);
            }
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    static void abortPendingAsymmetricRotation(Context context, String storageKey, EncryptResult result) {
        if (!shouldAbortStagedAliasAfterFailure(context, storageKey, result)) {
            return;
        }
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            String aliasToDrop = result.aliasOverrideForCommit;
            if (aliasToDrop == null || aliasToDrop.isEmpty()) {
                aliasToDrop = stagedAsymmetricAlias(storageKey);
            }
            if (ks.containsAlias(aliasToDrop)) {
                ks.deleteEntry(aliasToDrop);
            }
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    static String symmetricLegacyAlias(String storageKey) {
        return "NativeBiometricSecure_" + storageKey;
    }

    static void deleteSymmetricLegacyKey(Context context, String storageKey) {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            ks.deleteEntry(symmetricLegacyAlias(storageKey));
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    private static final class KeyPairCreation {

        final KeyStore.PrivateKeyEntry entry;
        final boolean keyReplaced;
        final String retireAliasAfterCommit;
        final String aliasOverrideForCommit;
        final String aliasUsedForEncryption;
        final boolean uncommittedStagedAliasCreated;

        KeyPairCreation(
            KeyStore.PrivateKeyEntry entry,
            boolean keyReplaced,
            String retireAliasAfterCommit,
            String aliasOverrideForCommit,
            String aliasUsedForEncryption,
            boolean uncommittedStagedAliasCreated
        ) {
            this.entry = entry;
            this.keyReplaced = keyReplaced;
            this.retireAliasAfterCommit = retireAliasAfterCommit;
            this.aliasOverrideForCommit = aliasOverrideForCommit;
            this.aliasUsedForEncryption = aliasUsedForEncryption;
            this.uncommittedStagedAliasCreated = uncommittedStagedAliasCreated;
        }
    }

    private static KeyPairCreation getOrCreateKeyPair(Context context, String storageKey, int accessControl)
        throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
        ks.load(null);

        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        String activeAlias = resolveAsymmetricAlias(context, storageKey);
        AccessControlRotationPlan rotationPlan = accessControlRotationPlan(
            context,
            prefs,
            storageKey,
            accessControl,
            ks.containsAlias(activeAlias)
        );
        if (rotationPlan.rotate) {
            String destinationAlias = rotationPlan.stagedAlias;
            boolean invalidatedByEnrollment = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && accessControl == 1;
            boolean created = false;
            refuseRotationDestinationReservedByPlainCredentials(prefs, destinationAlias);
            refuseRotationDestinationReservedByOtherProtectedEntry(prefs, destinationAlias, storageKey);
            if (ks.containsAlias(destinationAlias)) {
                ks.deleteEntry(destinationAlias);
            }
            try {
                generateKeyPair(destinationAlias, invalidatedByEnrollment);
            } catch (ProviderException e) {
                if (invalidatedByEnrollment) {
                    try {
                        generateKeyPair(destinationAlias, false);
                    } catch (ProviderException retryError) {
                        throw new GeneralSecurityException("Keystore key generation failed", retryError);
                    }
                } else {
                    throw new GeneralSecurityException("Keystore key generation failed", e);
                }
            }
            created = true;
            try {
                return new KeyPairCreation(
                    requirePrivateKeyEntry(ks, destinationAlias),
                    false,
                    activeAlias,
                    destinationAlias,
                    destinationAlias,
                    created
                );
            } catch (GeneralSecurityException e) {
                ks.deleteEntry(destinationAlias);
                throw e;
            }
        }

        boolean keyReplaced = false;
        String retireAliasAfterCommit = null;
        if (ks.containsAlias(activeAlias)) {
            KeyStore.PrivateKeyEntry entry = requirePrivateKeyEntry(ks, activeAlias);
            try {
                Cipher probe = Cipher.getInstance(RSA_TRANSFORMATION);
                probe.init(Cipher.DECRYPT_MODE, entry.getPrivateKey(), oaepSpec());
                return new KeyPairCreation(entry, keyReplaced, retireAliasAfterCommit, null, activeAlias, false);
            } catch (KeyPermanentlyInvalidatedException e) {
                ks.deleteEntry(activeAlias);
                keyReplaced = true;
            }
        }

        int storedAccessControl = prefs.getInt(SecureCredentialPreferences.accessControlKey(storageKey), 0);
        int effectiveAccessControl = accessControl > 0 ? accessControl : storedAccessControl;
        boolean invalidatedByEnrollment = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && effectiveAccessControl == 1;
        try {
            generateKeyPair(activeAlias, invalidatedByEnrollment);
        } catch (ProviderException e) {
            if (invalidatedByEnrollment) {
                try {
                    generateKeyPair(activeAlias, false);
                } catch (ProviderException retryError) {
                    throw new GeneralSecurityException("Keystore key generation failed", retryError);
                }
            } else {
                throw new GeneralSecurityException("Keystore key generation failed", e);
            }
        }
        return new KeyPairCreation(requirePrivateKeyEntry(ks, activeAlias), keyReplaced, retireAliasAfterCommit, null, activeAlias, false);
    }

    private static KeyStore.PrivateKeyEntry getExistingPrivateKeyEntry(Context context, String storageKey)
        throws GeneralSecurityException, IOException {
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        String alias = resolveAsymmetricAlias(context, storageKey);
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

    private static void deleteUncommittedStagedAliasIfNeeded(KeyPairCreation creation) {
        if (!creation.uncommittedStagedAliasCreated) {
            return;
        }
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);
            String alias = creation.aliasUsedForEncryption;
            if (alias != null && ks.containsAlias(alias)) {
                ks.deleteEntry(alias);
            }
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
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
            .setKeySize(RSA_KEY_SIZE_BITS)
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

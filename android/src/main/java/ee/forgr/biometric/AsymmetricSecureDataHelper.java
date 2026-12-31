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
import org.json.JSONObject;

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
    static final String KEYSTORE_PERSIST_BUNDLE_PREFS = "NativeBiometricKeystorePersistBundles";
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

    static boolean isAsymmetricFormat(SharedPreferences prefs, String storageKey) {
        return (
            prefs.getInt(SecureCredentialPreferences.formatKey(storageKey), FORMAT_SYMMETRIC) == FORMAT_ASYMMETRIC &&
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
            return hasAsymmetricPayloadLayout(Base64.decode(encodedData, Base64.DEFAULT));
        } catch (IllegalArgumentException e) {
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

    static SharedPreferences persistBundlePrefs(Context context) {
        return context.getSharedPreferences(KEYSTORE_PERSIST_BUNDLE_PREFS, Context.MODE_PRIVATE);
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

    static String readPersistedAsymmetricActiveAliasOverride(Context context, String storageKey) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        String override = metadata.getString(asymmetricActiveAliasPrefsKey(storageKey), null);
        if (isAsymmetricKeystoreAliasPreferenceValue(override)) {
            return override;
        }
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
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

    static String readAsymmetricActiveAliasOverride(Context context, String storageKey) {
        AsymmetricPersistBundle bundle = readAsymmetricPersistBundle(context, storageKey);
        if (bundle != null && isAsymmetricKeystoreAliasPreferenceValue(bundle.alias)) {
            return bundle.alias;
        }
        return readPersistedAsymmetricActiveAliasOverride(context, storageKey);
    }

    static void removeAsymmetricActiveAliasOverrides(Context context, String storageKey) {
        keystoreAliasMetadataPrefs(context).edit().remove(asymmetricActiveAliasPrefsKey(storageKey)).apply();
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        SharedPreferences.Editor editor = prefs.edit();
        String mainPrefsAlias = prefs.getString(legacyMainPrefsAsymmetricAliasKey(storageKey), null);
        if (isAsymmetricKeystoreAliasPreferenceValue(mainPrefsAlias)) {
            editor.remove(legacyMainPrefsAsymmetricAliasKey(storageKey));
        }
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
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        return (
            isAsymmetricKeystoreAliasPreferenceValue(prefs.getString(legacyMainPrefsAsymmetricAliasKey(storageKey), null)) ||
            isAsymmetricKeystoreAliasPreferenceValue(prefs.getString(legacyAsymmetricActiveAliasPrefsKey(storageKey), null))
        );
    }

    private static final String LEGACY_CREDENTIAL_PERSIST_BUNDLE_METADATA_PREFIX = "credential_persist_record_";
    private static final String LEGACY_ASYMMETRIC_PERSIST_BUNDLE_METADATA_PREFIX = "asymmetric_persist_record_";

    static final class CredentialPersistBundle {

        final String ciphertext;
        final String alias;
        final int validity;
        final int authScheme;
        final int accessControl;

        CredentialPersistBundle(String ciphertext, String alias, int validity, int authScheme, int accessControl) {
            this.ciphertext = ciphertext;
            this.alias = alias;
            this.validity = validity;
            this.authScheme = authScheme;
            this.accessControl = accessControl;
        }
    }

    static final class AsymmetricPersistBundle {

        final String ciphertext;
        final String alias;
        final int accessControl;

        AsymmetricPersistBundle(String ciphertext, String alias, int accessControl) {
            this.ciphertext = ciphertext;
            this.alias = alias;
            this.accessControl = accessControl;
        }
    }

    private static String credentialPersistBundleKey(String server) {
        return "credential:" + server;
    }

    private static String asymmetricPersistBundleKey(String storageKey) {
        return "asymmetric:" + storageKey;
    }

    private static String legacyCredentialPersistBundleMetadataKey(String server) {
        return LEGACY_CREDENTIAL_PERSIST_BUNDLE_METADATA_PREFIX + server;
    }

    private static String legacyAsymmetricPersistBundleMetadataKey(String storageKey) {
        return LEGACY_ASYMMETRIC_PERSIST_BUNDLE_METADATA_PREFIX + storageKey;
    }

    private static String readCredentialPersistBundleRawFromStores(Context context, String server) {
        String raw = persistBundlePrefs(context).getString(credentialPersistBundleKey(server), null);
        if (raw != null) {
            return raw;
        }
        String legacyRaw = keystoreAliasMetadataPrefs(context).getString(legacyCredentialPersistBundleMetadataKey(server), null);
        return isCredentialPersistBundleJson(legacyRaw) ? legacyRaw : null;
    }

    private static String readAsymmetricPersistBundleRawFromStores(Context context, String storageKey) {
        String raw = persistBundlePrefs(context).getString(asymmetricPersistBundleKey(storageKey), null);
        if (raw != null) {
            return raw;
        }
        String legacyRaw = keystoreAliasMetadataPrefs(context).getString(legacyAsymmetricPersistBundleMetadataKey(storageKey), null);
        return isAsymmetricPersistBundleJson(legacyRaw) ? legacyRaw : null;
    }

    private static boolean isCredentialPersistBundleJson(String raw) {
        if (raw == null) {
            return false;
        }
        try {
            JSONObject json = new JSONObject(raw);
            return json.has("ciphertext") && json.has("alias") && json.has("validity") && json.has("authScheme");
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean isAsymmetricPersistBundleJson(String raw) {
        if (raw == null) {
            return false;
        }
        try {
            JSONObject json = new JSONObject(raw);
            return json.has("ciphertext") && json.has("alias");
        } catch (Exception ignored) {
            return false;
        }
    }

    private static void removeLegacyCredentialPersistBundleMetadata(Context context, String server) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        String legacyKey = legacyCredentialPersistBundleMetadataKey(server);
        if (isCredentialPersistBundleJson(metadata.getString(legacyKey, null))) {
            metadata.edit().remove(legacyKey).apply();
        }
    }

    private static void removeLegacyAsymmetricPersistBundleMetadata(Context context, String storageKey) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        String legacyKey = legacyAsymmetricPersistBundleMetadataKey(storageKey);
        if (isAsymmetricPersistBundleJson(metadata.getString(legacyKey, null))) {
            metadata.edit().remove(legacyKey).apply();
        }
    }

    /**
     * Moves a credential bundle out of the legacy metadata store, so that it can be replaced together with the
     * asymmetric bundle in one commit. The stored value stays readable whether or not this succeeds.
     */
    static boolean migrateLegacyCredentialPersistBundle(Context context, String storageKey) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        SharedPreferences.Editor editor = metadata.edit();
        String legacyKey = legacyCredentialPersistBundleMetadataKey(storageKey);
        String legacyRaw = metadata.getString(legacyKey, null);
        if (isCredentialPersistBundleJson(legacyRaw)) {
            SharedPreferences bundles = persistBundlePrefs(context);
            String bundleKey = credentialPersistBundleKey(storageKey);
            if (!bundles.contains(bundleKey) && !bundles.edit().putString(bundleKey, legacyRaw).commit()) {
                return false;
            }
            editor.remove(legacyKey);
        }
        return editor.commit();
    }

    static CredentialPersistBundle readCredentialPersistBundle(Context context, String server) {
        String raw = readCredentialPersistBundleRawFromStores(context, server);
        if (raw == null) {
            return null;
        }
        try {
            JSONObject json = new JSONObject(raw);
            return new CredentialPersistBundle(
                json.getString("ciphertext"),
                json.getString("alias"),
                json.getInt("validity"),
                json.getInt("authScheme"),
                json.optInt("accessControl", 0)
            );
        } catch (Exception ignored) {
            return null;
        }
    }

    static AsymmetricPersistBundle readAsymmetricPersistBundle(Context context, String storageKey) {
        String raw = readAsymmetricPersistBundleRawFromStores(context, storageKey);
        if (raw == null) {
            return null;
        }
        try {
            JSONObject json = new JSONObject(raw);
            return new AsymmetricPersistBundle(json.getString("ciphertext"), json.getString("alias"), json.optInt("accessControl", 0));
        } catch (Exception ignored) {
            return null;
        }
    }

    static boolean clearCredentialPersistBundle(Context context, String server) {
        removeLegacyCredentialPersistBundleMetadata(context, server);
        return persistBundlePrefs(context).edit().remove(credentialPersistBundleKey(server)).commit();
    }

    static boolean clearAsymmetricPersistBundle(Context context, String storageKey) {
        removeLegacyAsymmetricPersistBundleMetadata(context, storageKey);
        return persistBundlePrefs(context).edit().remove(asymmetricPersistBundleKey(storageKey)).commit();
    }

    static boolean hasCredentialPersistBundle(Context context, String server) {
        return (
            persistBundlePrefs(context).contains(credentialPersistBundleKey(server)) ||
            keystoreAliasMetadataPrefs(context).contains(legacyCredentialPersistBundleMetadataKey(server))
        );
    }

    static boolean hasAsymmetricPersistBundle(Context context, String storageKey) {
        return (
            persistBundlePrefs(context).contains(asymmetricPersistBundleKey(storageKey)) ||
            keystoreAliasMetadataPrefs(context).contains(legacyAsymmetricPersistBundleMetadataKey(storageKey))
        );
    }

    static String readCredentialPersistBundleRaw(Context context, String server) {
        return readCredentialPersistBundleRawFromStores(context, server);
    }

    static String readAsymmetricPersistBundleRaw(Context context, String storageKey) {
        return readAsymmetricPersistBundleRawFromStores(context, storageKey);
    }

    static boolean restoreCredentialPersistBundleRecord(Context context, String server, String snapRaw, boolean snapHad) {
        SharedPreferences.Editor editor = persistBundlePrefs(context).edit();
        if (snapHad && snapRaw != null) {
            editor.putString(credentialPersistBundleKey(server), snapRaw);
        } else {
            editor.remove(credentialPersistBundleKey(server));
        }
        boolean restored = editor.commit();
        if (restored) {
            removeLegacyCredentialPersistBundleMetadata(context, server);
        }
        return restored;
    }

    static boolean restoreAsymmetricPersistBundleRecord(Context context, String storageKey, String snapRaw, boolean snapHad) {
        SharedPreferences.Editor editor = persistBundlePrefs(context).edit();
        if (snapHad && snapRaw != null) {
            editor.putString(asymmetricPersistBundleKey(storageKey), snapRaw);
        } else {
            editor.remove(asymmetricPersistBundleKey(storageKey));
        }
        boolean restored = editor.commit();
        if (restored) {
            removeLegacyAsymmetricPersistBundleMetadata(context, storageKey);
        }
        return restored;
    }

    static int readEffectiveCredentialValidity(Context context, String server) {
        CredentialPersistBundle bundle = readCredentialPersistBundle(context, server);
        if (bundle != null) {
            return bundle.validity;
        }
        if (readAsymmetricPersistBundle(context, server) != null) {
            return 0;
        }
        return SecureCredentialPreferences.open(context).getInt(SecureCredentialPreferences.validityKey(server), 0);
    }

    static int readEffectiveCredentialAccessControl(Context context, String server) {
        CredentialPersistBundle bundle = readCredentialPersistBundle(context, server);
        if (bundle != null) {
            return bundle.accessControl;
        }
        return SecureCredentialPreferences.open(context).getInt(SecureCredentialPreferences.accessControlKey(server), 0);
    }

    static int readEffectiveAsymmetricAccessControl(Context context, String storageKey) {
        AsymmetricPersistBundle bundle = readAsymmetricPersistBundle(context, storageKey);
        if (bundle != null) {
            return bundle.accessControl;
        }
        return SecureCredentialPreferences.open(context).getInt(SecureCredentialPreferences.accessControlKey(storageKey), 0);
    }

    static boolean commitCredentialPersistBundle(Context context, String server, CredentialPersistBundle bundle) {
        try {
            JSONObject json = new JSONObject();
            json.put("ciphertext", bundle.ciphertext);
            json.put("alias", bundle.alias);
            json.put("validity", bundle.validity);
            json.put("authScheme", bundle.authScheme);
            if (bundle.accessControl > 0) {
                json.put("accessControl", bundle.accessControl);
            }
            boolean committed = persistBundlePrefs(context).edit().putString(credentialPersistBundleKey(server), json.toString()).commit();
            if (committed) {
                removeLegacyCredentialPersistBundleMetadata(context, server);
            }
            return committed;
        } catch (Exception ignored) {
            return false;
        }
    }

    /** Stores the asymmetric bundle and drops the credential bundle it supersedes in the same commit. */
    static boolean commitAsymmetricPersistBundle(Context context, String storageKey, AsymmetricPersistBundle bundle) {
        try {
            JSONObject json = new JSONObject();
            json.put("ciphertext", bundle.ciphertext);
            json.put("alias", bundle.alias);
            json.put("accessControl", bundle.accessControl);
            boolean committed = persistBundlePrefs(context)
                .edit()
                .putString(asymmetricPersistBundleKey(storageKey), json.toString())
                .remove(credentialPersistBundleKey(storageKey))
                .commit();
            if (committed) {
                removeLegacyAsymmetricPersistBundleMetadata(context, storageKey);
            }
            return committed;
        } catch (Exception ignored) {
            return false;
        }
    }

    static boolean promoteCredentialPersistBundle(Context context, String server) {
        CredentialPersistBundle bundle = readCredentialPersistBundle(context, server);
        if (bundle == null) {
            return true;
        }
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_" + server, bundle.ciphertext);
        editor.remove(SecureCredentialPreferences.formatKey(server));
        editor.putInt(SecureCredentialPreferences.validityKey(server), bundle.validity);
        editor.putInt(SecureCredentialPreferences.authSchemeKey(server), bundle.authScheme);
        if (bundle.accessControl > 0) {
            editor.putInt(SecureCredentialPreferences.accessControlKey(server), bundle.accessControl);
        }
        if (!editor.commit()) {
            return false;
        }
        if (!metadata.edit().putString(credentialActiveAliasPrefsKey(server), bundle.alias).commit()) {
            return false;
        }
        clearCredentialPersistBundle(context, server);
        return true;
    }

    static boolean promoteAsymmetricPersistBundle(Context context, String storageKey) {
        AsymmetricPersistBundle bundle = readAsymmetricPersistBundle(context, storageKey);
        if (bundle == null) {
            return true;
        }
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_" + storageKey, bundle.ciphertext);
        editor.putInt(SecureCredentialPreferences.formatKey(storageKey), FORMAT_ASYMMETRIC);
        editor.putInt(SecureCredentialPreferences.accessControlKey(storageKey), bundle.accessControl);
        editor.putInt(SecureCredentialPreferences.validityKey(storageKey), 0);
        if (!editor.commit()) {
            return false;
        }
        if (!metadata.edit().putString(asymmetricActiveAliasPrefsKey(storageKey), bundle.alias).commit()) {
            return false;
        }
        clearAsymmetricPersistBundle(context, storageKey);
        return true;
    }

    static String readProtectedCredentialCiphertext(Context context, String server) {
        CredentialPersistBundle bundle = readCredentialPersistBundle(context, server);
        if (bundle != null) {
            return bundle.ciphertext;
        }
        return SecureCredentialPreferences.open(context).getString("secure_" + server, null);
    }

    static String readCredentialActiveAliasOverride(Context context, String server) {
        CredentialPersistBundle bundle = readCredentialPersistBundle(context, server);
        if (bundle != null && isCredentialKeystoreAliasPreferenceValue(bundle.alias)) {
            return bundle.alias;
        }
        return readPersistedCredentialActiveAliasOverride(context, server);
    }

    static String readPersistedCredentialActiveAliasOverride(Context context, String server) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        String override = metadata.getString(credentialActiveAliasPrefsKey(server), null);
        if (isCredentialKeystoreAliasPreferenceValue(override)) {
            return override;
        }
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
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
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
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
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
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

    static String readProtectedAsymmetricCiphertext(Context context, String storageKey) {
        AsymmetricPersistBundle bundle = readAsymmetricPersistBundle(context, storageKey);
        if (bundle != null) {
            return bundle.ciphertext;
        }
        return readProtectedCredentialCiphertext(context, storageKey);
    }

    static void rollbackCredentialAliasMetadata(
        Context context,
        String server,
        String snapAlias,
        boolean snapHadAlias,
        String previousAlias,
        String secureKeyPrefix
    ) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        SharedPreferences.Editor editor = metadata.edit();
        if (snapHadAlias && snapAlias != null) {
            editor.putString(credentialActiveAliasPrefsKey(server), snapAlias);
        } else if (!previousAlias.equals(secureKeyPrefix + server)) {
            editor.putString(credentialActiveAliasPrefsKey(server), previousAlias);
        } else {
            editor.remove(credentialActiveAliasPrefsKey(server));
        }
        editor.commit();
    }

    static void rollbackAsymmetricCiphertextSnapshot(
        Context context,
        String storageKey,
        String snapCiphertext,
        int snapFormat,
        boolean snapHadFormat,
        int snapAccessControl,
        boolean snapHadAccessControl,
        int snapValidity,
        boolean snapHadValidity
    ) {
        SharedPreferences prefs = SecureCredentialPreferences.open(context);
        SharedPreferences.Editor rollback = prefs.edit();
        if (snapCiphertext != null) {
            rollback.putString("secure_" + storageKey, snapCiphertext);
        } else {
            rollback.remove("secure_" + storageKey);
        }
        if (snapHadFormat) {
            rollback.putInt(SecureCredentialPreferences.formatKey(storageKey), snapFormat);
        } else {
            rollback.remove(SecureCredentialPreferences.formatKey(storageKey));
        }
        if (snapHadAccessControl) {
            rollback.putInt(SecureCredentialPreferences.accessControlKey(storageKey), snapAccessControl);
        } else {
            rollback.remove(SecureCredentialPreferences.accessControlKey(storageKey));
        }
        if (snapHadValidity) {
            rollback.putInt(SecureCredentialPreferences.validityKey(storageKey), snapValidity);
        } else {
            rollback.remove(SecureCredentialPreferences.validityKey(storageKey));
        }
        rollback.commit();
    }

    static void rollbackAsymmetricAliasMetadata(
        Context context,
        String storageKey,
        String snapAlias,
        boolean snapHadAlias,
        String previousAlias
    ) {
        SharedPreferences metadata = keystoreAliasMetadataPrefs(context);
        SharedPreferences.Editor editor = metadata.edit();
        if (snapHadAlias && snapAlias != null) {
            editor.putString(asymmetricActiveAliasPrefsKey(storageKey), snapAlias);
        } else if (!previousAlias.equals(asymmetricAlias(storageKey))) {
            editor.putString(asymmetricActiveAliasPrefsKey(storageKey), previousAlias);
        } else {
            editor.remove(asymmetricActiveAliasPrefsKey(storageKey));
        }
        editor.commit();
    }

    static String resolveActiveAsymmetricAlias(Context context, String storageKey) throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
        ks.load(null);
        String override = readAsymmetricActiveAliasOverride(context, storageKey);
        if (override != null && ks.containsAlias(override)) {
            return override;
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
            // An interrupted rotation's bundle hides the previously active alias.
            String persistedAlias = readPersistedAsymmetricActiveAliasOverride(context, storageKey);
            if (persistedAlias != null && !persistedAlias.equals(active)) {
                ks.deleteEntry(persistedAlias);
            }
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

        int storedAccessControl = readEffectiveAsymmetricAccessControl(context, storageKey);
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

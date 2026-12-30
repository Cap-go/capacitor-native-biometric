package ee.forgr.biometric;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.Map;

final class SecureCredentialPreferences {

    private static final String PREFERENCES_NAME = "NativeBiometricSharedPreferences";
    private static final String MIGRATED = "secureMetadata:migrated";
    private static final String FORMAT_NORMALIZED = "secureMetadata:formatNormalized";
    private static final String SECURE_PREFIX = "secure_";
    private static final String METADATA_PREFIX = "secureMetadata:";
    private static final String METADATA_SUFFIX = ":value";
    private static final String VALIDITY_SUFFIX = "_validity";
    private static final String AUTH_SCHEME_SUFFIX = "_auth_scheme";
    private static final String ACCESS_CONTROL_SUFFIX = "_access_control";
    private static final String FORMAT_SUFFIX = "_format";
    private static final String MIGRATED_FORMAT_PREFIX = METADATA_PREFIX + SECURE_PREFIX;
    private static final String MIGRATED_FORMAT_SUFFIX = FORMAT_SUFFIX + METADATA_SUFFIX;

    private SecureCredentialPreferences() {}

    static synchronized SharedPreferences open(Context context) {
        SharedPreferences preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE);
        boolean migrated = preferences.getBoolean(MIGRATED, false);
        boolean formatNormalized = preferences.getBoolean(FORMAT_NORMALIZED, false);
        if (!migrated) {
            Map<String, ?> all = preferences.getAll();
            SharedPreferences.Editor editor = preferences.edit();
            for (Map.Entry<String, ?> entry : all.entrySet()) {
                String key = entry.getKey();
                // A legacy metadata key can also contain another alias's ciphertext.
                if (entry.getValue() instanceof Integer && isLegacyMetadata(key)) {
                    int value = (Integer) entry.getValue();
                    String formatAlias = legacyFormatAlias(key);
                    if (
                        formatAlias == null ||
                        !isStaleAsymmetricFormat(
                            value,
                            all.get(SECURE_PREFIX + formatAlias + VALIDITY_SUFFIX),
                            all.get(SECURE_PREFIX + formatAlias)
                        )
                    ) {
                        editor.putInt(metadataKey(key), value);
                    }
                    editor.remove(key);
                }
            }
            editor.putBoolean(MIGRATED, true).putBoolean(FORMAT_NORMALIZED, true).apply();
        } else if (!formatNormalized) {
            Map<String, ?> all = preferences.getAll();
            SharedPreferences.Editor editor = preferences.edit();
            for (Map.Entry<String, ?> entry : all.entrySet()) {
                String key = entry.getKey();
                String formatAlias = migratedFormatAlias(key);
                if (
                    formatAlias != null &&
                    entry.getValue() instanceof Integer &&
                    isStaleAsymmetricFormat(
                        (Integer) entry.getValue(),
                        all.get(validityKey(formatAlias)),
                        all.get(SECURE_PREFIX + formatAlias)
                    )
                ) {
                    editor.remove(key);
                }
            }
            editor.putBoolean(FORMAT_NORMALIZED, true).apply();
        }
        return preferences;
    }

    private static boolean isLegacyMetadata(String key) {
        return (
            legacyAliasForSuffix(key, VALIDITY_SUFFIX) != null ||
            legacyAliasForSuffix(key, AUTH_SCHEME_SUFFIX) != null ||
            legacyAliasForSuffix(key, ACCESS_CONTROL_SUFFIX) != null ||
            legacyAliasForSuffix(key, FORMAT_SUFFIX) != null
        );
    }

    private static String legacyFormatAlias(String key) {
        return legacyAliasForSuffix(key, FORMAT_SUFFIX);
    }

    private static String legacyAliasForSuffix(String key, String suffix) {
        if (key.startsWith(SECURE_PREFIX) && key.endsWith(suffix) && key.length() >= SECURE_PREFIX.length() + suffix.length()) {
            return key.substring(SECURE_PREFIX.length(), key.length() - suffix.length());
        }
        return null;
    }

    private static String migratedFormatAlias(String key) {
        if (
            key.startsWith(MIGRATED_FORMAT_PREFIX) &&
            key.endsWith(MIGRATED_FORMAT_SUFFIX) &&
            key.length() >= MIGRATED_FORMAT_PREFIX.length() + MIGRATED_FORMAT_SUFFIX.length()
        ) {
            return key.substring(MIGRATED_FORMAT_PREFIX.length(), key.length() - MIGRATED_FORMAT_SUFFIX.length());
        }
        return null;
    }

    private static boolean isStaleAsymmetricFormat(int formatValue, Object validityValue, Object payloadValue) {
        if (formatValue != AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC) {
            return false;
        }
        if (validityValue instanceof Integer && (Integer) validityValue > 0) {
            return true;
        }
        if (payloadValue instanceof String) {
            return !AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout((String) payloadValue);
        }
        return false;
    }

    private static String metadataKey(String legacyKey) {
        // Protected payloads start with secure_, data starts with data_, and legacy
        // usernames and passwords have fixed suffixes. This key cannot match any of them.
        return METADATA_PREFIX + legacyKey + METADATA_SUFFIX;
    }

    static void removeMetadata(SharedPreferences.Editor editor, String alias) {
        editor.remove(validityKey(alias));
        editor.remove(authSchemeKey(alias));
        editor.remove(accessControlKey(alias));
        editor.remove(formatKey(alias));
    }

    static String validityKey(String alias) {
        return metadataKey(SECURE_PREFIX + alias + VALIDITY_SUFFIX);
    }

    static String authSchemeKey(String alias) {
        return metadataKey(SECURE_PREFIX + alias + AUTH_SCHEME_SUFFIX);
    }

    static String accessControlKey(String alias) {
        return metadataKey(SECURE_PREFIX + alias + ACCESS_CONTROL_SUFFIX);
    }

    static String formatKey(String alias) {
        return metadataKey(SECURE_PREFIX + alias + FORMAT_SUFFIX);
    }
}

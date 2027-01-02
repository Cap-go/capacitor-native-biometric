package ee.forgr.biometric;

import android.content.SharedPreferences;
import java.security.GeneralSecurityException;

/** Type-safe reads of protected-credential preference keys that can collide with metadata suffix names. */
final class ProtectedCredentialPreferences {

    static final String STORED_EMBEDDED_ALIAS_PREFIX = "nb_cred_alias:";

    private ProtectedCredentialPreferences() {}

    static final class StoredCredentialPayload {

        final String keyAlias;
        final String base64Ciphertext;

        StoredCredentialPayload(String keyAlias, String base64Ciphertext) {
            this.keyAlias = keyAlias;
            this.base64Ciphertext = base64Ciphertext;
        }
    }

    static StoredCredentialPayload parseStoredCredentialPayload(String server, String storedPayload) throws GeneralSecurityException {
        if (storedPayload == null) {
            return new StoredCredentialPayload(CredentialKeyRegeneration.canonicalAlias(server), null);
        }
        if (storedPayload.startsWith(STORED_EMBEDDED_ALIAS_PREFIX)) {
            int aliasEnd = storedPayload.lastIndexOf(':');
            if (aliasEnd <= STORED_EMBEDDED_ALIAS_PREFIX.length()) {
                throw new GeneralSecurityException("Invalid embedded credential key alias payload");
            }
            String alias = storedPayload.substring(STORED_EMBEDDED_ALIAS_PREFIX.length(), aliasEnd);
            String base64Ciphertext = storedPayload.substring(aliasEnd + 1);
            return new StoredCredentialPayload(alias, base64Ciphertext);
        }
        return new StoredCredentialPayload(CredentialKeyRegeneration.canonicalAlias(server), storedPayload);
    }

    static String formatStoredCredentialPayload(String server, String activeAlias, String base64Ciphertext) {
        if (activeAlias.equals(CredentialKeyRegeneration.canonicalAlias(server))) {
            return base64Ciphertext;
        }
        return STORED_EMBEDDED_ALIAS_PREFIX + activeAlias + ":" + base64Ciphertext;
    }

    static String resolveCredentialKeyAlias(SharedPreferences prefs, String server) throws GeneralSecurityException {
        return parseStoredCredentialPayload(server, readStoredPayload(prefs, server)).keyAlias;
    }

    static String readStoredPayload(SharedPreferences prefs, String server) throws GeneralSecurityException {
        return readOptionalString(prefs, "secure_" + server);
    }

    static String readCiphertext(SharedPreferences prefs, String server) throws GeneralSecurityException {
        return parseStoredCredentialPayload(server, readStoredPayload(prefs, server)).base64Ciphertext;
    }

    static int readMetadataInt(SharedPreferences prefs, String key, int defaultValue) throws GeneralSecurityException {
        Object raw = prefs.getAll().get(key);
        if (raw == null) {
            return defaultValue;
        }
        if (raw instanceof Integer) {
            return (Integer) raw;
        }
        throw new GeneralSecurityException("Stored value has unexpected type for " + key);
    }

    private static String readOptionalString(SharedPreferences prefs, String key) throws GeneralSecurityException {
        Object raw = prefs.getAll().get(key);
        if (raw == null) {
            return null;
        }
        if (raw instanceof String) {
            return (String) raw;
        }
        throw new GeneralSecurityException("Stored value has unexpected type for " + key);
    }
}

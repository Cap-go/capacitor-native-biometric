package ee.forgr.biometric;

import android.content.SharedPreferences;
import java.security.GeneralSecurityException;

/** Type-safe reads of protected-credential preference keys that can collide with metadata suffix names. */
final class ProtectedCredentialPreferences {

    private ProtectedCredentialPreferences() {}

    static String readCiphertext(SharedPreferences prefs, String server) throws GeneralSecurityException {
        return readOptionalString(prefs, "secure_" + server);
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

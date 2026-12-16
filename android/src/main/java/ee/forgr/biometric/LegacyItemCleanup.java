package ee.forgr.biometric;

import android.content.SharedPreferences;

/**
 * Keeps a single copy of each stored secret. Once a value lives in the biometric-protected
 * entry (`secure_<key>`), the plain entry written by `setCredentials` / `setData` without
 * access control is removed.
 */
final class LegacyItemCleanup {

    private static final String DATA_KEY_PREFIX = "data_";

    private LegacyItemCleanup() {}

    static String credentialUsernameKey(String server) {
        return server + "-username";
    }

    static String credentialPasswordKey(String server) {
        return server + "-password";
    }

    /** Queues removal of the plain credential entries on an editor that also writes the protected entry. */
    static void removeCredentials(SharedPreferences.Editor editor, String server) {
        if (isCredentialServerAmbiguous(server)) {
            return;
        }
        editor.remove(credentialUsernameKey(server));
        editor.remove(credentialPasswordKey(server));
    }

    /** Queues removal of the plain data entry on an editor that also writes the protected entry. */
    static void removeData(SharedPreferences.Editor editor, String storageKey) {
        editor.remove(storageKey);
    }

    /** Queues removal of the protected entries for a key on an editor that also writes the plain entry. */
    static void removeProtected(SharedPreferences.Editor editor, String key) {
        editor.remove("secure_" + key);
        editor.remove("secure_" + key + "_validity");
        editor.remove("secure_" + key + "_auth_scheme");
        editor.remove("secure_" + key + "_access_control");
        editor.remove(AsymmetricSecureDataHelper.secureFormatKey(key));
    }

    /** Data entries are stored under `data_<key>`, so credential servers with that prefix are ambiguous and left alone. */
    static boolean isCredentialServerAmbiguous(String server) {
        return server.startsWith(DATA_KEY_PREFIX);
    }

    static boolean hasProtected(SharedPreferences prefs, String key) {
        return prefs.getAll().get("secure_" + key) instanceof String;
    }

    /**
     * If a protected copy exists, drops the plain credential entries.
     *
     * @return true when a protected copy exists (the plain read must then fail)
     */
    static boolean dropCredentialsIfProtected(SharedPreferences prefs, String server) {
        if (isCredentialServerAmbiguous(server) || !hasProtected(prefs, server)) {
            return false;
        }
        SharedPreferences.Editor editor = prefs.edit();
        removeCredentials(editor, server);
        editor.apply();
        return true;
    }

    /**
     * If a protected copy exists, drops the plain data entry.
     *
     * @return true when a protected copy exists (the plain read must then fail)
     */
    static boolean dropDataIfProtected(SharedPreferences prefs, String storageKey) {
        if (!hasProtected(prefs, storageKey)) {
            return false;
        }
        SharedPreferences.Editor editor = prefs.edit();
        removeData(editor, storageKey);
        editor.apply();
        return true;
    }
}

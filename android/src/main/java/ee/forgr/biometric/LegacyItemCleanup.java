package ee.forgr.biometric;

import android.content.SharedPreferences;

/**
 * Keeps a single copy of each stored secret. Once a value lives in the biometric-protected
 * entry (`secure_<key>`), the plain entry written by `setCredentials` / `setData` without
 * access control is removed.
 */
final class LegacyItemCleanup {

    private LegacyItemCleanup() {}

    static String credentialUsernameKey(String server) {
        return server + "-username";
    }

    static String credentialPasswordKey(String server) {
        return server + "-password";
    }

    /** Queues removal of the plain credential entries on an editor that also writes the protected entry. */
    static void removeCredentials(SharedPreferences.Editor editor, String server) {
        editor.remove(credentialUsernameKey(server));
        editor.remove(credentialPasswordKey(server));
    }

    /** Queues removal of the plain data entry on an editor that also writes the protected entry. */
    static void removeData(SharedPreferences.Editor editor, String storageKey) {
        editor.remove(storageKey);
    }

    static boolean hasProtected(SharedPreferences prefs, String key) {
        return prefs.getString("secure_" + key, null) != null;
    }

    /**
     * If a protected copy exists, drops the plain credential entries.
     *
     * @return true when a protected copy exists (the plain read must then fail)
     */
    static boolean dropCredentialsIfProtected(SharedPreferences prefs, String server) {
        if (!hasProtected(prefs, server)) {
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

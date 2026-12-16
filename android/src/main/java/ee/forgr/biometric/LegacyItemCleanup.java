package ee.forgr.biometric;

import android.content.SharedPreferences;

/**
 * Keeps a single copy of each stored secret. Once a value lives in the biometric-protected
 * entry (`secure_<key>`), the plain entry written by `setCredentials` / `setData` without
 * access control is removed, and a later plain write replaces the protected entry.
 *
 * Credential entries (`<server>-username`, `<server>-password`) and data entries (`data_<key>`)
 * share one preferences file, so some names can belong to either kind. Cleanup leaves such
 * ambiguous names alone instead of guessing.
 */
final class LegacyItemCleanup {

    private static final String DATA_KEY_PREFIX = "data_";
    private static final String SECURE_PREFIX = "secure_";
    private static final String USERNAME_SUFFIX = "-username";
    private static final String PASSWORD_SUFFIX = "-password";
    private static final String OWNER_SUFFIX = "_owner";
    private static final String[] PROTECTED_METADATA_SUFFIXES = { "_validity", "_auth_scheme", "_access_control", "_format", OWNER_SUFFIX };

    /** Owner recorded next to each protected entry, because credentials and data share the `secure_` names. */
    static final int OWNER_CREDENTIALS = 1;
    static final int OWNER_DATA = 2;

    private LegacyItemCleanup() {}

    static String credentialUsernameKey(String server) {
        return server + USERNAME_SUFFIX;
    }

    static String credentialPasswordKey(String server) {
        return server + PASSWORD_SUFFIX;
    }

    /**
     * Credential servers starting with `data_` can collide with data entries, and servers starting with
     * `secure_` can collide with protected entries, so they are left alone.
     */
    static boolean isCredentialServerAmbiguous(String server) {
        return server.startsWith(DATA_KEY_PREFIX) || server.startsWith(SECURE_PREFIX);
    }

    /** True when `name` ends in `-username` or `-password` and the matching sibling entry exists. */
    static boolean hasCredentialSibling(SharedPreferences prefs, String name) {
        if (name.endsWith(USERNAME_SUFFIX)) {
            return prefs.contains(credentialPasswordKey(name.substring(0, name.length() - USERNAME_SUFFIX.length())));
        }
        if (name.endsWith(PASSWORD_SUFFIX)) {
            return prefs.contains(credentialUsernameKey(name.substring(0, name.length() - PASSWORD_SUFFIX.length())));
        }
        return false;
    }

    /**
     * A data entry such as `data_accounts-username` is also the username entry of credential server
     * `data_accounts` when its `-password` sibling exists. In that case the entry is left alone.
     */
    static boolean isDataKeyAmbiguous(SharedPreferences prefs, String storageKey) {
        return hasCredentialSibling(prefs, storageKey);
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
    static void removeData(SharedPreferences prefs, SharedPreferences.Editor editor, String storageKey) {
        if (isDataKeyAmbiguous(prefs, storageKey)) {
            return;
        }
        editor.remove(storageKey);
    }

    /**
     * Queues removal of the protected entry for a key on an editor that also writes the plain entry.
     * The payload is a string and its metadata entries are numbers, so a string stored under a
     * metadata-like name (another key's payload, such as `secure_<key>_validity`) is kept.
     */
    static void removeProtected(SharedPreferences prefs, SharedPreferences.Editor editor, String key, int owner) {
        if (!hasProtected(prefs, key, owner)) {
            return;
        }
        java.util.Map<String, ?> all = prefs.getAll();
        editor.remove("secure_" + key);
        for (String suffix : PROTECTED_METADATA_SUFFIXES) {
            String name = "secure_" + key + suffix;
            Object value = all.get(name);
            if (value != null && !(value instanceof String)) {
                editor.remove(name);
            }
        }
    }

    /**
     * True when `secure_<key>` holds a protected payload. A string there that is one half of a plain
     * credential pair (for example `secure_example.com-username` of server `secure_example.com`) is not counted.
     */
    static boolean hasProtected(SharedPreferences prefs, String key, int owner) {
        String name = SECURE_PREFIX + key;
        java.util.Map<String, ?> all = prefs.getAll();
        if (!(all.get(name) instanceof String) || hasCredentialSibling(prefs, name)) {
            return false;
        }
        Object recorded = all.get(name + OWNER_SUFFIX);
        // Entries written before the owner was recorded belong to whoever reads them.
        return !(recorded instanceof Integer) || (Integer) recorded == owner;
    }

    /** Queues the owner marker on an editor that writes the protected entry. */
    static void markOwner(SharedPreferences.Editor editor, String key, int owner) {
        editor.putInt(SECURE_PREFIX + key + OWNER_SUFFIX, owner);
    }

    /** Queues removal of the owner marker, for delete paths. */
    static void removeOwner(SharedPreferences.Editor editor, String key) {
        editor.remove(SECURE_PREFIX + key + OWNER_SUFFIX);
    }

    /**
     * If a protected copy exists, drops the plain credential entries.
     *
     * @return true when a protected copy exists (the plain read must then fail)
     */
    static boolean dropCredentialsIfProtected(SharedPreferences prefs, String server) {
        if (isCredentialServerAmbiguous(server) || !hasProtected(prefs, server, OWNER_CREDENTIALS)) {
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
        if (isDataKeyAmbiguous(prefs, storageKey) || !hasProtected(prefs, storageKey, OWNER_DATA)) {
            return false;
        }
        SharedPreferences.Editor editor = prefs.edit();
        removeData(prefs, editor, storageKey);
        editor.apply();
        return true;
    }
}

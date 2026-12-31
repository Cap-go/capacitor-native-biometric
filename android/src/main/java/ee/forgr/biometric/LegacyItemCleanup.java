package ee.forgr.biometric;

import android.content.SharedPreferences;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;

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
    /**
     * Owner markers live under their own names, `owner_<key>_marker`. No other entry can have such a name:
     * payloads and their metadata start with `secure_`, plain data starts with `data_`, and plain credentials
     * end in `-username` or `-password`. A payload stored under any key can therefore never overwrite a marker.
     */
    private static final String OWNER_PREFIX = "owner_";
    private static final String OWNER_SUFFIX = "_marker";
    private static final java.util.List<String> KEY_CONFIGURATION_SUFFIXES = java.util.Arrays.asList(
        "_validity",
        "_auth_scheme",
        "_access_control"
    );

    /** True when a Keystore alias of the protected entry of the key stays because plain credentials still use it. */
    static boolean isKeyAliasRetained(SharedPreferences prefs, String key) {
        return (
            isAliasUsedByPlainCredentials(prefs, AsymmetricSecureDataHelper.symmetricLegacyAlias(key)) ||
            isAliasUsedByPlainCredentials(prefs, AsymmetricSecureDataHelper.asymmetricAlias(key))
        );
    }

    private static final String[] PROTECTED_METADATA_SUFFIXES = { "_validity", "_auth_scheme", "_access_control", "_format" };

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
        return server.startsWith(SECURE_PREFIX);
    }

    /**
     * True when a credential server name shares the plain data slot `data_<name>` with a plain data entry that is not
     * owned as credential credentials, so plain credential cleanup must not guess.
     */
    static boolean isCredentialServerAmbiguous(SharedPreferences prefs, String server) {
        if (server.startsWith(SECURE_PREFIX)) {
            return true;
        }
        return credentialServerSharesPlainDataSlot(prefs, server);
    }

    private static boolean credentialServerSharesPlainDataSlot(SharedPreferences prefs, String server) {
        if (!server.startsWith(DATA_KEY_PREFIX)) {
            return false;
        }
        if (!(prefs.getAll().get(server) instanceof String)) {
            return false;
        }
        Integer owner = recordedOwner(prefs.getAll(), server);
        return owner == null || owner != OWNER_CREDENTIALS;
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
        if (!storageKey.startsWith(DATA_KEY_PREFIX)) {
            return false;
        }
        return hasCredentialSibling(prefs, storageKey);
    }

    /** Queues removal of the plain credential entries on an editor that also writes the protected entry. */
    static void removeCredentials(SharedPreferences prefs, SharedPreferences.Editor editor, String server) {
        if (isCredentialServerAmbiguous(server)) {
            return;
        }
        maybeRemovePlainCredentialField(prefs, editor, server, credentialUsernameKey(server));
        maybeRemovePlainCredentialField(prefs, editor, server, credentialPasswordKey(server));
    }

    /**
     * On `data_`-prefixed storage, a `-username` / `-password` field can be plain data (for example key
     * `accounts-username`) rather than credentials for server `data_accounts`. Without an owner marker, only a
     * complete username and password pair is treated as credential storage.
     */
    private static Integer pendingOrRecordedOwner(SharedPreferences prefs, SharedPreferences.Editor editor, String key) {
        String marker = ownerKey(key);
        if (editor instanceof TrackingEditor) {
            TrackingEditor tracked = (TrackingEditor) editor;
            if (tracked.mutatedKeys().contains(marker)) {
                Object pending = tracked.intendedValues().get(marker);
                if (pending instanceof Integer) {
                    return (Integer) pending;
                }
                return null;
            }
        }
        return recordedOwner(prefs.getAll(), key);
    }

    private static boolean plainCredentialFieldOwnershipEstablished(
        SharedPreferences prefs,
        SharedPreferences.Editor editor,
        String server,
        String fieldKey
    ) {
        Integer owner = pendingOrRecordedOwner(prefs, editor, fieldKey);
        if (Integer.valueOf(OWNER_CREDENTIALS).equals(owner)) {
            return true;
        }
        if (owner != null) {
            return false;
        }
        if (fieldKey.startsWith(DATA_KEY_PREFIX)) {
            return false;
        }
        return true;
    }

    private static void maybeRemovePlainCredentialField(
        SharedPreferences prefs,
        SharedPreferences.Editor editor,
        String server,
        String fieldKey
    ) {
        if (!(prefs.getAll().get(fieldKey) instanceof String)) {
            return;
        }
        Integer owner = pendingOrRecordedOwner(prefs, editor, fieldKey);
        if (owner != null && owner != OWNER_CREDENTIALS) {
            return;
        }
        if (!plainCredentialFieldOwnershipEstablished(prefs, editor, server, fieldKey)) {
            return;
        }
        editor.remove(fieldKey);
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
     * The key configuration (validity, auth scheme, access control) describes the Keystore key, not the payload. While
     * plain credentials of another server still use that key's alias, the key stays, so its configuration stays too.
     * Dropping it would make the next protected write read the defaults, find a mismatch and delete the shared key.
     */
    static void removeProtected(SharedPreferences prefs, SharedPreferences.Editor editor, String key, int owner) {
        if (!hasProtected(prefs, key, owner)) {
            return;
        }
        java.util.Map<String, ?> all = prefs.getAll();
        editor.remove("secure_" + key);
        removeOwner(editor, key);
        boolean keyRetained = isKeyAliasRetained(prefs, key) || isProtectedWritePending(key);
        if (keyRetained) {
            editor.remove(SecureCredentialPreferences.formatKey(key));
        } else {
            SecureCredentialPreferences.removeMetadata(editor, key);
        }
        for (String suffix : PROTECTED_METADATA_SUFFIXES) {
            if (keyRetained && KEY_CONFIGURATION_SUFFIXES.contains(suffix)) {
                continue;
            }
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
        if (!(all.get(name) instanceof String)) {
            return false;
        }
        // A recorded owner is proof, so it is checked before any naming heuristic.
        Object recorded = all.get(ownerKey(key));
        if (recorded instanceof Integer) {
            return (Integer) recorded == owner;
        }
        if (hasCredentialSibling(prefs, name)) {
            return false;
        }
        // Entries written before the owner was recorded. Credential servers cannot start with data_ or secure_
        // (those are skipped), so an unmarked entry of a regular server is a credential entry. An unmarked entry
        // under a data_ name may belong to a credential server of that name, so it is never treated as data.
        return owner == OWNER_CREDENTIALS && !isCredentialServerAmbiguous(prefs, key) && !key.startsWith(DATA_KEY_PREFIX);
    }

    /** Copies the preferences before an edit, so a failed commit can put back what the edit changed in memory. */
    static java.util.Map<String, ?> snapshot(SharedPreferences prefs) {
        return new java.util.HashMap<>(prefs.getAll());
    }

    /**
     * Editor wrapper that records which keys each edit touches, so a failed commit only undoes that edit.
     */
    static class TrackingEditor implements SharedPreferences.Editor {

        private static final Object ABSENT = new Object();

        private final SharedPreferences.Editor delegate;
        private final java.util.Set<String> mutatedKeys = new java.util.HashSet<>();
        private final java.util.Map<String, Object> intendedValues = new java.util.HashMap<>();

        TrackingEditor(SharedPreferences.Editor delegate) {
            this.delegate = delegate;
        }

        java.util.Set<String> mutatedKeys() {
            return mutatedKeys;
        }

        java.util.Map<String, Object> intendedValues() {
            return intendedValues;
        }

        static boolean valuesEqual(Object afterValue, Object intendedValue, boolean keyPresent) {
            if (intendedValue == ABSENT) {
                return !keyPresent;
            }
            return java.util.Objects.equals(afterValue, intendedValue);
        }

        private void touch(String key) {
            if (key != null) {
                mutatedKeys.add(key);
            }
        }

        @Override
        public TrackingEditor putString(String key, String value) {
            touch(key);
            intendedValues.put(key, value);
            delegate.putString(key, value);
            return this;
        }

        @Override
        public TrackingEditor putStringSet(String key, java.util.Set<String> values) {
            touch(key);
            delegate.putStringSet(key, values);
            return this;
        }

        @Override
        public TrackingEditor putInt(String key, int value) {
            touch(key);
            intendedValues.put(key, value);
            delegate.putInt(key, value);
            return this;
        }

        @Override
        public TrackingEditor putLong(String key, long value) {
            touch(key);
            delegate.putLong(key, value);
            return this;
        }

        @Override
        public TrackingEditor putFloat(String key, float value) {
            touch(key);
            delegate.putFloat(key, value);
            return this;
        }

        @Override
        public TrackingEditor putBoolean(String key, boolean value) {
            touch(key);
            delegate.putBoolean(key, value);
            return this;
        }

        @Override
        public TrackingEditor remove(String key) {
            touch(key);
            intendedValues.put(key, ABSENT);
            delegate.remove(key);
            return this;
        }

        @Override
        public TrackingEditor clear() {
            mutatedKeys.add("*clear*");
            delegate.clear();
            return this;
        }

        @Override
        public boolean commit() {
            return delegate.commit();
        }

        @Override
        public void apply() {
            delegate.apply();
        }
    }

    static TrackingEditor trackEdit(SharedPreferences prefs) {
        return new TrackingEditor(prefs.edit());
    }

    private static String payloadKeyForIntroducedMetadata(String name) {
        name = SecureCredentialPreferences.legacyMetadataKey(name);
        if (!name.startsWith(SECURE_PREFIX)) {
            return null;
        }
        for (String suffix : PROTECTED_METADATA_SUFFIXES) {
            if (name.endsWith(suffix)) {
                return name.substring(0, name.length() - suffix.length());
            }
        }
        return null;
    }

    /** True when a preference key holds a protected credential or data ciphertext, not auxiliary metadata. */
    static boolean isProtectedPayloadPreferenceKey(String preferenceKey) {
        if (!preferenceKey.startsWith(SECURE_PREFIX)) {
            return false;
        }
        return payloadKeyForIntroducedMetadata(preferenceKey) == null;
    }

    static String securePayloadPreferenceKey(String storageKey) {
        return SECURE_PREFIX + storageKey;
    }

    /** String protected payload only; integer format markers and other types read as absent. */
    static String readSecurePayloadStringOrNull(SharedPreferences prefs, String storageKey) {
        Object raw = prefs.getAll().get(securePayloadPreferenceKey(storageKey));
        if (raw instanceof String) {
            return (String) raw;
        }
        return null;
    }

    /** String ciphertext at a secure_* key, including keys whose names resemble metadata suffixes. */
    static boolean isSecureStringPayloadPreferenceEntry(String preferenceKey, Object value) {
        return preferenceKey.startsWith(SECURE_PREFIX) && value instanceof String;
    }

    /**
     * True when a coupled payload key this edit also introduced was updated by another writer, so rollback must not
     * remove the owner marker or metadata that belongs with the newer payload.
     */
    private static boolean coupledIntroducedKeyChangedByAnotherWriter(
        String name,
        java.util.Set<String> mutatedKeys,
        java.util.Map<String, ?> after,
        java.util.Map<String, Object> intendedValues
    ) {
        String coupledPayload = null;
        if (name.startsWith(OWNER_PREFIX) && name.endsWith(OWNER_SUFFIX)) {
            String key = name.substring(OWNER_PREFIX.length(), name.length() - OWNER_SUFFIX.length());
            coupledPayload = SECURE_PREFIX + key;
        } else {
            coupledPayload = payloadKeyForIntroducedMetadata(name);
        }
        if (coupledPayload == null || !mutatedKeys.contains(coupledPayload)) {
            return false;
        }
        Object payloadIntended = intendedValues.get(coupledPayload);
        if (payloadIntended == null) {
            return false;
        }
        Object payloadAfter = after.get(coupledPayload);
        return !TrackingEditor.valuesEqual(payloadAfter, payloadIntended, after.containsKey(coupledPayload));
    }

    private static void putRestoredValue(SharedPreferences.Editor restore, String key, Object value) {
        if (value instanceof String) {
            restore.putString(key, (String) value);
        } else if (value instanceof Integer) {
            restore.putInt(key, (Integer) value);
        } else if (value instanceof Long) {
            restore.putLong(key, (Long) value);
        } else if (value instanceof Boolean) {
            restore.putBoolean(key, (Boolean) value);
        } else if (value instanceof Float) {
            restore.putFloat(key, (Float) value);
        } else if (value instanceof java.util.Set) {
            @SuppressWarnings("unchecked")
            java.util.Set<String> set = (java.util.Set<String>) value;
            restore.putStringSet(key, set);
        }
    }

    static void restoreFailedEdit(
        SharedPreferences prefs,
        java.util.Set<String> mutatedKeys,
        java.util.Map<String, ?> before,
        java.util.Map<String, ?> after,
        java.util.Map<String, Object> intendedValues
    ) {
        if (mutatedKeys.contains("*clear*")) {
            SharedPreferences.Editor restore = prefs.edit();
            restore.clear();
            for (java.util.Map.Entry<String, ?> entry : before.entrySet()) {
                putRestoredValue(restore, entry.getKey(), entry.getValue());
            }
            restore.apply();
            return;
        }
        SharedPreferences.Editor restore = prefs.edit();
        for (String name : mutatedKeys) {
            boolean wasInBefore = before.containsKey(name);
            Object beforeValue = before.get(name);
            Object afterValue = after.get(name);
            if (!wasInBefore) {
                if (after.containsKey(name)) {
                    if (intendedValues != null) {
                        Object intended = intendedValues.get(name);
                        if (intended != null) {
                            if (!TrackingEditor.valuesEqual(afterValue, intended, after.containsKey(name))) {
                                continue;
                            }
                            if (coupledIntroducedKeyChangedByAnotherWriter(name, mutatedKeys, after, intendedValues)) {
                                continue;
                            }
                        }
                    }
                    restore.remove(name);
                }
            } else if (afterValue == null || !java.util.Objects.equals(beforeValue, afterValue)) {
                if (intendedValues != null) {
                    Object intended = intendedValues.get(name);
                    if (intended != null && !TrackingEditor.valuesEqual(afterValue, intended, after.containsKey(name))) {
                        continue;
                    }
                }
                putRestoredValue(restore, name, beforeValue);
            }
        }
        restore.apply();
    }

    /**
     * Commits an edit and reports success only once it is on disk. Callers delete Keystore keys and report success
     * only after this returns. commit() updates the in-memory preferences even when the disk write fails, so on
     * failure only the keys this editor changed are put back in memory and an IOException is thrown: the call is
     * rejected, concurrent saves are left alone, and the stored values stay as they were before the call.
     */
    private static final java.util.WeakHashMap<SharedPreferences, Object> COMMIT_LOCKS = new java.util.WeakHashMap<>();

    private static Object commitLock(SharedPreferences prefs) {
        synchronized (COMMIT_LOCKS) {
            Object lock = COMMIT_LOCKS.get(prefs);
            if (lock == null) {
                lock = new Object();
                COMMIT_LOCKS.put(prefs, lock);
            }
            return lock;
        }
    }

    /** Monitor for plain and protected credential preference edits on one preferences instance. */
    static Object writeMonitor(SharedPreferences prefs) {
        return commitLock(prefs);
    }

    @FunctionalInterface
    interface PlainWriteEditor {
        void apply(SharedPreferences prefs, TrackingEditor editor) throws GeneralSecurityException, java.io.IOException;
    }

    /**
     * Applies a plain write, commits preferences, and deletes replaced Keystore keys under the same lock as the
     * ownership check and commit.
     */
    static void commitPlainWriteReplacingProtected(
        android.content.Context context,
        SharedPreferences prefs,
        String key,
        int owner,
        PlainWriteEditor writeEditor
    ) throws java.io.IOException, GeneralSecurityException {
        synchronized (commitLock(prefs)) {
            boolean replaceProtected = owner != OWNER_CREDENTIALS || !isCredentialServerAmbiguous(prefs, key);
            java.util.Map<String, ?> before = snapshot(prefs);
            boolean ownedProtected = replaceProtected && hasProtected(prefs, key, owner);
            LegacyItemCleanup.TrackingEditor editor = trackEdit(prefs);
            writeEditor.apply(prefs, editor);
            if (replaceProtected) {
                removeProtected(prefs, editor, key, owner);
            }
            java.util.Set<String> retiredAliases = ownedProtected
                ? keystoreAliasesRetiredByPlainWrite(before, key, owner)
                : java.util.Collections.emptySet();
            commitOrRestoreLocked(prefs, editor, before);
            deleteReplacedKeystoreKeysIfUnused(context, prefs, key, owner, ownedProtected, retiredAliases);
        }
    }

    static java.util.Set<String> keystoreAliasesRetiredByPlainWrite(java.util.Map<String, ?> before, String key, int owner) {
        if (owner == OWNER_CREDENTIALS) {
            return CredentialKeyRegeneration.aliasesAssociatedWithProtectedServerFromSnapshot(before, key);
        }
        if (owner == OWNER_DATA) {
            return AsymmetricSecureDataHelper.aliasesAssociatedWithProtectedDataFromSnapshot(before, key);
        }
        java.util.LinkedHashSet<String> aliases = new java.util.LinkedHashSet<>();
        aliases.add(AsymmetricSecureDataHelper.symmetricLegacyAlias(key));
        return aliases;
    }

    static void deleteReplacedKeystoreKeysIfUnused(
        android.content.Context context,
        SharedPreferences prefs,
        String key,
        int owner,
        boolean ownedProtected,
        java.util.Set<String> retiredAliases
    ) {
        if (!ownedProtected || hasProtected(prefs, key, owner)) {
            return;
        }
        for (String alias : retiredAliases) {
            if (owner == OWNER_CREDENTIALS) {
                if (!CredentialKeyRegeneration.mayDeleteCredentialKeystoreAlias(prefs, alias, key)) {
                    continue;
                }
                try {
                    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                    ks.load(null);
                    if (ks.containsAlias(alias)) {
                        ks.deleteEntry(alias);
                    }
                } catch (Exception ignored) {
                    // Best effort only.
                }
                continue;
            }
            if (!shouldDeleteKeystoreAlias(prefs, true, key, alias)) {
                continue;
            }
            if (alias.equals(AsymmetricSecureDataHelper.asymmetricAlias(key))) {
                AsymmetricSecureDataHelper.deleteAsymmetricKey(context, key);
            } else if (alias.equals(AsymmetricSecureDataHelper.symmetricLegacyAlias(key))) {
                AsymmetricSecureDataHelper.deleteSymmetricLegacyKey(context, key);
            }
        }
    }

    static void commitOrRestore(SharedPreferences prefs, TrackingEditor editor, java.util.Map<String, ?> before)
        throws java.io.IOException {
        synchronized (commitLock(prefs)) {
            commitOrRestoreLocked(prefs, editor, before);
        }
    }

    private static void commitOrRestoreLocked(SharedPreferences prefs, TrackingEditor editor, java.util.Map<String, ?> before)
        throws java.io.IOException {
        java.util.Set<String> mutatedKeys = new java.util.HashSet<>(editor.mutatedKeys());
        if (editor.commit()) {
            return;
        }
        java.util.Map<String, ?> after = prefs.getAll();
        restoreFailedEdit(prefs, mutatedKeys, before, after, editor.intendedValues());
        throw new java.io.IOException("Failed to persist the change");
    }

    /**
     * True when a write generated a new key while a protected value already existed. Only then is the earlier
     * ciphertext unreadable, so only then must a failed commit keep the new ciphertext. A first protected write (a plain
     * value migrating, or nothing stored yet) has no earlier ciphertext, so a failed commit restores the snapshot.
     */
    static boolean replacesEarlierCiphertext(java.util.Map<String, ?> before, String server, boolean keyGenerated) {
        if (!keyGenerated) {
            return false;
        }
        String name = SECURE_PREFIX + server;
        if (!(before.get(name) instanceof String)) {
            return false;
        }
        return !hasCredentialSiblingInSnapshot(before, name);
    }

    private static String storageKeyFromSecurePayloadName(String secureName) {
        if (secureName.startsWith(SECURE_PREFIX)) {
            return secureName.substring(SECURE_PREFIX.length());
        }
        return secureName;
    }

    private static boolean isRecordedCredentialOwner(java.util.Map<String, ?> snapshot, String storageKey) {
        return Integer.valueOf(OWNER_CREDENTIALS).equals(recordedOwner(snapshot, storageKey));
    }

    private static boolean looksLikePlainCredentialHalfInSnapshot(
        java.util.Map<String, ?> snapshot,
        String prefKey,
        String securePayloadName
    ) {
        if (!(snapshot.get(prefKey) instanceof String)) {
            return false;
        }
        boolean securePayload = securePayloadName.startsWith(SECURE_PREFIX);
        boolean prefKeySecured = prefKey.startsWith(SECURE_PREFIX);
        if (securePayload != prefKeySecured) {
            return false;
        }
        if (prefKey.startsWith(SECURE_PREFIX)) {
            String storageKey = storageKeyFromSecurePayloadName(prefKey);
            if (isRecordedCredentialOwner(snapshot, storageKey)) {
                return false;
            }
        }
        return true;
    }

    private static String credentialSiblingPrefKeyForSecureName(String secureName, boolean usernameSide) {
        String storageKey = storageKeyFromSecurePayloadName(secureName);
        boolean secured = secureName.startsWith(SECURE_PREFIX);
        if (usernameSide) {
            if (!storageKey.endsWith(USERNAME_SUFFIX)) {
                return null;
            }
            String base = storageKey.substring(0, storageKey.length() - USERNAME_SUFFIX.length());
            return secured ? SECURE_PREFIX + base + PASSWORD_SUFFIX : credentialPasswordKey(base);
        }
        if (!storageKey.endsWith(PASSWORD_SUFFIX)) {
            return null;
        }
        String base = storageKey.substring(0, storageKey.length() - PASSWORD_SUFFIX.length());
        return secured ? SECURE_PREFIX + base + USERNAME_SUFFIX : credentialUsernameKey(base);
    }

    private static boolean isDataOwnedStorageKey(java.util.Map<String, ?> snapshot, String storageKey) {
        Integer owner = recordedOwner(snapshot, storageKey);
        if (Integer.valueOf(OWNER_DATA).equals(owner)) {
            return true;
        }
        if (owner != null) {
            return false;
        }
        if (storageKey.endsWith(USERNAME_SUFFIX)) {
            String base = storageKey.substring(0, storageKey.length() - USERNAME_SUFFIX.length());
            String sibling = credentialPasswordKey(base);
            return Integer.valueOf(OWNER_DATA).equals(recordedOwner(snapshot, sibling));
        }
        if (storageKey.endsWith(PASSWORD_SUFFIX)) {
            String base = storageKey.substring(0, storageKey.length() - PASSWORD_SUFFIX.length());
            String sibling = credentialUsernameKey(base);
            return Integer.valueOf(OWNER_DATA).equals(recordedOwner(snapshot, sibling));
        }
        return false;
    }

    private static boolean hasCredentialSiblingInSnapshot(java.util.Map<String, ?> snapshot, String secureName) {
        String storageKey = storageKeyFromSecurePayloadName(secureName);
        if (isRecordedCredentialOwner(snapshot, storageKey)) {
            return false;
        }
        if (storageKey.endsWith(USERNAME_SUFFIX)) {
            if (isDataOwnedStorageKey(snapshot, storageKey)) {
                return false;
            }
            String siblingPlainKey = credentialSiblingPrefKeyForSecureName(secureName, true);
            return siblingPlainKey != null && looksLikePlainCredentialHalfInSnapshot(snapshot, siblingPlainKey, secureName);
        }
        if (storageKey.endsWith(PASSWORD_SUFFIX)) {
            if (isDataOwnedStorageKey(snapshot, storageKey)) {
                return false;
            }
            String siblingPlainKey = credentialSiblingPrefKeyForSecureName(secureName, false);
            return siblingPlainKey != null && looksLikePlainCredentialHalfInSnapshot(snapshot, siblingPlainKey, secureName);
        }
        return false;
    }

    private static Integer recordedOwner(java.util.Map<String, ?> snapshot, String key) {
        Object recorded = snapshot.get(ownerKey(key));
        return recorded instanceof Integer ? (Integer) recorded : null;
    }

    /**
     * Commits a protected write whose ciphertext must stay paired with its Keystore key. When the key is unchanged,
     * this is commitOrRestore: a failed commit puts the earlier ciphertext back, which the same key still decrypts.
     * When the key was replaced for this write, the earlier key is already gone, so the earlier ciphertext can never be
     * decrypted again. A failed commit then keeps the new ciphertext in memory, paired with the new key (the next
     * successful write puts it on disk), and still throws so the call is rejected.
     */
    @FunctionalInterface
    interface PlainRemovalEditor {
        void apply(SharedPreferences prefs, TrackingEditor editor);
    }

    /**
     * Commits a protected migration in one preference transaction: {@code removePlain} stages plain removal and any
     * related keys on {@code protectedEditor} before commit. When the predecessor key is gone and a failed commit would
     * leave no readable ciphertext, the new payload may be retained in memory; otherwise a failed commit restores the
     * snapshot.
     */
    static void commitProtectedMigrationWithPlainRemoval(
        SharedPreferences prefs,
        TrackingEditor protectedEditor,
        java.util.Map<String, ?> before,
        boolean keyReplaced,
        PlainRemovalEditor removePlain,
        String protectedStorageKey
    ) throws java.io.IOException {
        commitProtectedMigrationWithPlainRemoval(prefs, protectedEditor, before, keyReplaced, removePlain, protectedStorageKey, null);
    }

    static void commitProtectedMigrationWithPlainRemoval(
        SharedPreferences prefs,
        TrackingEditor protectedEditor,
        java.util.Map<String, ?> before,
        boolean keyReplaced,
        PlainRemovalEditor removePlain,
        String protectedStorageKey,
        Runnable afterSuccessfulCommit
    ) throws java.io.IOException {
        synchronized (commitLock(prefs)) {
            boolean committed = false;
            beginProtectedWrite(protectedStorageKey);
            try {
                removePlain.apply(prefs, protectedEditor);
                commitPairedWithKeyLocked(prefs, protectedEditor, before, keyReplaced, protectedStorageKey);
                committed = true;
            } finally {
                endProtectedWrite(protectedStorageKey);
                if (committed && afterSuccessfulCommit != null) {
                    afterSuccessfulCommit.run();
                }
            }
        }
    }

    static void commitPairedWithKey(SharedPreferences prefs, TrackingEditor editor, java.util.Map<String, ?> before, boolean keyReplaced)
        throws java.io.IOException {
        synchronized (commitLock(prefs)) {
            commitPairedWithKeyLocked(prefs, editor, before, keyReplaced, null);
        }
    }

    private static String primarySecurePayloadKey(java.util.Set<String> mutatedKeys) {
        for (String name : mutatedKeys) {
            if (!name.startsWith(SECURE_PREFIX)) {
                continue;
            }
            if (payloadKeyForIntroducedMetadata(name) != null) {
                continue;
            }
            return name;
        }
        return null;
    }

    private static void commitPairedWithKeyLocked(
        SharedPreferences prefs,
        TrackingEditor editor,
        java.util.Map<String, ?> before,
        boolean keyReplaced,
        String protectedStorageKey
    ) throws java.io.IOException {
        if (!keyReplaced) {
            commitOrRestoreLocked(prefs, editor, before);
            return;
        }
        if (!editor.commit()) {
            java.util.Map<String, ?> after = snapshot(prefs);
            java.util.Map<String, Object> intended = editor.intendedValues();
            String payloadKey = protectedStorageKey != null
                ? SECURE_PREFIX + protectedStorageKey
                : primarySecurePayloadKey(editor.mutatedKeys());
            restoreFailedEdit(prefs, editor.mutatedKeys(), before, after, intended);
            Object retainedPayload = payloadKey == null ? null : intended.get(payloadKey);
            boolean retainPayload = retainedPayload instanceof String;
            String retainedStorageKey = protectedStorageKey;
            if (retainedStorageKey == null && payloadKey != null && payloadKey.startsWith(SECURE_PREFIX)) {
                retainedStorageKey = payloadKey.substring(SECURE_PREFIX.length());
            }
            SharedPreferences.Editor reapply = prefs.edit();
            for (String key : editor.mutatedKeys()) {
                if (key.startsWith(OWNER_PREFIX) && key.endsWith(OWNER_SUFFIX)) {
                    Object value = intended.get(key);
                    String ownerStorageKey = key.substring(OWNER_PREFIX.length(), key.length() - OWNER_SUFFIX.length());
                    if (
                        retainPayload &&
                        retainedStorageKey != null &&
                        retainedStorageKey.equals(ownerStorageKey) &&
                        value instanceof Integer
                    ) {
                        int ownerValue = (Integer) value;
                        boolean retainOwner =
                            ownerValue == OWNER_DATA || (ownerValue == OWNER_CREDENTIALS && retainedStorageKey.startsWith(DATA_KEY_PREFIX));
                        if (retainOwner) {
                            putRestoredValue(reapply, key, value);
                            continue;
                        }
                    }
                    reapply.remove(key);
                    continue;
                }
                Object value = intended.get(key);
                if (value == null || value == TrackingEditor.ABSENT) {
                    continue;
                }
                putRestoredValue(reapply, key, value);
            }
            reapply.apply();
            throw new java.io.IOException("Failed to persist the change");
        }
    }

    /**
     * True when a failed asymmetric commit must keep the new ciphertext because the predecessor cannot be decrypted
     * again. A symmetric or timed-AES predecessor stays restorable when only the RSA wrapper was added or rotated.
     */
    static boolean asymmetricWriteInvalidatesPredecessor(
        java.util.Map<String, ?> before,
        String storageKey,
        boolean rsaPredecessorInvalidated
    ) {
        String secureName = SECURE_PREFIX + storageKey;
        if (!(before.get(secureName) instanceof String)) {
            return false;
        }
        if (Integer.valueOf(OWNER_CREDENTIALS).equals(recordedOwner(before, storageKey))) {
            return false;
        }
        Object validity = before.get(SecureCredentialPreferences.validityKey(storageKey));
        if (validity == null) {
            validity = before.get("secure_" + storageKey + "_validity");
        }
        if (validity instanceof Integer && (Integer) validity > 0) {
            return false;
        }
        Object format = before.get(AsymmetricSecureDataHelper.secureFormatKey(storageKey));
        boolean predecessorAsymmetric = format instanceof Integer && (Integer) format == AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC;
        if (predecessorAsymmetric) {
            return rsaPredecessorInvalidated;
        }
        return false;
    }

    /** True when plain credentials of a server named exactly like the alias exist. They use the server name as their Keystore alias. */
    static boolean isAliasUsedByPlainCredentials(SharedPreferences prefs, String alias) {
        return prefs.contains(credentialUsernameKey(alias)) || prefs.contains(credentialPasswordKey(alias));
    }

    /**
     * Whether a Keystore alias of a replaced protected entry may be deleted. It needs proof that the protected entry
     * belonged to the caller (checked before the edit is applied), and no plain credentials may use the same alias.
     */
    static boolean shouldDeleteKeystoreAlias(SharedPreferences prefs, boolean ownedProtectedEntry, String key, String alias) {
        return ownedProtectedEntry && !isProtectedWritePending(key) && !isAliasUsedByPlainCredentials(prefs, alias);
    }

    private static final java.util.Map<String, Integer> PENDING_PROTECTED_WRITES = new java.util.HashMap<>();

    /** Marks a protected write for the key as in progress, so plain writes keep the key it is about to use. */
    static synchronized void beginProtectedWrite(String key) {
        Integer count = PENDING_PROTECTED_WRITES.get(key);
        PENDING_PROTECTED_WRITES.put(key, count == null ? 1 : count + 1);
    }

    /** Marks a protected write for the key as finished, whether it committed or not. */
    static synchronized void endProtectedWrite(String key) {
        Integer count = PENDING_PROTECTED_WRITES.get(key);
        if (count == null || count <= 1) {
            PENDING_PROTECTED_WRITES.remove(key);
        } else {
            PENDING_PROTECTED_WRITES.put(key, count - 1);
        }
    }

    static synchronized boolean isProtectedWritePending(String key) {
        return key != null && PENDING_PROTECTED_WRITES.containsKey(key);
    }

    static String ownerKey(String key) {
        return OWNER_PREFIX + key + OWNER_SUFFIX;
    }

    /** Queues the owner marker on an editor that writes the protected entry. */
    /**
     * True when a storage key already has its own data owned protected payload, independent of a credential server
     * that shares the same `-username` or `-password` field name.
     */
    static boolean independentDataProtectedEntryExists(java.util.Map<String, ?> snapshot, String storageKey) {
        if (!Integer.valueOf(OWNER_DATA).equals(recordedOwner(snapshot, storageKey))) {
            return false;
        }
        return snapshot.get(SECURE_PREFIX + storageKey) instanceof String;
    }

    /**
     * True when a `data_` credential field can be marked as credential owned without clobbering an independent data
     * entry stored at the same storage name.
     */
    static boolean shouldAssignCredentialOwnerToField(java.util.Map<String, ?> beforeSnapshot, String server, String fieldKey) {
        if (independentDataProtectedEntryExists(beforeSnapshot, fieldKey)) {
            return false;
        }
        if (Integer.valueOf(OWNER_CREDENTIALS).equals(recordedOwner(beforeSnapshot, fieldKey))) {
            return true;
        }
        if (recordedOwner(beforeSnapshot, fieldKey) != null) {
            return false;
        }
        if (!fieldKey.startsWith(DATA_KEY_PREFIX)) {
            return true;
        }
        if (!(beforeSnapshot.get(fieldKey) instanceof String)) {
            return false;
        }
        return false;
    }

    /** Records credential ownership for a protected credential write without clobbering sibling data markers. */
    static void markProtectedCredentialOwners(SharedPreferences.Editor editor, String server, java.util.Map<String, ?> beforeSnapshot) {
        markOwner(editor, server, OWNER_CREDENTIALS);
        if (!server.startsWith(DATA_KEY_PREFIX)) {
            return;
        }
        String usernameField = credentialUsernameKey(server);
        if (shouldAssignCredentialOwnerToField(beforeSnapshot, server, usernameField)) {
            markOwner(editor, usernameField, OWNER_CREDENTIALS);
        }
        String passwordField = credentialPasswordKey(server);
        if (shouldAssignCredentialOwnerToField(beforeSnapshot, server, passwordField)) {
            markOwner(editor, passwordField, OWNER_CREDENTIALS);
        }
    }

    static void markOwner(SharedPreferences.Editor editor, String key, int owner) {
        editor.putInt(ownerKey(key), owner);
    }

    /**
     * Queues removal of the owner marker of the key whose protected payload a plain credential entry replaces.
     * A plain credential field such as secure_example.com-username has the same name as that payload, so the old
     * marker would make a later cleanup treat the plain value as the protected payload.
     */
    static void invalidateDisplacedOwner(SharedPreferences.Editor editor, String plainName) {
        if (plainName.startsWith(SECURE_PREFIX)) {
            editor.remove(ownerKey(plainName.substring(SECURE_PREFIX.length())));
        }
    }

    /** Queues removal of the owner marker, for delete paths. */
    static void removeOwner(SharedPreferences.Editor editor, String key) {
        editor.remove(ownerKey(key));
    }

    /**
     * True when a protected credential copy exists, so the plain read must fail. Read-only: the plain entries are kept,
     * because the protected copy may no longer be decryptable (for example after a biometric enrollment change
     * invalidated its Keystore key). They are only removed by {@link #dropCredentialsIfProtected} after the protected
     * copy was decrypted successfully.
     */
    static boolean isPlainCredentialsReadBlocked(SharedPreferences prefs, String server) {
        synchronized (commitLock(prefs)) {
            return !isCredentialServerAmbiguous(prefs, server) && hasProtected(prefs, server, OWNER_CREDENTIALS);
        }
    }

    /**
     * True when a data owned protected copy exists, so the plain data read must fail. Read-only, see
     * {@link #isPlainCredentialsReadBlocked}; the plain entry is only removed by {@link #dropDataIfProtected} after
     * the protected copy was decrypted successfully.
     */
    static boolean isPlainDataReadBlocked(SharedPreferences prefs, String storageKey) {
        synchronized (commitLock(prefs)) {
            return hasProtected(prefs, storageKey, OWNER_DATA);
        }
    }

    /**
     * If a protected copy exists, drops the plain credential entries. Call only after the protected copy was
     * decrypted successfully, so the plain copy is never removed while the protected one is unreadable.
     * Servers named like data_ or secure_ entries keep their plain read: a plain credential write for such a server
     * does not replace the protected copy, so failing the read there would hide the latest plain write.
     *
     * @return true when a protected copy exists (the plain read must then fail)
     */
    static boolean dropCredentialsIfProtected(SharedPreferences prefs, String server) {
        synchronized (commitLock(prefs)) {
            if (isCredentialServerAmbiguous(prefs, server) || !hasProtected(prefs, server, OWNER_CREDENTIALS)) {
                return false;
            }
            if (isProtectedWritePending(server)) {
                return true;
            }
            SharedPreferences.Editor editor = prefs.edit();
            removeCredentials(prefs, editor, server);
            editor.apply();
            return true;
        }
    }

    /**
     * Runs after a protected data read decrypted verifiedPayload. An earlier release left the payload without an owner
     * marker, and unmarked data_ entries are never treated as protected (see hasProtected), so the plain entry would
     * stay readable. Once the same payload was decrypted as data, it is marked as data owned and the plain entry is
     * removed. Nothing changes when the payload changed since the read, belongs to credentials, or is one half of a
     * plain credential pair.
     */
    static void dropDataAfterVerifiedProtectedRead(SharedPreferences prefs, String storageKey, String verifiedPayload) {
        synchronized (commitLock(prefs)) {
            java.util.Map<String, ?> all = prefs.getAll();
            Object current = all.get(securePayloadPreferenceKey(storageKey));
            if (verifiedPayload == null || !verifiedPayload.equals(current)) {
                return;
            }
            if (all.get(ownerKey(storageKey)) == null) {
                if (hasCredentialSibling(prefs, securePayloadPreferenceKey(storageKey)) || !(all.get(storageKey) instanceof String)) {
                    return;
                }
                SharedPreferences.Editor marker = prefs.edit();
                markOwner(marker, storageKey, OWNER_DATA);
                if (!marker.commit()) {
                    return;
                }
            }
            dropDataIfProtected(prefs, storageKey);
        }
    }

    /**
     * If a protected copy exists, drops the plain data entry. Call only after the protected copy was decrypted
     * successfully, so the plain copy is never removed while the protected one is unreadable.
     * A data owned protected copy always wins over the plain entry, so the read fails even when the plain entry is
     * kept because its name is ambiguous (removeData skips it). A plain data write removes a data owned protected
     * copy, so the latest write is still the one that is read.
     *
     * @return true when a protected copy exists (the plain read must then fail)
     */
    static boolean dropDataIfProtected(SharedPreferences prefs, String storageKey) {
        synchronized (commitLock(prefs)) {
            if (!hasProtected(prefs, storageKey, OWNER_DATA)) {
                return false;
            }
            if (isProtectedWritePending(storageKey)) {
                return true;
            }
            SharedPreferences.Editor editor = prefs.edit();
            removeData(prefs, editor, storageKey);
            editor.apply();
            return true;
        }
    }
}

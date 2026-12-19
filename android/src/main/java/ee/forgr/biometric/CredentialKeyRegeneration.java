package ee.forgr.biometric;

import android.content.SharedPreferences;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;

/** Decides when an existing credential Keystore key must be replaced before encrypting. */
final class CredentialKeyRegeneration {

    private static final String SECURE_KEY_PREFIX = "NativeBiometricSecure_";
    static final String CREDENTIAL_ROTATION_PREFIX = "NativeBiometricCredentialRotation_";
    private static final String NUMBERED_ROTATION_SEPARATOR = "~";
    private static final java.util.Set<String> RESERVED_ROTATION_DESTINATION_ALIASES = java.util.Collections.synchronizedSet(
        new java.util.HashSet<>()
    );

    private CredentialKeyRegeneration() {}

    static void reserveCredentialRotationDestination(String alias) {
        if (alias != null) {
            RESERVED_ROTATION_DESTINATION_ALIASES.add(alias);
        }
    }

    static void releaseCredentialRotationDestination(String alias) {
        if (alias != null) {
            RESERVED_ROTATION_DESTINATION_ALIASES.remove(alias);
        }
    }

    static void ensureAliasAvailableForPlainCredentialWrite(String alias) throws GeneralSecurityException {
        if (isCredentialRotationDestinationReserved(alias)) {
            throw new GeneralSecurityException("Keystore alias reserved for protected credential rotation");
        }
    }

    static boolean isCredentialRotationDestinationReserved(String alias) {
        return alias != null && RESERVED_ROTATION_DESTINATION_ALIASES.contains(alias);
    }

    static String canonicalAlias(String server) {
        return SECURE_KEY_PREFIX + server;
    }

    static String stagedAlias(String server) {
        return CREDENTIAL_ROTATION_PREFIX + server;
    }

    static String numberedRotationAlias(String server, int suffix) {
        return CREDENTIAL_ROTATION_PREFIX + server + NUMBERED_ROTATION_SEPARATOR + suffix;
    }

    static String legacyNumberedRotationAlias(String server, int suffix) {
        return CREDENTIAL_ROTATION_PREFIX + server + "_" + suffix;
    }

    static String rotationDestinationForActiveAlias(String activeAlias, String server) {
        String canonical = canonicalAlias(server);
        String staged = stagedAlias(server);
        return canonical.equals(activeAlias) ? staged : canonical;
    }

    static String resolveCredentialKeyAlias(SharedPreferences prefs, String server, KeyStore ks) throws GeneralSecurityException {
        String fromPrefs = ProtectedCredentialPreferences.resolveCredentialKeyAlias(prefs, server);
        if (ks != null) {
            try {
                if (ks.containsAlias(fromPrefs)) {
                    return fromPrefs;
                }
            } catch (KeyStoreException ignored) {
                // Fall through to legacy keystore discovery.
            }
            for (String candidate : aliasesAssociatedWithProtectedServer(prefs, server)) {
                if (containsAlias(ks, candidate) && !isAliasReservedByOtherProtectedServer(prefs, candidate, server)) {
                    return candidate;
                }
            }
        }
        return fromPrefs;
    }

    static void deleteCredentialKeystoreAliasesForServer(KeyStore ks, SharedPreferences prefs, String server)
        throws GeneralSecurityException, KeyStoreException {
        java.util.ArrayList<String> failed = new java.util.ArrayList<>();
        for (String alias : aliasesAssociatedWithProtectedServer(prefs, server)) {
            if (!mayDeleteCredentialKeystoreAlias(prefs, alias, server)) {
                continue;
            }
            try {
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias);
                }
            } catch (KeyStoreException e) {
                failed.add(alias);
            }
        }
        if (!failed.isEmpty()) {
            throw new GeneralSecurityException("Failed to delete credential keystore aliases: " + failed);
        }
    }

    static boolean mayDeletePlainServerNameKeystoreAlias(SharedPreferences prefs, String server) {
        if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, server)) {
            return false;
        }
        return !isAliasReservedByOtherProtectedServer(prefs, server, server);
    }

    static boolean mayDeleteCredentialKeystoreAlias(SharedPreferences prefs, String alias, String thisServer) {
        if (LegacyItemCleanup.isProtectedWritePending(thisServer)) {
            return false;
        }
        if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, alias)) {
            return false;
        }
        if (isAliasReservedByOtherProtectedServer(prefs, alias, thisServer)) {
            return false;
        }
        return aliasesAssociatedWithProtectedServer(prefs, thisServer).contains(alias);
    }

    private static boolean containsAlias(KeyStore ks, String alias) {
        try {
            return ks.containsAlias(alias);
        } catch (KeyStoreException e) {
            return false;
        }
    }

    static String pickRotationDestination(SharedPreferences prefs, String server, String activeAlias) throws GeneralSecurityException {
        java.util.ArrayList<String> candidates = new java.util.ArrayList<>();
        candidates.add(rotationDestinationForActiveAlias(activeAlias, server));
        String staged = stagedAlias(server);
        if (!staged.equals(activeAlias)) {
            candidates.add(staged);
        }
        for (int suffix = 2; suffix <= 4; suffix++) {
            candidates.add(numberedRotationAlias(server, suffix));
        }
        for (int suffix = 2; suffix <= 4; suffix++) {
            candidates.add(legacyNumberedRotationAlias(server, suffix));
        }
        for (String candidate : candidates) {
            if (candidate.equals(activeAlias)) {
                continue;
            }
            if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, candidate)) {
                continue;
            }
            if (isCredentialRotationDestinationReserved(candidate)) {
                continue;
            }
            if (isAliasReservedByOtherProtectedServer(prefs, candidate, server)) {
                continue;
            }
            return candidate;
        }
        throw new GeneralSecurityException("Cannot stage credential key rotation");
    }

    static boolean isAliasReservedByOtherProtectedServer(SharedPreferences prefs, String alias, String thisServer) {
        java.util.Map<String, ?> all = prefs.getAll();
        for (java.util.Map.Entry<String, ?> entry : all.entrySet()) {
            String name = entry.getKey();
            if (!LegacyItemCleanup.isProtectedPayloadPreferenceKey(name) || !(entry.getValue() instanceof String)) {
                continue;
            }
            String otherServer = name.substring("secure_".length());
            if (otherServer.equals(thisServer)) {
                continue;
            }
            if (aliasesAssociatedWithProtectedServerFromSnapshot(all, otherServer).contains(alias)) {
                return true;
            }
            if (
                AsymmetricSecureDataHelper.hasAsymmetricProtectedPayloadInSnapshot(all, otherServer) &&
                AsymmetricSecureDataHelper.aliasesAssociatedWithProtectedDataFromSnapshot(all, otherServer).contains(alias)
            ) {
                return true;
            }
        }
        return false;
    }

    static java.util.Set<String> aliasesAssociatedWithProtectedServerFromSnapshot(java.util.Map<String, ?> snapshot, String server) {
        java.util.LinkedHashSet<String> aliases = new java.util.LinkedHashSet<>();
        aliases.add(canonicalAlias(server));
        aliases.add(stagedAlias(server));
        for (int suffix = 2; suffix <= 4; suffix++) {
            aliases.add(numberedRotationAlias(server, suffix));
            aliases.add(legacyNumberedRotationAlias(server, suffix));
        }
        Object storedRaw = snapshot.get("secure_" + server);
        if (storedRaw instanceof String stored) {
            try {
                aliases.add(ProtectedCredentialPreferences.parseStoredCredentialPayload(server, stored).keyAlias);
            } catch (GeneralSecurityException ignored) {
                // Omit pref-derived alias when unreadable.
            }
        }
        return aliases;
    }

    static boolean isCanonicalAliasOfOtherProtectedServer(SharedPreferences prefs, String alias, String thisServer) {
        return isAliasReservedByOtherProtectedServer(prefs, alias, thisServer);
    }

    static java.util.Set<String> aliasesAssociatedWithProtectedServer(SharedPreferences prefs, String server) {
        java.util.LinkedHashSet<String> aliases = new java.util.LinkedHashSet<>();
        aliases.add(canonicalAlias(server));
        aliases.add(stagedAlias(server));
        for (int suffix = 2; suffix <= 4; suffix++) {
            aliases.add(numberedRotationAlias(server, suffix));
            aliases.add(legacyNumberedRotationAlias(server, suffix));
        }
        try {
            String stored = ProtectedCredentialPreferences.readStoredPayload(prefs, server);
            if (stored != null) {
                aliases.add(ProtectedCredentialPreferences.resolveCredentialKeyAlias(prefs, server));
            }
        } catch (GeneralSecurityException ignored) {
            // Omit pref-derived alias when unreadable.
        }
        return aliases;
    }

    static boolean needsRegenerationForExistingAlias(
        int storedAuthValidityDuration,
        int requestedAuthValidityDuration,
        int storedAccessControl,
        int requestedAccessControl
    ) {
        if (storedAuthValidityDuration != requestedAuthValidityDuration) {
            return true;
        }
        return requestedAccessControl > 0 && storedAccessControl != requestedAccessControl;
    }
}

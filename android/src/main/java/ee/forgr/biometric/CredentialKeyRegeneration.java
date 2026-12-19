package ee.forgr.biometric;

import android.content.SharedPreferences;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;

/** Decides when an existing credential Keystore key must be replaced before encrypting. */
final class CredentialKeyRegeneration {

    private static final String SECURE_KEY_PREFIX = "NativeBiometricSecure_";
    static final String CREDENTIAL_ROTATION_PREFIX = "NativeBiometricCredentialRotation_";

    private CredentialKeyRegeneration() {}

    static String canonicalAlias(String server) {
        return SECURE_KEY_PREFIX + server;
    }

    static String stagedAlias(String server) {
        return CREDENTIAL_ROTATION_PREFIX + server;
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
            String canonical = canonicalAlias(server);
            if (containsAlias(ks, canonical)) {
                return canonical;
            }
            String staged = stagedAlias(server);
            if (containsAlias(ks, staged)) {
                return staged;
            }
            for (int suffix = 2; suffix <= 4; suffix++) {
                String candidate = CREDENTIAL_ROTATION_PREFIX + server + "_" + suffix;
                if (containsAlias(ks, candidate)) {
                    return candidate;
                }
            }
        }
        return fromPrefs;
    }

    static void deleteCredentialKeystoreAliasesForServer(KeyStore ks, SharedPreferences prefs, String server)
        throws GeneralSecurityException {
        java.util.LinkedHashSet<String> aliases = new java.util.LinkedHashSet<>();
        aliases.add(canonicalAlias(server));
        aliases.add(stagedAlias(server));
        for (int suffix = 2; suffix <= 4; suffix++) {
            aliases.add(CREDENTIAL_ROTATION_PREFIX + server + "_" + suffix);
        }
        try {
            aliases.add(resolveCredentialKeyAlias(prefs, server, ks));
        } catch (GeneralSecurityException ignored) {
            // Best effort collection only.
        }
        for (String alias : aliases) {
            if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, alias)) {
                continue;
            }
            try {
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias);
                }
            } catch (KeyStoreException ignored) {
                // Best effort only.
            }
        }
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
        for (int suffix = 2; suffix <= 4; suffix++) {
            candidates.add(CREDENTIAL_ROTATION_PREFIX + server + "_" + suffix);
        }
        for (String candidate : candidates) {
            if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, candidate)) {
                continue;
            }
            if (isCanonicalAliasOfOtherProtectedServer(prefs, candidate, server)) {
                continue;
            }
            return candidate;
        }
        throw new GeneralSecurityException("Cannot stage credential key rotation");
    }

    static boolean isCanonicalAliasOfOtherProtectedServer(SharedPreferences prefs, String alias, String thisServer) {
        java.util.Map<String, ?> all = prefs.getAll();
        for (java.util.Map.Entry<String, ?> entry : all.entrySet()) {
            String name = entry.getKey();
            if (!name.startsWith("secure_") || !(entry.getValue() instanceof String)) {
                continue;
            }
            String otherServer = name.substring("secure_".length());
            if (otherServer.equals(thisServer)) {
                continue;
            }
            if (canonicalAlias(otherServer).equals(alias)) {
                return true;
            }
        }
        return false;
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

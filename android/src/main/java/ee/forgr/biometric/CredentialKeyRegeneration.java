package ee.forgr.biometric;

/** Decides when an existing credential Keystore key must be replaced before encrypting. */
final class CredentialKeyRegeneration {

    private static final String SECURE_KEY_PREFIX = "NativeBiometricSecure_";
    private static final String ROTATION_KEY_INFIX = "Rotation_";

    private CredentialKeyRegeneration() {}

    static String canonicalAlias(String server) {
        return SECURE_KEY_PREFIX + server;
    }

    static String stagedAlias(String server) {
        return SECURE_KEY_PREFIX + ROTATION_KEY_INFIX + server;
    }

    static String rotationDestinationForActiveAlias(String activeAlias, String server) {
        String canonical = canonicalAlias(server);
        String staged = stagedAlias(server);
        return canonical.equals(activeAlias) ? staged : canonical;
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

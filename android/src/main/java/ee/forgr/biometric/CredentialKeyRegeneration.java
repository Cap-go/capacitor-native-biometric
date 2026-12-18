package ee.forgr.biometric;

/** Decides when an existing credential Keystore key must be replaced before encrypting. */
final class CredentialKeyRegeneration {

    private CredentialKeyRegeneration() {}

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

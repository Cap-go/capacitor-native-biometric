package ee.forgr.biometric;

/** Guards where deferred credential key regeneration runs relative to {@code BiometricPrompt}. */
final class CredentialKeyRegenerationDefer {

    private CredentialKeyRegenerationDefer() {}

    /** True when key replacement must happen before building the encrypt {@code CryptoObject}. */
    static boolean regenerationBeforeBiometricPrompt(boolean deferUntilCommit) {
        return deferUntilCommit;
    }
}

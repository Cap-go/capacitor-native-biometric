package ee.forgr.biometric;

import java.security.GeneralSecurityException;

/**
 * Thrown when {@code BIOMETRY_CURRENT_SET} enrollment invalidation was requested but the device
 * Keymaster/TEE rejects {@code setInvalidatedByBiometricEnrollment(true)}.
 */
final class BiometricBindingUnavailableException extends GeneralSecurityException {

    static final String DEFAULT_MESSAGE = "Biometric enrollment binding unavailable on this device";

    BiometricBindingUnavailableException(Throwable cause) {
        super(DEFAULT_MESSAGE, cause);
    }

    BiometricBindingUnavailableException() {
        super(DEFAULT_MESSAGE);
    }
}

package ee.forgr.biometric;

import android.os.Build;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.ProviderException;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;

/** Maps Android Keystore {@link KeyInfo} and enrollment-binding key generation policy. */
final class KeystoreKeySecurityHelper {

    static final int PLUGIN_ERROR_BIOMETRIC_BINDING_UNAVAILABLE = 22;

    static final int KEY_SECURITY_SOFTWARE = 0;
    static final int KEY_SECURITY_TRUSTED_ENVIRONMENT = 1;
    static final int KEY_SECURITY_STRONG_BOX = 2;
    static final int KEY_SECURITY_UNKNOWN = 3;

    enum EnrollmentBindingFailureAction {
        RETHROW,
        RETRY_WITHOUT_ENROLLMENT_INVALIDATION,
        FAIL_CLOSED
    }

    private KeystoreKeySecurityHelper() {}

    static EnrollmentBindingFailureAction resolveEnrollmentBindingFailure(
        boolean invalidatedByEnrollmentRequested,
        boolean allowBiometricBindingDowngrade
    ) {
        if (!invalidatedByEnrollmentRequested) {
            return EnrollmentBindingFailureAction.RETHROW;
        }
        if (allowBiometricBindingDowngrade) {
            return EnrollmentBindingFailureAction.RETRY_WITHOUT_ENROLLMENT_INVALIDATION;
        }
        return EnrollmentBindingFailureAction.FAIL_CLOSED;
    }

    static void handleProviderExceptionOnKeyGeneration(
        boolean invalidatedByEnrollmentRequested,
        boolean allowBiometricBindingDowngrade,
        ProviderException cause,
        Runnable deletePartialKey
    ) throws GeneralSecurityException {
        if (deletePartialKey != null) {
            deletePartialKey.run();
        }
        switch (resolveEnrollmentBindingFailure(invalidatedByEnrollmentRequested, allowBiometricBindingDowngrade)) {
            case RETRY_WITHOUT_ENROLLMENT_INVALIDATION:
                throw new EnrollmentBindingRetryWithoutInvalidationSignal(cause);
            case FAIL_CLOSED:
                throw new BiometricBindingUnavailableException(cause);
            case RETHROW:
            default:
                throw new GeneralSecurityException("Keystore key generation failed", cause);
        }
    }

    static int readSecretKeySecurityLevel(SecretKey key) throws GeneralSecurityException {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            return mapKeyInfoSecurityLevel(info.isInsideSecureHardware(), api31SecurityLevel(info));
        } catch (ProviderException e) {
            return KEY_SECURITY_UNKNOWN;
        }
    }

    static int readPrivateKeySecurityLevel(PrivateKey privateKey) throws GeneralSecurityException {
        try {
            java.security.KeyFactory factory = java.security.KeyFactory.getInstance(privateKey.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) factory.getKeySpec(privateKey, KeyInfo.class);
            return mapKeyInfoSecurityLevel(info.isInsideSecureHardware(), api31SecurityLevel(info));
        } catch (ProviderException e) {
            return KEY_SECURITY_UNKNOWN;
        }
    }

    static boolean readSecretKeyEnrollmentInvalidated(SecretKey key) throws GeneralSecurityException {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return false;
        }
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            return info.isInvalidatedByBiometricEnrollment();
        } catch (ProviderException e) {
            return false;
        }
    }

    static boolean readPrivateKeyEnrollmentInvalidated(PrivateKey privateKey) throws GeneralSecurityException {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return false;
        }
        try {
            java.security.KeyFactory factory = java.security.KeyFactory.getInstance(privateKey.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) factory.getKeySpec(privateKey, KeyInfo.class);
            return info.isInvalidatedByBiometricEnrollment();
        } catch (ProviderException e) {
            return false;
        }
    }

    /**
     * When a write requests BIOMETRY_CURRENT_SET without downgrade permission, an existing key that
     * was created without enrollment invalidation must be regenerated instead of reused.
     */
    static boolean shouldRegenerateDowngradedEnrollmentKey(
        int requestedAccessControl,
        boolean allowBiometricBindingDowngrade,
        boolean keyInvalidatedByEnrollment
    ) {
        if (requestedAccessControl != 1) {
            return false;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return false;
        }
        if (allowBiometricBindingDowngrade) {
            return false;
        }
        return !keyInvalidatedByEnrollment;
    }

    static int mapKeyInfoSecurityLevel(boolean insideSecureHardware, Integer securityLevelApiS) {
        return mapKeyInfoSecurityLevel(insideSecureHardware, false, securityLevelApiS);
    }

    static int mapKeyInfoSecurityLevel(boolean insideSecureHardware, boolean strongBoxBacked, Integer securityLevelApiS) {
        if (securityLevelApiS != null) {
            if (securityLevelApiS == KeyProperties.SECURITY_LEVEL_STRONGBOX) {
                return KEY_SECURITY_STRONG_BOX;
            }
            if (securityLevelApiS == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) {
                return KEY_SECURITY_TRUSTED_ENVIRONMENT;
            }
            if (securityLevelApiS == KeyProperties.SECURITY_LEVEL_SOFTWARE) {
                return KEY_SECURITY_SOFTWARE;
            }
            return KEY_SECURITY_UNKNOWN;
        }
        if (strongBoxBacked) {
            return KEY_SECURITY_STRONG_BOX;
        }
        if (insideSecureHardware) {
            return KEY_SECURITY_TRUSTED_ENVIRONMENT;
        }
        return KEY_SECURITY_SOFTWARE;
    }

    private static Integer api31SecurityLevel(KeyInfo info) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return info.getSecurityLevel();
        }
        return null;
    }

    /**
     * Unchecked signal used internally to retry key generation without enrollment invalidation
     * when {@code allowBiometricBindingDowngrade} is true.
     */
    static final class EnrollmentBindingRetryWithoutInvalidationSignal extends RuntimeException {

        EnrollmentBindingRetryWithoutInvalidationSignal(Throwable cause) {
            super(cause);
        }
    }
}

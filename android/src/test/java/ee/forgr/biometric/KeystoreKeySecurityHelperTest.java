package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;

import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.ProviderException;
import org.junit.Test;

public class KeystoreKeySecurityHelperTest {

    @Test
    public void resolveEnrollmentBindingFailure_failClosedByDefault() {
        assertEquals(
            KeystoreKeySecurityHelper.EnrollmentBindingFailureAction.FAIL_CLOSED,
            KeystoreKeySecurityHelper.resolveEnrollmentBindingFailure(true, false)
        );
    }

    @Test
    public void resolveEnrollmentBindingFailure_optInDowngrade() {
        assertEquals(
            KeystoreKeySecurityHelper.EnrollmentBindingFailureAction.RETRY_WITHOUT_ENROLLMENT_INVALIDATION,
            KeystoreKeySecurityHelper.resolveEnrollmentBindingFailure(true, true)
        );
    }

    @Test
    public void resolveEnrollmentBindingFailure_rethrowWhenNotRequested() {
        assertEquals(
            KeystoreKeySecurityHelper.EnrollmentBindingFailureAction.RETHROW,
            KeystoreKeySecurityHelper.resolveEnrollmentBindingFailure(false, false)
        );
    }

    @Test
    public void handleProviderExceptionOnKeyGeneration_failClosedThrowsDistinctError() {
        try {
            KeystoreKeySecurityHelper.handleProviderExceptionOnKeyGeneration(true, false, new ProviderException("oem"), null);
            throw new AssertionError("Expected BiometricBindingUnavailableException");
        } catch (BiometricBindingUnavailableException e) {
            assertEquals(BiometricBindingUnavailableException.DEFAULT_MESSAGE, e.getMessage());
        } catch (GeneralSecurityException e) {
            throw new AssertionError("Unexpected exception type: " + e);
        }
    }

    @Test
    public void handleProviderExceptionOnKeyGeneration_downgradeSignalsRetry() {
        try {
            KeystoreKeySecurityHelper.handleProviderExceptionOnKeyGeneration(true, true, new ProviderException("oem"), null);
            throw new AssertionError("Expected retry signal");
        } catch (KeystoreKeySecurityHelper.EnrollmentBindingRetryWithoutInvalidationSignal expected) {
            // expected
        } catch (GeneralSecurityException e) {
            throw new AssertionError("Unexpected exception type: " + e);
        }
    }

    @Test
    public void mapKeyInfoSecurityLevel_api31StrongBox() {
        assertEquals(
            KeystoreKeySecurityHelper.KEY_SECURITY_STRONG_BOX,
            KeystoreKeySecurityHelper.mapKeyInfoSecurityLevel(false, false, KeyProperties.SECURITY_LEVEL_STRONG_BOX)
        );
    }

    @Test
    public void mapKeyInfoSecurityLevel_api31TrustedEnvironment() {
        assertEquals(
            KeystoreKeySecurityHelper.KEY_SECURITY_TRUSTED_ENVIRONMENT,
            KeystoreKeySecurityHelper.mapKeyInfoSecurityLevel(false, false, KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
        );
    }

    @Test
    public void mapKeyInfoSecurityLevel_legacyInsideSecureHardware() {
        assertEquals(
            KeystoreKeySecurityHelper.KEY_SECURITY_TRUSTED_ENVIRONMENT,
            KeystoreKeySecurityHelper.mapKeyInfoSecurityLevel(true, false, null)
        );
    }

    @Test
    public void mapKeyInfoSecurityLevel_legacyStrongBoxBacked() {
        assertEquals(
            KeystoreKeySecurityHelper.KEY_SECURITY_STRONG_BOX,
            KeystoreKeySecurityHelper.mapKeyInfoSecurityLevel(false, true, null)
        );
    }

    @Test
    public void mapKeyInfoSecurityLevel_legacySoftware() {
        assertEquals(
            KeystoreKeySecurityHelper.KEY_SECURITY_SOFTWARE,
            KeystoreKeySecurityHelper.mapKeyInfoSecurityLevel(false, false, null)
        );
    }
}

package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.ProviderException;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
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
            KeystoreKeySecurityHelper.mapKeyInfoSecurityLevel(false, false, KeyProperties.SECURITY_LEVEL_STRONGBOX)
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

    @Test
    public void shouldRegenerateDowngradedEnrollmentKey_whenCurrentSetWithoutDowngrade() {
        assertTrue(KeystoreKeySecurityHelper.shouldRegenerateDowngradedEnrollmentKey(1, false, false));
    }

    @Test
    public void shouldRegenerateDowngradedEnrollmentKey_skipsWhenDowngradeAllowed() {
        assertFalse(KeystoreKeySecurityHelper.shouldRegenerateDowngradedEnrollmentKey(1, true, false));
    }

    @Test
    public void shouldRegenerateDowngradedEnrollmentKey_skipsWhenKeyAlreadyBound() {
        assertFalse(KeystoreKeySecurityHelper.shouldRegenerateDowngradedEnrollmentKey(1, false, true));
    }

    @Test
    public void shouldRegenerateDowngradedEnrollmentKey_skipsForBiometryAny() {
        assertFalse(KeystoreKeySecurityHelper.shouldRegenerateDowngradedEnrollmentKey(2, false, false));
    }
}

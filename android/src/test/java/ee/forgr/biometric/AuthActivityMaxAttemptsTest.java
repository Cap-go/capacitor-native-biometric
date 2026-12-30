package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Intent;
import androidx.biometric.BiometricPrompt;
import androidx.fragment.app.FragmentActivity;
import java.util.concurrent.Executor;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowActivity;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34, shadows = AuthActivityMaxAttemptsTest.PromptShadow.class, instrumentedPackages = "androidx.biometric")
public class AuthActivityMaxAttemptsTest {

    @Implements(value = BiometricPrompt.class, isInAndroidSdk = false)
    public static class PromptShadow {

        static BiometricPrompt.AuthenticationCallback callback;
        static boolean cancelled;

        @Implementation
        protected void __constructor__(FragmentActivity activity, Executor executor, BiometricPrompt.AuthenticationCallback listener) {
            callback = listener;
            cancelled = false;
        }

        @Implementation
        protected void authenticate(BiometricPrompt.PromptInfo info) {}

        @Implementation
        protected void cancelAuthentication() {
            cancelled = true;
            callback.onAuthenticationError(BiometricPrompt.ERROR_CANCELED, "Cancelled");
        }
    }

    @Test
    public void fallbackLeavesRetriesToAndroidWhenLimitIsOmitted() {
        Intent intent = new Intent().putExtra("useFallback", true);
        AuthActivity activity = Robolectric.buildActivity(AuthActivity.class, intent).get();
        activity.startAuthentication();
        PromptShadow.callback.onAuthenticationFailed();
        assertFalse(PromptShadow.cancelled);
        assertFalse(activity.isFinishing());
    }

    @Test
    public void explicitDeviceCredentialAlsoLeavesRetriesToAndroid() {
        Intent intent = new Intent().putExtra("allowedBiometryTypes", new int[] { 3, 7 });
        AuthActivity activity = Robolectric.buildActivity(AuthActivity.class, intent).get();
        activity.startAuthentication();
        PromptShadow.callback.onAuthenticationFailed();
        assertFalse(PromptShadow.cancelled);
        assertFalse(activity.isFinishing());
    }

    @Test
    public void fallbackHonorsExplicitSingleAttempt() {
        Intent intent = new Intent().putExtra("useFallback", true).putExtra("maxAttempts", 1);
        assertSingleAttempt(intent);
    }

    @Test
    public void biometricOnlyPromptStillDefaultsToOneAttempt() {
        Intent intent = new Intent().putExtra("useFallback", true).putExtra("allowedBiometryTypes", new int[] { 3 });
        assertSingleAttempt(intent);
    }

    private void assertSingleAttempt(Intent intent) {
        AuthActivity activity = Robolectric.buildActivity(AuthActivity.class, intent).get();
        activity.startAuthentication();
        PromptShadow.callback.onAuthenticationFailed();
        assertTrue(PromptShadow.cancelled);
        ShadowActivity shadow = Shadow.extract(activity);
        assertEquals("10", shadow.getResultIntent().getStringExtra("errorCode"));
    }

    @Test
    public void reachingAttemptLimitCancelsPromptAndKeepsFailureResult() {
        Intent intent = new Intent().putExtra("maxAttempts", 2);
        AuthActivity activity = Robolectric.buildActivity(AuthActivity.class, intent).get();
        activity.startAuthentication();
        PromptShadow.callback.onAuthenticationFailed();
        assertFalse(PromptShadow.cancelled);
        assertFalse(activity.isFinishing());

        PromptShadow.callback.onAuthenticationFailed();
        assertTrue(PromptShadow.cancelled);
        assertTrue(activity.isFinishing());
        ShadowActivity shadow = Shadow.extract(activity);
        Intent result = shadow.getResultIntent();
        assertEquals("error", result.getStringExtra("result"));
        assertEquals("10", result.getStringExtra("errorCode"));
        assertEquals("Too many failed attempts", result.getStringExtra("errorDetails"));
    }
}

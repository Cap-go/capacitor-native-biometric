package ee.forgr.biometric;

import android.content.Intent;
import androidx.biometric.BiometricPrompt;
import com.getcapacitor.PluginCall;

/**
 * Forwards optional {@code confirmationRequired} from a plugin call to {@link AuthActivity}.
 */
final class ConfirmationRequiredIntentExtra {

    static final String KEY = "confirmationRequired";

    private ConfirmationRequiredIntentExtra() {}

    static void putFromPluginCall(PluginCall call, Intent intent) {
        putIfPresent(intent, call.getBoolean(KEY));
    }

    static void putIfPresent(Intent intent, Boolean confirmationRequired) {
        if (confirmationRequired != null) {
            intent.putExtra(KEY, confirmationRequired);
        }
    }

    static void applyToPromptInfoBuilder(Intent intent, BiometricPrompt.PromptInfo.Builder builder) {
        if (intent.hasExtra(KEY)) {
            builder.setConfirmationRequired(intent.getBooleanExtra(KEY, true));
        }
    }
}

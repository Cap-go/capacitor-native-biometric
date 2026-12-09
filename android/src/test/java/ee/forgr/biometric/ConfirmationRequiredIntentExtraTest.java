package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Intent;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 30)
public class ConfirmationRequiredIntentExtraTest {

    @Test
    public void putIfPresent_setsExtraWhenValueProvided() {
        Intent intent = new Intent();
        ConfirmationRequiredIntentExtra.putIfPresent(intent, false);
        assertTrue(intent.hasExtra(ConfirmationRequiredIntentExtra.KEY));
        assertFalse(intent.getBooleanExtra(ConfirmationRequiredIntentExtra.KEY, true));
    }

    @Test
    public void putIfPresent_leavesExtraAbsentWhenNull() {
        Intent intent = new Intent();
        ConfirmationRequiredIntentExtra.putIfPresent(intent, null);
        assertFalse(intent.hasExtra(ConfirmationRequiredIntentExtra.KEY));
    }

    private static BiometricPrompt.PromptInfo.Builder newPromptInfoBuilder() {
        return new BiometricPrompt.PromptInfo.Builder()
            .setTitle("Test")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel");
    }

    @Test
    public void applyToPromptInfoBuilder_setsConfirmationWhenExtraPresent() {
        Intent intent = new Intent();
        intent.putExtra(ConfirmationRequiredIntentExtra.KEY, false);
        BiometricPrompt.PromptInfo.Builder builder = newPromptInfoBuilder();
        ConfirmationRequiredIntentExtra.applyToPromptInfoBuilder(intent, builder);
        BiometricPrompt.PromptInfo info = builder.build();
        assertFalse(info.isConfirmationRequired());
    }

    @Test
    public void applyToPromptInfoBuilder_skipsWhenExtraAbsent() {
        Intent intent = new Intent();
        BiometricPrompt.PromptInfo.Builder builder = newPromptInfoBuilder();
        ConfirmationRequiredIntentExtra.applyToPromptInfoBuilder(intent, builder);
        BiometricPrompt.PromptInfo info = builder.build();
        assertTrue(info.isConfirmationRequired());
    }

    @Test
    public void key_matchesAuthActivityExtraName() {
        assertEquals("confirmationRequired", ConfirmationRequiredIntentExtra.KEY);
    }
}

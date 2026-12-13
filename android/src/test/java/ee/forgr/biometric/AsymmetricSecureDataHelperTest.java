package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class AsymmetricSecureDataHelperTest {

    @Test
    public void resolveActiveAsymmetricAlias_usesDefaultWhenNoOverride() throws GeneralSecurityException, IOException {
        Context context = ApplicationProvider.getApplicationContext();
        String storageKey = "unit.test.alias";
        assertEquals(
            AsymmetricSecureDataHelper.asymmetricAlias(storageKey),
            AsymmetricSecureDataHelper.resolveActiveAsymmetricAlias(context, storageKey)
        );
    }

    @Test
    public void resolveActiveAsymmetricAlias_usesPrefWhenPendingExistsInKeystore() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        String storageKey = "unit.test.pref";
        String pending = AsymmetricSecureDataHelper.asymmetricPendingAlias(storageKey);
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        assertFalse(ks.containsAlias(pending));
        context
            .getSharedPreferences("NativeBiometricSharedPreferences", Context.MODE_PRIVATE)
            .edit()
            .putString(AsymmetricSecureDataHelper.asymmetricActiveAliasPrefsKey(storageKey), pending)
            .apply();
        assertEquals(
            AsymmetricSecureDataHelper.asymmetricAlias(storageKey),
            AsymmetricSecureDataHelper.resolveActiveAsymmetricAlias(context, storageKey)
        );
    }
}

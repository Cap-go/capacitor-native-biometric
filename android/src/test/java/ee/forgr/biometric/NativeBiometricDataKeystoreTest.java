package ee.forgr.biometric;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class NativeBiometricDataKeystoreTest {

    private SharedPreferences prefs;

    @Before
    public void setUp() {
        Context context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences("NativeBiometricDataKeystoreTest", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @Test
    public void mayDeletePlainDataKeystoreAlias_falseWhilePlainPrefsRemain() {
        prefs.edit().putString("data_token", "cipher").commit();
        assertFalse(NativeBiometric.mayDeletePlainDataKeystoreAlias(prefs, "token"));
    }

    @Test
    public void mayDeletePlainDataKeystoreAlias_trueAfterPlainPrefsRemoved() {
        assertTrue(NativeBiometric.mayDeletePlainDataKeystoreAlias(prefs, "token"));
    }

    @Test
    public void mayDeletePlainDataKeystoreAlias_falseWhenPlainCredentialsUseAlias() {
        String alias = "NativeBiometricData_shared";
        prefs.edit().putString(LegacyItemCleanup.credentialUsernameKey(alias), "user").commit();
        assertFalse(NativeBiometric.mayDeletePlainDataKeystoreAlias(prefs, "shared"));
    }
}

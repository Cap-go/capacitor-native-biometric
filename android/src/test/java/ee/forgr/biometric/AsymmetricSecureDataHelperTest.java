package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class AsymmetricSecureDataHelperTest {

    @Test
    public void asymmetricPendingAlias_differsFromDefaultAlias() {
        String storageKey = "unit.test.alias";
        assertFalse(
            AsymmetricSecureDataHelper.asymmetricAlias(storageKey).equals(AsymmetricSecureDataHelper.asymmetricPendingAlias(storageKey))
        );
    }

    @Test
    public void asymmetricActiveAliasPrefsKey_isStable() {
        String storageKey = "key";
        assertEquals("secure_key_asymmetric_keystore_alias", AsymmetricSecureDataHelper.asymmetricActiveAliasPrefsKey(storageKey));
    }
}

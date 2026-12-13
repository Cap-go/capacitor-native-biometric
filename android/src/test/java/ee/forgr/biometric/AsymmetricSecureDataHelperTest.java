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
    public void stagingKeystoreAlias_doesNotCollideWithUserKeySuffix() {
        String userKey = "data_x__pending";
        assertFalse(
            AsymmetricSecureDataHelper.asymmetricAlias(userKey).equals(AsymmetricSecureDataHelper.asymmetricStagingKeystoreAlias("data_x"))
        );
    }

    @Test
    public void legacyPendingAlias_collidesWithAnotherStorageKeysDefaultAlias() {
        assertEquals(
            AsymmetricSecureDataHelper.legacyAsymmetricPendingAlias("foo"),
            AsymmetricSecureDataHelper.asymmetricAlias("foo__pending")
        );
    }

    @Test
    public void asymmetricActiveAliasPrefsKey_usesDedicatedMetadataNamespace() {
        String storageKey = "key";
        assertEquals("asymmetric_key", AsymmetricSecureDataHelper.asymmetricActiveAliasPrefsKey(storageKey));
    }

    @Test
    public void asymmetricAliasMetadataKey_doesNotCollideWithUsernamePrefForAnotherServer() {
        String storageKey = "data_foo-username";
        String usernamePrefForOtherServer = "NativeBiometricAsymmetricAlias_data_foo" + "-username";
        assertFalse(AsymmetricSecureDataHelper.asymmetricActiveAliasPrefsKey(storageKey).equals(usernamePrefForOtherServer));
    }

    @Test
    public void legacyAsymmetricAliasPrefsKey_collidesWithCiphertextKeyForSuffixedStorageKey() {
        assertEquals(AsymmetricSecureDataHelper.legacyAsymmetricActiveAliasPrefsKey("foo"), "secure_" + "foo_asymmetric_keystore_alias");
    }
}

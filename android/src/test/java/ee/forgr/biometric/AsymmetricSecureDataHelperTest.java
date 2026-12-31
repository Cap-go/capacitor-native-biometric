package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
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

    @Test
    public void asymmetricAlias_usesExpectedPrefix() {
        assertEquals("NativeBiometricAsymmetric_data_mykey", AsymmetricSecureDataHelper.asymmetricAlias("data_mykey"));
    }

    @Test
    public void hasAsymmetricPayloadLayout_matchesMinimalAndNonEmptyRsa2048Blobs() {
        assertTrue(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(buildBlob(256, 16)));
        assertTrue(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(buildBlob(256, 32)));
    }

    @Test
    public void hasAsymmetricPayloadLayout_rejectsTruncatedAndSymmetricBlobs() {
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout((byte[]) null));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(new byte[0]));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(new byte[40]));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(new byte[64]));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(buildBlob(256, 15)));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(buildBlob(0, 32)));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(buildBlob(128, 32)));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(buildBlob(255, 32)));
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPayloadLayout(buildBlob(257, 32)));
    }

    private static byte[] buildBlob(int wrappedKeyLength, int ciphertextLength) {
        return ByteBuffer.allocate(12 + 2 + 256 + ciphertextLength)
            .put(new byte[12])
            .putShort((short) wrappedKeyLength)
            .put(new byte[256 + ciphertextLength])
            .array();
    }
}

package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
import org.junit.Test;

public class AsymmetricSecureDataHelperTest {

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

package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class LegacyItemCleanupTest {

    private SharedPreferences prefs;

    @Before
    public void setUp() {
        Context context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences("LegacyItemCleanupTest", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @Test
    public void migrationWrite_replacesPlainCredentialsInOneCommit() {
        prefs.edit().putString("example.com-username", "u").putString("example.com-password", "p").commit();

        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_example.com", "ciphertext");
        LegacyItemCleanup.removeCredentials(prefs, editor, "example.com");
        editor.commit();

        assertEquals("ciphertext", prefs.getString("secure_example.com", null));
        assertNull(prefs.getString("example.com-username", null));
        assertNull(prefs.getString("example.com-password", null));
    }

    @Test
    public void migrationWrite_replacesPlainDataInOneCommit() {
        prefs.edit().putString("data_token", "plain").commit();

        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.removeData(prefs, editor, "data_token");
        editor.commit();

        assertEquals("ciphertext", prefs.getString("secure_data_token", null));
        assertNull(prefs.getString("data_token", null));
    }

    @Test
    public void failedProtectedWrite_leavesSingleCopy() {
        prefs.edit().putString("example.com-username", "u").putString("example.com-password", "p").commit();

        // The protected write failed, so the editor is never committed and cleanup is never queued.
        assertFalse(LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS));
        assertNotNull(prefs.getString("example.com-username", null));
        assertNull(prefs.getString("secure_example.com", null));
    }

    @Test
    public void read_removesPlainCredentialsWhenProtectedCopyExists() {
        prefs
            .edit()
            .putString("example.com-username", "u")
            .putString("example.com-password", "p")
            .putString("secure_example.com", "ciphertext")
            .commit();

        assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));

        assertNull(prefs.getString("example.com-username", null));
        assertNull(prefs.getString("example.com-password", null));
        assertEquals("ciphertext", prefs.getString("secure_example.com", null));
    }

    @Test
    public void read_removesPlainDataWhenProtectedCopyExists() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("data_token", "plain").putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_DATA);
        seed.commit();

        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));

        assertNull(prefs.getString("data_token", null));
        assertEquals("ciphertext", prefs.getString("secure_data_token", null));
    }

    @Test
    public void plainReadCheck_blocksButKeepsPlainCredentialsWhenProtectedCopyExists() {
        prefs
            .edit()
            .putString("example.com-username", "u")
            .putString("example.com-password", "p")
            .putString("secure_example.com", "ciphertext")
            .commit();

        // The protected copy may be undecryptable (invalidated key), so the plain read check never removes anything.
        assertTrue(LegacyItemCleanup.isPlainCredentialsReadBlocked(prefs, "example.com"));
        assertTrue(LegacyItemCleanup.isPlainCredentialsReadBlocked(prefs, "example.com"));

        assertEquals("u", prefs.getString("example.com-username", null));
        assertEquals("p", prefs.getString("example.com-password", null));
        assertEquals("ciphertext", prefs.getString("secure_example.com", null));
    }

    @Test
    public void plainReadCheck_blocksButKeepsPlainDataWhenProtectedCopyExists() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("data_token", "plain").putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_DATA);
        seed.commit();

        assertTrue(LegacyItemCleanup.isPlainDataReadBlocked(prefs, "data_token"));

        assertEquals("plain", prefs.getString("data_token", null));
        assertEquals("ciphertext", prefs.getString("secure_data_token", null));
    }

    @Test
    public void plainReadCheck_allowsPlainReadWithoutProtectedCopy() {
        prefs
            .edit()
            .putString("example.com-username", "u")
            .putString("example.com-password", "p")
            .putString("data_token", "plain")
            .commit();

        assertFalse(LegacyItemCleanup.isPlainCredentialsReadBlocked(prefs, "example.com"));
        assertFalse(LegacyItemCleanup.isPlainDataReadBlocked(prefs, "data_token"));
        assertEquals("u", prefs.getString("example.com-username", null));
        assertEquals("plain", prefs.getString("data_token", null));
    }

    @Test
    public void verifiedProtectedDataRead_marksUnmarkedEarlierReleasePayloadAndRemovesPlainData() {
        prefs.edit().putString("data_token", "plain").putString("secure_data_token", "cipher").commit();
        // Unmarked data_ payloads are not trusted before a read.
        assertFalse(LegacyItemCleanup.isPlainDataReadBlocked(prefs, "data_token"));

        LegacyItemCleanup.dropDataAfterVerifiedProtectedRead(prefs, "data_token", "cipher");

        assertNull(prefs.getString("data_token", null));
        assertEquals("cipher", prefs.getString("secure_data_token", null));
        assertEquals(LegacyItemCleanup.OWNER_DATA, prefs.getInt(LegacyItemCleanup.ownerKey("data_token"), 0));
    }

    @Test
    public void verifiedProtectedDataRead_keepsPlainDataWhenPayloadChangedSinceRead() {
        prefs.edit().putString("data_token", "plain").putString("secure_data_token", "newer-cipher").commit();

        LegacyItemCleanup.dropDataAfterVerifiedProtectedRead(prefs, "data_token", "cipher");

        assertEquals("plain", prefs.getString("data_token", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token")));
    }

    @Test
    public void verifiedProtectedDataRead_keepsPlainDataWhenPayloadBelongsToCredentials() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("data_token", "plain").putString("secure_data_token", "cipher");
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();

        LegacyItemCleanup.dropDataAfterVerifiedProtectedRead(prefs, "data_token", "cipher");

        assertEquals("plain", prefs.getString("data_token", null));
        assertEquals(LegacyItemCleanup.OWNER_CREDENTIALS, prefs.getInt(LegacyItemCleanup.ownerKey("data_token"), 0));
    }

    @Test
    public void verifiedProtectedDataRead_keepsPlainCredentialHalf() {
        prefs
            .edit()
            .putString("data_x-username", "plain")
            .putString("secure_data_x-username", "u")
            .putString("secure_data_x-password", "p")
            .commit();

        LegacyItemCleanup.dropDataAfterVerifiedProtectedRead(prefs, "data_x-username", "u");

        assertEquals("plain", prefs.getString("data_x-username", null));
        assertEquals("u", prefs.getString("secure_data_x-username", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_x-username")));
    }

    @Test
    public void read_keepsPlainItemsWhenNoProtectedCopy() {
        prefs
            .edit()
            .putString("example.com-username", "u")
            .putString("example.com-password", "p")
            .putString("data_token", "plain")
            .commit();

        assertFalse(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));

        assertEquals("u", prefs.getString("example.com-username", null));
        assertEquals("p", prefs.getString("example.com-password", null));
        assertEquals("plain", prefs.getString("data_token", null));
    }

    @Test
    public void cleanup_doesNotTouchOtherServers() {
        prefs
            .edit()
            .putString("other.com-username", "u2")
            .putString("other.com-password", "p2")
            .putString("secure_example.com", "c")
            .commit();

        LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com");

        assertEquals("u2", prefs.getString("other.com-username", null));
        assertEquals("p2", prefs.getString("other.com-password", null));
    }

    @Test
    public void plainWrite_removesProtectedEntriesInOneCommit() {
        prefs
            .edit()
            .putString("secure_example.com", "ciphertext")
            .putInt("secure_example.com_validity", 5)
            .putInt("secure_example.com_access_control", 2)
            .commit();

        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("example.com-username", "u2");
        LegacyItemCleanup.removeProtected(prefs, editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();

        assertEquals("u2", prefs.getString("example.com-username", null));
        assertNull(prefs.getString("secure_example.com", null));
        assertFalse(prefs.contains("secure_example.com_validity"));
        assertFalse(prefs.contains("secure_example.com_access_control"));
    }

    @Test
    public void read_ignoresNonStringMetadataEntries() {
        prefs.edit().putInt("secure_data_token_access_control", 2).putString("data_token_access_control", "plain").commit();

        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token_access_control"));
        assertEquals("plain", prefs.getString("data_token_access_control", null));
    }

    @Test
    public void ambiguousCredentialServers_areNotCleaned() {
        prefs
            .edit()
            .putString("data_accounts", "plain-data")
            .putString("data_accounts-username", "plain")
            .putString("secure_data_accounts", "ciphertext")
            .commit();

        assertFalse(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "data_accounts"));
        assertEquals("plain", prefs.getString("data_accounts-username", null));
    }

    @Test
    public void credentialCleanup_preservesSingleAmbiguousDataPrefixedDashField() {
        prefs.edit().putString("data_accounts-username", "data-value").commit();

        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_data_accounts", "ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_accounts", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_accounts");
        editor.commit();

        assertEquals("data-value", prefs.getString("data_accounts-username", null));
    }

    @Test
    public void credentialCleanup_preservesAmbiguousDataPrefixedPairWithoutOwnerMarker() {
        prefs.edit().putString("data_accounts-username", "u").putString("data_accounts-password", "p").commit();

        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_accounts");
        editor.commit();

        assertEquals("u", prefs.getString("data_accounts-username", null));
        assertEquals("p", prefs.getString("data_accounts-password", null));
    }

    @Test
    public void credentialCleanup_removesPlainCredentialPairOnDataPrefixedServerWhenOwnerMarked() {
        prefs.edit().putString("data_accounts-username", "u").putString("data_accounts-password", "p").commit();

        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        LegacyItemCleanup.markOwner(editor, "data_accounts", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.markOwner(editor, LegacyItemCleanup.credentialUsernameKey("data_accounts"), LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.markOwner(editor, LegacyItemCleanup.credentialPasswordKey("data_accounts"), LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_accounts");
        editor.commit();

        assertNull(prefs.getString("data_accounts-username", null));
        assertNull(prefs.getString("data_accounts-password", null));
    }

    @Test
    public void credentialCleanup_preservesAmbiguousDataFieldsWhenOnlySecureOwnerMarkerPending() {
        prefs
            .edit()
            .putString("data_token", "plain-data")
            .putString("data_token-username", "u")
            .putString("data_token-password", "p")
            .commit();

        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_token");
        editor.commit();

        assertEquals("plain-data", prefs.getString("data_token", null));
        assertEquals("u", prefs.getString("data_token-username", null));
        assertEquals("p", prefs.getString("data_token-password", null));
        assertEquals("ciphertext", prefs.getString("secure_data_token", null));
    }

    @Test
    public void dataCleanup_keepsCredentialEntriesOfDataPrefixedServer() {
        prefs
            .edit()
            .putString("data_accounts-username", "u")
            .putString("data_accounts-password", "p")
            .putString("secure_data_accounts-username", "ciphertext")
            .commit();

        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeData(prefs, editor, "data_accounts-username");
        editor.commit();
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_accounts-username"));

        assertEquals("u", prefs.getString("data_accounts-username", null));
        assertEquals("p", prefs.getString("data_accounts-password", null));
    }

    @Test
    public void dataCleanup_removesDashSuffixedKeyWithoutCredentialSibling() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("data_user-password", "plain").putString("secure_data_user-password", "ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_user-password", LegacyItemCleanup.OWNER_DATA);
        seed.commit();

        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_user-password"));
        assertNull(prefs.getString("data_user-password", null));
    }

    @Test
    public void plainWrite_keepsOtherPayloadStoredUnderMetadataLikeName() {
        prefs
            .edit()
            .putString("secure_data_token", "ciphertext")
            .putInt("secure_data_token_access_control", 2)
            .putString("secure_data_token_validity", "other-payload")
            .commit();
        SharedPreferences.Editor mark = prefs.edit();
        LegacyItemCleanup.markOwner(mark, "data_token", LegacyItemCleanup.OWNER_DATA);
        mark.commit();

        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeProtected(prefs, editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.commit();

        assertNull(prefs.getString("secure_data_token", null));
        assertFalse(prefs.contains("secure_data_token_access_control"));
        assertEquals("other-payload", prefs.getString("secure_data_token_validity", null));
    }

    @Test
    public void ambiguousCredentialServer_isDetected() {
        assertFalse(LegacyItemCleanup.isCredentialServerAmbiguous(prefs, "data_example"));
        prefs.edit().putString("data_token", "plain-data").commit();
        assertTrue(LegacyItemCleanup.isCredentialServerAmbiguous(prefs, "data_token"));
        assertFalse(LegacyItemCleanup.isCredentialServerAmbiguous("example.com"));
    }

    @Test
    public void dataPrefixedCredentialServer_retiresProtectedOnPlainCredentialWrite() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_data_example", "ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_example", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();

        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("data_example-username", "u");
        editor.putString("data_example-password", "p");
        LegacyItemCleanup.removeProtected(prefs, editor, "data_example", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();

        assertNull(prefs.getString("secure_data_example", null));
        assertEquals("u", prefs.getString("data_example-username", null));
    }

    @Test
    public void dataPrefixedCredentialServer_retiresPlainPairWhenNoPlainDataSlotCollision() {
        prefs.edit().putString("data_example-username", "u").putString("data_example-password", "p").commit();
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_example", "ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_example", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.markOwner(editor, LegacyItemCleanup.credentialUsernameKey("data_example"), LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.markOwner(editor, LegacyItemCleanup.credentialPasswordKey("data_example"), LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_example");
        editor.commit();
        assertNull(prefs.getString("data_example-username", null));
        assertNull(prefs.getString("data_example-password", null));
        assertEquals("ciphertext", prefs.getString("secure_data_example", null));
    }

    @Test
    public void dataPrefixedCredentialServer_retiresPlainPairDespitePlainDataAtServerSlot() {
        prefs
            .edit()
            .putString("data_token", "plain-data")
            .putString("data_token-username", "u")
            .putString("data_token-password", "p")
            .commit();
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.markOwner(editor, LegacyItemCleanup.credentialUsernameKey("data_token"), LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.markOwner(editor, LegacyItemCleanup.credentialPasswordKey("data_token"), LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_token");
        editor.commit();
        assertNull(prefs.getString("data_token-username", null));
        assertNull(prefs.getString("data_token-password", null));
        assertEquals("plain-data", prefs.getString("data_token", null));
        assertEquals("ciphertext", prefs.getString("secure_data_token", null));
    }

    @Test
    public void read_ignoresPlainCredentialsOfSecurePrefixedServer() {
        prefs
            .edit()
            .putString("example.com-username-username", "u1")
            .putString("example.com-username-password", "p1")
            .putString("secure_example.com-username", "u2")
            .putString("secure_example.com-password", "p2")
            .commit();

        assertFalse(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com-username"));
        assertEquals("u1", prefs.getString("example.com-username-username", null));
        assertEquals("p1", prefs.getString("example.com-username-password", null));
    }

    @Test
    public void securePrefixedCredentialServer_isAmbiguous() {
        assertTrue(LegacyItemCleanup.isCredentialServerAmbiguous("secure_example.com"));
    }

    @Test
    public void dataRead_keepsPlainDataWhenProtectedEntryBelongsToCredentials() {
        prefs.edit().putString("data_token", "plain").commit();
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_data_token", "credential-ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();

        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
        assertEquals("plain", prefs.getString("data_token", null));
    }

    @Test
    public void dataRead_removesPlainDataWhenProtectedEntryBelongsToData() {
        prefs.edit().putString("data_token", "plain").commit();
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.commit();

        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
        assertNull(prefs.getString("data_token", null));
    }

    @Test
    public void plainWrite_keepsProtectedEntryOwnedByOtherKind() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_data_token", "credential-ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();

        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeProtected(prefs, editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.commit();

        assertEquals("credential-ciphertext", prefs.getString("secure_data_token", null));
    }

    @Test
    public void ownerMarker_usesOwnNamespaceAndNeverCollidesWithPayloads() {
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_data_token", "token-ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.commit();

        String marker = LegacyItemCleanup.ownerKey("data_token");
        assertFalse(marker.startsWith("secure_"));
        assertFalse(marker.startsWith("data_"));
        assertFalse(marker.endsWith("-username"));
        assertFalse(marker.endsWith("-password"));
        assertEquals(LegacyItemCleanup.OWNER_DATA, prefs.getInt(marker, 0));
    }

    @Test
    public void payloadNamedLikeOldMarker_isNotOverwrittenByMarker() {
        // Key "data_token_owner" has its payload at secure_data_token_owner, the name the old marker used.
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("secure_data_token_owner", "other-key-ciphertext");
        editor.putString("secure_data_token", "token-ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        LegacyItemCleanup.markOwner(editor, "data_token_owner", LegacyItemCleanup.OWNER_DATA);
        editor.commit();

        assertEquals("other-key-ciphertext", prefs.getString("secure_data_token_owner", null));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "data_token_owner", LegacyItemCleanup.OWNER_DATA));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_DATA));
    }

    @Test
    public void removingProtected_dropsOwnMarkerButKeepsOtherKeysPayload() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_data_token", "token-ciphertext");
        seed.putString("secure_data_token_owner", "other-key-ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_DATA);
        seed.commit();

        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeProtected(prefs, editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.commit();

        assertNull(prefs.getString("secure_data_token", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token")));
        assertEquals("other-key-ciphertext", prefs.getString("secure_data_token_owner", null));
    }

    @Test
    public void removeOwner_removesOnlyMarker() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_data_token_owner", "other-key-ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_DATA);
        seed.commit();

        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeOwner(editor, "data_token");
        editor.commit();

        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token")));
        assertEquals("other-key-ciphertext", prefs.getString("secure_data_token_owner", null));
    }

    @Test
    public void unmarkedProtectedEntryUnderDataName_isNotTreatedAsData() {
        // Written by the previous release: credentials of server data_token, no owner marker.
        prefs.edit().putString("data_token", "plain-data").putString("secure_data_token", "credential-ciphertext").commit();

        assertFalse(LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_DATA));
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
        assertEquals("plain-data", prefs.getString("data_token", null));

        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("data_token", "plain-data-2");
        LegacyItemCleanup.removeProtected(prefs, editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.commit();
        assertEquals("credential-ciphertext", prefs.getString("secure_data_token", null));
    }

    @Test
    public void unmarkedProtectedEntryOfRegularServer_isStillOwnedByCredentials() {
        prefs
            .edit()
            .putString("example.com-username", "u")
            .putString("example.com-password", "p")
            .putString("secure_example.com", "ciphertext")
            .commit();

        assertTrue(LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS));
        assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));
        assertNull(prefs.getString("example.com-username", null));
    }

    @Test
    public void recordedOwner_winsOverSiblingHeuristic() {
        // Protected credentials for servers data_token-username and data_token-password look like a pair.
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_data_token-username", "ciphertext-a");
        seed.putString("secure_data_token-password", "ciphertext-b");
        LegacyItemCleanup.markOwner(seed, "data_token-username", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.markOwner(seed, "data_token-password", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();

        assertFalse(LegacyItemCleanup.hasProtected(prefs, "data_token-username", LegacyItemCleanup.OWNER_DATA));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "data_token-username", LegacyItemCleanup.OWNER_CREDENTIALS));
    }

    @Test
    public void recordedDataOwner_winsOverSiblingHeuristic() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_data_token-username", "ciphertext-a");
        seed.putString("secure_data_token-password", "ciphertext-b");
        LegacyItemCleanup.markOwner(seed, "data_token-username", LegacyItemCleanup.OWNER_DATA);
        seed.commit();

        assertTrue(LegacyItemCleanup.hasProtected(prefs, "data_token-username", LegacyItemCleanup.OWNER_DATA));
    }

    @Test
    public void unmarkedSiblingPair_isStillIgnoredAsPayload() {
        prefs.edit().putString("secure_example.com-username", "u").putString("secure_example.com-password", "p").commit();

        assertFalse(LegacyItemCleanup.hasProtected(prefs, "example.com-username", LegacyItemCleanup.OWNER_CREDENTIALS));
        assertFalse(LegacyItemCleanup.hasProtected(prefs, "example.com-username", LegacyItemCleanup.OWNER_DATA));
    }

    @Test
    public void plainCredentialsOfAliasNamedServer_blockAliasDeletion() {
        // Plain credentials for server NativeBiometricSecure_example.com use that name as their Keystore alias.
        prefs
            .edit()
            .putString("NativeBiometricSecure_example.com-username", "u")
            .putString("NativeBiometricSecure_example.com-password", "p")
            .commit();

        assertTrue(LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, "NativeBiometricSecure_example.com"));
        assertFalse(LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, "NativeBiometricSecure_other.com"));
        assertFalse(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, true, "example.com", "NativeBiometricSecure_example.com"));
    }

    @Test
    public void aliasUsedByPasswordEntryOnly_isStillInUse() {
        prefs.edit().putString("NativeBiometricAsymmetric_data_token-password", "p").commit();

        assertTrue(LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, "NativeBiometricAsymmetric_data_token"));
        assertFalse(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, true, "data_token", "NativeBiometricAsymmetric_data_token"));
    }

    @Test
    public void noProtectedEntry_neverDeletesAnAlias() {
        // Only plain credentials exist for example.com, so a plain write has no protected entry to replace.
        prefs.edit().putString("example.com-username", "u").putString("example.com-password", "p").commit();

        boolean owned = LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);

        assertFalse(owned);
        assertFalse(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "example.com", "NativeBiometricSecure_example.com"));
    }

    @Test
    public void ownedProtectedEntry_allowsDeletingAnUnusedAlias() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_DATA);
        seed.commit();

        boolean owned = LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_DATA);

        assertTrue(owned);
        assertTrue(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "data_token", "NativeBiometricSecure_data_token"));
    }

    @Test
    public void ownerlessSiblingPayloads_areNotOwnedByDataSoTheirKeysStay() {
        // Protected credentials of servers data_token-username and data_token-password from the previous release.
        prefs
            .edit()
            .putString("secure_data_token-username", "ciphertext-a")
            .putString("secure_data_token-password", "ciphertext-b")
            .commit();

        boolean owned = LegacyItemCleanup.hasProtected(prefs, "data_token-username", LegacyItemCleanup.OWNER_DATA);

        assertFalse(owned);
        assertFalse(
            LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "data_token-username", "NativeBiometricSecure_data_token-username")
        );
    }

    @Test
    public void ownerlessDataNamedPayload_isNotOwnedByDataSoItsKeysStay() {
        prefs.edit().putString("secure_data_token", "credential-ciphertext").commit();

        boolean owned = LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_DATA);

        assertFalse(owned);
        assertFalse(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "data_token", "NativeBiometricSecure_data_token"));
        assertFalse(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "data_token", "NativeBiometricAsymmetric_data_token"));
    }

    @Test
    public void unmarkedDataPrefixedPayload_notCredentialOwnedOnImplicitCleanup() {
        prefs.edit().putString("secure_data_token", "token-ciphertext").commit();

        assertFalse(LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_CREDENTIALS));
        assertFalse(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "data_token"));
        assertEquals("token-ciphertext", prefs.getString("secure_data_token", null));

        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("data_token-username", "u");
        editor.putString("data_token-password", "p");
        LegacyItemCleanup.removeProtected(prefs, editor, "data_token", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();

        assertEquals("token-ciphertext", prefs.getString("secure_data_token", null));
    }

    @Test
    public void pendingProtectedWrite_blocksAliasDeletionUntilItEnds() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_example.com", "ciphertext");
        LegacyItemCleanup.markOwner(seed, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();
        boolean owned = LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);

        LegacyItemCleanup.beginProtectedWrite("example.com");
        LegacyItemCleanup.beginProtectedWrite("example.com");
        assertFalse(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "example.com", "NativeBiometricSecure_example.com"));
        LegacyItemCleanup.endProtectedWrite("example.com");
        assertFalse(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "example.com", "NativeBiometricSecure_example.com"));
        LegacyItemCleanup.endProtectedWrite("example.com");

        assertTrue(LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, owned, "example.com", "NativeBiometricSecure_example.com"));
    }

    @Test
    public void pendingProtectedWrite_isPerKey() {
        LegacyItemCleanup.beginProtectedWrite("example.com");
        try {
            assertTrue(LegacyItemCleanup.isProtectedWritePending("example.com"));
            assertFalse(LegacyItemCleanup.isProtectedWritePending("other.com"));
            assertFalse(LegacyItemCleanup.isProtectedWritePending(null));
        } finally {
            LegacyItemCleanup.endProtectedWrite("example.com");
        }
        assertFalse(LegacyItemCleanup.isProtectedWritePending("example.com"));
    }

    @Test
    public void plainCredentialOverwritingProtectedPayloadName_dropsTheStaleOwnerMarker() {
        // 1. Protected write for server example.com-username records a marker for key example.com-username.
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("secure_example.com-username", "ciphertext");
        LegacyItemCleanup.markOwner(seed, "example.com-username", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();

        // 2. A plain write for server secure_example.com overwrites that payload name with its username.
        SharedPreferences.Editor plain = prefs.edit();
        plain.putString("secure_example.com-username", "plain-username-of-other-server");
        LegacyItemCleanup.invalidateDisplacedOwner(plain, "secure_example.com-username");
        plain.putString("secure_example.com-password", "plain-password-of-other-server");
        LegacyItemCleanup.invalidateDisplacedOwner(plain, "secure_example.com-password");
        plain.commit();
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("example.com-username")));

        // 3. A plain write for server example.com-username must not remove the other server's username.
        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeProtected(prefs, editor, "example.com-username", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();

        assertEquals("plain-username-of-other-server", prefs.getString("secure_example.com-username", null));
    }

    @Test
    public void invalidateDisplacedOwner_ignoresNamesWithoutSecurePrefix() {
        SharedPreferences.Editor seed = prefs.edit();
        LegacyItemCleanup.markOwner(seed, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();

        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.invalidateDisplacedOwner(editor, "example.com-username");
        editor.commit();

        assertTrue(prefs.contains(LegacyItemCleanup.ownerKey("example.com")));
    }

    private java.util.Map<String, Object> snapshot() {
        return new java.util.HashMap<String, Object>(prefs.getAll());
    }

    private void seedBystanders() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("other.com-username", "u2").putString("other.com-password", "p2");
        seed.putString("data_other", "plain-other");
        seed.putString("secure_data_other", "cipher-other");
        LegacyItemCleanup.markOwner(seed, "data_other", LegacyItemCleanup.OWNER_DATA);
        // Unmarked protected payload written by an older version for a data key: ambiguous, never owned by cleanup.
        seed.putString("secure_data_legacy", "cipher-legacy");
        seed.commit();
    }

    // An interrupted migration is the state a crash can leave: the protected copy is stored and the plain copy is
    // still there. There is no separate pending marker. The owner marker belongs to the protected entry, so a plain
    // read removes only the superseded plain copy and the marker stays with the protected payload.
    @Test
    public void interruptedCredentialsMigration_readFinishesItAndRepeatedReadsChangeNothing() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("example.com-username", "u").putString("example.com-password", "p");
        seed.putString("secure_example.com", "ciphertext").putInt("secure_example.com_validity", 5);
        seed.putInt("secure_example.com_access_control", 2);
        LegacyItemCleanup.markOwner(seed, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();
        seedBystanders();
        java.util.Map<String, Object> bystanders = snapshot();
        for (String name : new String[] { "example.com-username", "example.com-password" }) {
            bystanders.remove(name);
        }

        assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));
        java.util.Map<String, Object> afterFirst = snapshot();
        assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));
        assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));

        assertEquals(afterFirst, snapshot());
        assertEquals(bystanders, snapshot());
        assertNull(prefs.getString("example.com-username", null));
        assertNull(prefs.getString("example.com-password", null));
        assertEquals("ciphertext", prefs.getString("secure_example.com", null));
        assertEquals(5, prefs.getInt("secure_example.com_validity", -1));
        assertEquals(2, prefs.getInt("secure_example.com_access_control", -1));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS));
        assertEquals(LegacyItemCleanup.OWNER_CREDENTIALS, prefs.getInt(LegacyItemCleanup.ownerKey("example.com"), -1));
    }

    @Test
    public void interruptedDataMigration_readFinishesItAndRepeatedReadsChangeNothing() {
        SharedPreferences.Editor seed = prefs.edit();
        seed.putString("data_token", "plain").putString("secure_data_token", "ciphertext");
        seed.putInt("secure_data_token_validity", 5).putInt("secure_data_token_access_control", 1);
        LegacyItemCleanup.markOwner(seed, "data_token", LegacyItemCleanup.OWNER_DATA);
        seed.commit();
        seedBystanders();
        java.util.Map<String, Object> bystanders = snapshot();
        bystanders.remove("data_token");

        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
        java.util.Map<String, Object> afterFirst = snapshot();
        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));

        assertEquals(afterFirst, snapshot());
        assertEquals(bystanders, snapshot());
        assertNull(prefs.getString("data_token", null));
        assertEquals("ciphertext", prefs.getString("secure_data_token", null));
        assertEquals(5, prefs.getInt("secure_data_token_validity", -1));
        assertEquals(1, prefs.getInt("secure_data_token_access_control", -1));
        assertEquals(LegacyItemCleanup.OWNER_DATA, prefs.getInt(LegacyItemCleanup.ownerKey("data_token"), -1));
    }

    @Test
    public void interruptedMigration_readNeverTouchesUnmarkedOrOtherKindProtectedEntries() {
        SharedPreferences.Editor seed = prefs.edit();
        // Plain data whose only protected sibling is unmarked (older version) or owned by credentials.
        seed.putString("data_a", "plain-a").putString("secure_data_a", "cipher-a");
        seed.putString("data_b", "plain-b").putString("secure_data_b", "cipher-b");
        LegacyItemCleanup.markOwner(seed, "data_b", LegacyItemCleanup.OWNER_CREDENTIALS);
        seed.commit();
        java.util.Map<String, Object> before = snapshot();

        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_a"));
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_b"));
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_a"));
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_b"));

        assertEquals(before, snapshot());
    }

    @Test
    public void dataRead_failsWhenDataOwnedProtectedCopyExistsForAmbiguousKey() {
        // data_token-username is also the username entry of credential server data_token while its sibling exists.
        prefs
            .edit()
            .putString("data_token-username", "old-plain")
            .putString("data_token-password", "sibling")
            .putString("secure_data_token-username", "ciphertext")
            .putInt(LegacyItemCleanup.ownerKey("data_token-username"), LegacyItemCleanup.OWNER_DATA)
            .commit();

        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token-username"));
        // The ambiguous plain entries are kept, only the read is refused.
        assertEquals("old-plain", prefs.getString("data_token-username", null));
        assertEquals("sibling", prefs.getString("data_token-password", null));
        assertEquals("ciphertext", prefs.getString("secure_data_token-username", null));
    }

    @Test
    public void dataRead_keepsAmbiguousPlainEntryWhenProtectedCopyIsOwnedByCredentials() {
        prefs
            .edit()
            .putString("data_token-username", "plain")
            .putString("data_token-password", "sibling")
            .putString("secure_data_token-username", "ciphertext")
            .putInt(LegacyItemCleanup.ownerKey("data_token-username"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .commit();

        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token-username"));
        assertEquals("plain", prefs.getString("data_token-username", null));
    }

    @Test
    public void markProtectedCredentialOwners_doesNotMarkAbsentCredentialFields() {
        prefs.edit().putString("secure_data_token", "cipher").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_token", "cipher");
        LegacyItemCleanup.markProtectedCredentialOwners(editor, "data_token", before);
        editor.commit();

        assertEquals(LegacyItemCleanup.OWNER_CREDENTIALS, prefs.getInt(LegacyItemCleanup.ownerKey("data_token"), -1));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token-username")));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token-password")));
    }

    @Test
    public void markProtectedCredentialOwners_leavesIndependentDataUsernamePasswordPairUnmarked() {
        prefs.edit().putString("data_accounts-username", "plain-a").putString("data_accounts-password", "plain-b").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_accounts", "cipher");
        LegacyItemCleanup.markProtectedCredentialOwners(editor, "data_accounts", before);
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_accounts");
        editor.commit();

        assertEquals("plain-a", prefs.getString("data_accounts-username", null));
        assertEquals("plain-b", prefs.getString("data_accounts-password", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_accounts-username")));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_accounts-password")));
    }

    @Test
    public void markProtectedCredentialOwners_leavesAmbiguousPlainDataFieldUnmarked() {
        prefs.edit().putString("data_accounts-username", "plain-data").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_accounts", "cipher");
        LegacyItemCleanup.markProtectedCredentialOwners(editor, "data_accounts", before);
        LegacyItemCleanup.removeCredentials(prefs, editor, "data_accounts");
        editor.commit();

        assertEquals("plain-data", prefs.getString("data_accounts-username", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_accounts-username")));
    }

    @Test
    public void markProtectedCredentialOwners_preservesDataOwnerMarkerOnIndependentFieldPayload() {
        prefs
            .edit()
            .putString("data_token-username", "plain-data")
            .putString("data_token-password", "sibling")
            .putString("secure_data_token-username", "data-cipher")
            .putInt(LegacyItemCleanup.ownerKey("data_token-username"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_token", "credential-cipher");
        LegacyItemCleanup.markProtectedCredentialOwners(editor, "data_token", before);
        editor.commit();

        assertEquals(LegacyItemCleanup.OWNER_CREDENTIALS, prefs.getInt(LegacyItemCleanup.ownerKey("data_token"), -1));
        assertEquals(LegacyItemCleanup.OWNER_DATA, prefs.getInt(LegacyItemCleanup.ownerKey("data_token-username"), -1));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token-password")));
        assertEquals("data-cipher", prefs.getString("secure_data_token-username", null));
    }

    @Test
    public void credentialSuffixField_doesNotInheritDataOwnerFromBaseStorageKey() {
        prefs
            .edit()
            .putString("data_token-username", "plain-user")
            .putString("secure_data_token", "data-cipher")
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_data_token-username", "cred-cipher");
        LegacyItemCleanup.markProtectedCredentialOwners(editor, "data_token", before);
        editor.commit();
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token-username")));
        assertEquals("plain-user", prefs.getString("data_token-username", null));
    }

    @Test
    public void isProtectedPayloadPreferenceKey_excludesFormatMetadataRows() {
        assertTrue(LegacyItemCleanup.isProtectedPayloadPreferenceKey("secure_example"));
        assertFalse(LegacyItemCleanup.isProtectedPayloadPreferenceKey("secure_example_format"));
        assertFalse(LegacyItemCleanup.isProtectedPayloadPreferenceKey("secure_example_validity"));
    }

    @Test
    public void readSecurePayloadStringOrNull_returnsNullForIntegerFormatSlot() {
        // An integer format marker stored in the payload slot itself must read as absent.
        prefs
            .edit()
            .putInt(LegacyItemCleanup.securePayloadPreferenceKey("token_format"), AsymmetricSecureDataHelper.FORMAT_SYMMETRIC)
            .commit();
        assertTrue(prefs.getAll().get(LegacyItemCleanup.securePayloadPreferenceKey("token_format")) instanceof Integer);
        assertNull(LegacyItemCleanup.readSecurePayloadStringOrNull(prefs, "token_format"));
    }

    @Test
    public void readSecurePayloadStringOrNull_readsStringCiphertextPayload() {
        prefs.edit().putString("secure_token", "cipher").commit();
        assertEquals("cipher", LegacyItemCleanup.readSecurePayloadStringOrNull(prefs, "token"));
    }

    @Test
    public void secondProtectedCredentialWrite_doesNotRemovePlainDataFieldMarkedByServerOwnerOnly() {
        prefs.edit().putString("secure_data_token", "cipher-one").commit();
        java.util.Map<String, ?> firstSnapshot = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor firstEdit = LegacyItemCleanup.trackEdit(prefs);
        firstEdit.putString("secure_data_token", "cipher-one");
        LegacyItemCleanup.markProtectedCredentialOwners(firstEdit, "data_token", firstSnapshot);
        firstEdit.commit();

        prefs
            .edit()
            .putString("data_token-username", "plain-data")
            .putInt(LegacyItemCleanup.ownerKey("data_token-username"), LegacyItemCleanup.OWNER_DATA)
            .commit();

        java.util.Map<String, ?> secondSnapshot = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor secondEdit = LegacyItemCleanup.trackEdit(prefs);
        secondEdit.putString("secure_data_token", "cipher-two");
        LegacyItemCleanup.markProtectedCredentialOwners(secondEdit, "data_token", secondSnapshot);
        LegacyItemCleanup.removeCredentials(prefs, secondEdit, "data_token");
        secondEdit.commit();

        assertEquals("plain-data", prefs.getString("data_token-username", null));
        assertEquals(LegacyItemCleanup.OWNER_DATA, prefs.getInt(LegacyItemCleanup.ownerKey("data_token-username"), -1));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token-password")));
    }

    @Test
    public void plainDataWriteAfterProtectedWrite_isReadAgainForAmbiguousKey() {
        prefs
            .edit()
            .putString("data_token-username", "old-plain")
            .putString("data_token-password", "sibling")
            .putString("secure_data_token-username", "ciphertext")
            .putInt(LegacyItemCleanup.ownerKey("data_token-username"), LegacyItemCleanup.OWNER_DATA)
            .commit();

        // Plain setData: writes the plain entry and removes the data owned protected copy in one commit.
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("data_token-username", "new-plain");
        LegacyItemCleanup.removeProtected(prefs, editor, "data_token-username", LegacyItemCleanup.OWNER_DATA);
        editor.commit();

        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token-username"));
        assertEquals("new-plain", prefs.getString("data_token-username", null));
        assertNull(prefs.getString("secure_data_token-username", null));
    }

    /** Editor whose disk write fails: commit() updates memory like the platform does, then reports failure. */
    private static final class FailingDiskEditor extends LegacyItemCleanup.TrackingEditor {

        FailingDiskEditor(SharedPreferences.Editor delegate) {
            super(delegate);
        }

        @Override
        public boolean commit() {
            super.commit();
            return false;
        }
    }

    private void storeProtectedCredentials() {
        prefs
            .edit()
            .putString("secure_example.com", "ciphertext")
            .putInt(LegacyItemCleanup.ownerKey("example.com"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .putInt("secure_example.com_access_control", 2)
            .putInt("secure_example.com_validity", 0)
            .commit();
    }

    @Test
    public void plainCredentialWrite_commitsBeforeKeysMayBeDeleted() throws Exception {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);

        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("example.com-username", "u").putString("example.com-password", "p");
        LegacyItemCleanup.removeProtected(prefs, editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.commitOrRestore(prefs, editor, before);

        assertNull(prefs.getString("secure_example.com", null));
        assertFalse(LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS));
        assertEquals("u", prefs.getString("example.com-username", null));
    }

    @Test(expected = java.io.IOException.class)
    public void plainCredentialWrite_failedCommitThrows() throws Exception {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        LegacyItemCleanup.removeProtected(prefs, editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);

        LegacyItemCleanup.commitOrRestore(prefs, editor, before);
    }

    @Test
    public void plainCredentialWrite_failedCommitKeepsProtectedEntryReadable() {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("example.com-username", "u").putString("example.com-password", "p");
        LegacyItemCleanup.removeProtected(prefs, editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitOrRestore(prefs, editor, before);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("ciphertext", prefs.getString("secure_example.com", null));
        assertEquals(2, prefs.getInt("secure_example.com_access_control", -1));
        assertEquals(0, prefs.getInt("secure_example.com_validity", -1));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS));
        // The protected copy wins again, so the plain read keeps failing as before the call.
        assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));
    }

    @Test
    public void plainDataWrite_failedCommitKeepsProtectedEntryReadable() {
        prefs
            .edit()
            .putString("secure_data_token", "ciphertext")
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .putInt("secure_data_token_format", 2)
            .putInt("secure_data_token_access_control", 1)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("data_token", "plain");
        LegacyItemCleanup.removeProtected(prefs, editor, "data_token", LegacyItemCleanup.OWNER_DATA);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitOrRestore(prefs, editor, before);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("ciphertext", prefs.getString("secure_data_token", null));
        assertEquals(2, prefs.getInt("secure_data_token_format", -1));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_DATA));
        assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
    }

    @Test
    public void rollbackDoesNotRemoveNewKeyWhenConcurrentWriterInstalledDifferentValue() {
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_example.com", "from-failed-write");
        LegacyItemCleanup.markOwner(editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        java.util.Set<String> mutatedKeys = new java.util.HashSet<>(editor.mutatedKeys());
        java.util.Map<String, Object> intended = new java.util.HashMap<>(editor.intendedValues());

        prefs
            .edit()
            .putString("secure_example.com", "from-concurrent-write")
            .putInt(LegacyItemCleanup.ownerKey("example.com"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .commit();
        java.util.Map<String, ?> after = LegacyItemCleanup.snapshot(prefs);

        LegacyItemCleanup.restoreFailedEdit(prefs, mutatedKeys, before, after, intended);

        assertEquals("from-concurrent-write", prefs.getString("secure_example.com", null));
        assertEquals(LegacyItemCleanup.OWNER_CREDENTIALS, prefs.getInt(LegacyItemCleanup.ownerKey("example.com"), -1));
    }

    @Test
    public void failedCommit_restoresPlainEntriesAndRemovesNewOnes() {
        prefs.edit().putString("data_token", "old-plain").putString("unrelated", "kept").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        // Protected write: payload, marker and metadata added, plain entry removed in the same edit.
        editor.putString("secure_data_token", "ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.putInt("secure_data_token_access_control", 2);
        LegacyItemCleanup.removeData(prefs, editor, "data_token");

        boolean threw = false;
        try {
            LegacyItemCleanup.commitOrRestore(prefs, editor, before);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("old-plain", prefs.getString("data_token", null));
        assertNull(prefs.getString("secure_data_token", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("data_token")));
        assertFalse(prefs.contains("secure_data_token_access_control"));
        assertEquals("kept", prefs.getString("unrelated", null));
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
    }

    @Test
    public void successfulCommit_keepsTheProtectedWrite() throws Exception {
        prefs.edit().putString("example.com-username", "u").putString("example.com-password", "p").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_example.com", "ciphertext");
        LegacyItemCleanup.markOwner(editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.removeCredentials(prefs, editor, "example.com");

        LegacyItemCleanup.commitOrRestore(prefs, editor, before);

        assertEquals("ciphertext", prefs.getString("secure_example.com", null));
        assertNull(prefs.getString("example.com-username", null));
        assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));
    }

    @Test
    public void failedCommitAfterKeyReplacement_keepsTheCiphertextOfTheNewKey() {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_example.com", "new-ciphertext");
        LegacyItemCleanup.markOwner(editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, true);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("new-ciphertext", prefs.getString("secure_example.com", null));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS));
    }

    @Test
    public void failedCommitAfterKeyReplacement_keepsCredentialOwnerForDataPrefixedServer() {
        prefs
            .edit()
            .putString("secure_data_login", "old")
            .putInt(LegacyItemCleanup.ownerKey("data_login"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_data_login", "new-ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_login", LegacyItemCleanup.OWNER_CREDENTIALS);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitProtectedMigrationWithPlainRemoval(
                prefs,
                editor,
                before,
                true,
                (ignoredPrefs, plainEditor) -> {},
                "data_login"
            );
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("new-ciphertext", prefs.getString("secure_data_login", null));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "data_login", LegacyItemCleanup.OWNER_CREDENTIALS));
    }

    @Test
    public void failedCommitWithTheSameKey_restoresTheEarlierCiphertext() {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_example.com", "new-ciphertext");

        boolean threw = false;
        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, false);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("ciphertext", prefs.getString("secure_example.com", null));
    }

    @Test
    public void successfulCommitAfterKeyReplacement_keepsTheNewCiphertext() throws Exception {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
        editor.putString("secure_example.com", "new-ciphertext");

        LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, true);

        assertEquals("new-ciphertext", prefs.getString("secure_example.com", null));
    }

    @Test
    public void firstProtectedWriteWithNewKey_failedCommitRestoresThePlainValue() {
        prefs.edit().putString("example.com-username", "u").putString("example.com-password", "p").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        // The key was generated for this write, but no protected value existed before it.
        assertFalse(LegacyItemCleanup.replacesEarlierCiphertext(before, "example.com", true));
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_example.com", "new-ciphertext");
        LegacyItemCleanup.markOwner(editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        LegacyItemCleanup.removeCredentials(prefs, editor, "example.com");

        boolean threw = false;
        try {
            LegacyItemCleanup.commitPairedWithKey(
                prefs,
                editor,
                before,
                LegacyItemCleanup.replacesEarlierCiphertext(before, "example.com", true)
            );
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("u", prefs.getString("example.com-username", null));
        assertEquals("p", prefs.getString("example.com-password", null));
        assertNull(prefs.getString("secure_example.com", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("example.com")));
    }

    @Test
    public void replacedKeyOverEarlierCiphertext_isDetected() {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "example.com", true));
        assertFalse(LegacyItemCleanup.replacesEarlierCiphertext(before, "example.com", false));
    }

    @Test
    public void suffixCredentialSnapshot_withoutOwnerMarker_doesNotThrowWhenCheckingSibling() {
        prefs.edit().putString("secure_acct-username", "cipher").putString("acct-password", "p").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "acct-username", true));
    }

    @Test
    public void replacedKey_overDataOwnedDashUsernamePayload_isNotTreatedAsCredentialSibling() {
        prefs
            .edit()
            .putString("secure_data_token-username", "plain")
            .putString("data_token-password", "other")
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "data_token-username", true));
    }

    @Test
    public void plainWrite_keepsTheKeyConfigurationWhileAnotherServersPlainCredentialsUseTheAlias() {
        storeProtectedCredentials();
        // Plain credentials of server NativeBiometricSecure_example.com use the Keystore alias of example.com's protected key.
        prefs.edit().putString("NativeBiometricSecure_example.com-username", "u").commit();
        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeProtected(prefs, editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();

        assertNull(prefs.getString("secure_example.com", null));
        assertEquals(2, prefs.getInt("secure_example.com_access_control", -1));
        assertEquals(0, prefs.getInt("secure_example.com_validity", -1));
        assertTrue(LegacyItemCleanup.isKeyAliasRetained(prefs, "example.com"));
    }

    @Test
    public void failedCommit_doesNotRollBackAnotherOperationsSave() {
        prefs.edit().putString("data_token", "old-plain").commit();
        java.util.Map<String, ?> plainBefore = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor plainEdit = new FailingDiskEditor(prefs.edit());
        plainEdit.putString("data_token", "new-plain");

        // Another write commits successfully after the plain edit took its snapshot.
        SharedPreferences.Editor other = prefs.edit();
        other.putString("secure_other.com", "other-ciphertext");
        LegacyItemCleanup.markOwner(other, "other.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        other.commit();

        boolean threw = false;
        try {
            LegacyItemCleanup.commitOrRestore(prefs, plainEdit, plainBefore);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("old-plain", prefs.getString("data_token", null));
        assertEquals("other-ciphertext", prefs.getString("secure_other.com", null));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "other.com", LegacyItemCleanup.OWNER_CREDENTIALS));
    }

    @Test
    public void failedCommitAfterAsymmetricKeyReplacement_keepsTheNewPayloadInMemory() {
        prefs
            .edit()
            .putString("secure_data_token", "old-ciphertext")
            .putInt("secure_data_token_access_control", 1)
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_data_token", "new-ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.putInt("secure_data_token_access_control", 2);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, true);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("new-ciphertext", prefs.getString("secure_data_token", null));
        assertEquals(2, prefs.getInt("secure_data_token_access_control", -1));
    }

    @Test
    public void plainWrite_dropsTheKeyConfigurationWhenTheAliasIsDeleted() {
        storeProtectedCredentials();
        SharedPreferences.Editor editor = prefs.edit();
        LegacyItemCleanup.removeProtected(prefs, editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();

        assertFalse(prefs.contains("secure_example.com_access_control"));
        assertFalse(prefs.contains("secure_example.com_validity"));
        assertFalse(LegacyItemCleanup.isKeyAliasRetained(prefs, "example.com"));
    }

    @Test
    public void credentialSiblingSnapshot_usesSecurePrefixedSiblingNotPlainServerPair() {
        prefs
            .edit()
            .putString("example-username", "plain-u")
            .putString("example-password", "plain-p")
            .putString("secure_example-username", "protected-cipher")
            .commit();

        assertTrue(LegacyItemCleanup.hasProtected(prefs, "example-username", LegacyItemCleanup.OWNER_CREDENTIALS));
    }

    @Test
    public void asymmetricInvalidation_keepsSymmetricPredecessorRestorableOnFailure() {
        java.util.Map<String, Object> before = new java.util.HashMap<>();
        before.put("secure_data_token", "timed-cipher");
        before.put(AsymmetricSecureDataHelper.secureFormatKey("data_token"), AsymmetricSecureDataHelper.FORMAT_SYMMETRIC);
        before.put("secure_data_token_validity", 30);

        assertFalse(LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(before, "data_token", true));
    }

    @Test
    public void asymmetricInvalidation_marksAsymmetricPredecessorLostWhenRsaRotates() {
        java.util.Map<String, Object> before = new java.util.HashMap<>();
        before.put("secure_data_token", "rsa-cipher");
        before.put(AsymmetricSecureDataHelper.secureFormatKey("data_token"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC);

        assertTrue(LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(before, "data_token", true));
        assertFalse(LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(before, "data_token", false));
    }

    @Test
    public void rsaDataToTimedAes_failedCommitRestoresRsaCiphertextAndMetadata() {
        prefs
            .edit()
            .putString("secure_data_token", "rsa-cipher")
            .putInt(AsymmetricSecureDataHelper.secureFormatKey("data_token"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putInt("secure_data_token_access_control", 1)
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_data_token", "timed-ciphertext");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_DATA);
        editor.putInt(AsymmetricSecureDataHelper.secureFormatKey("data_token"), AsymmetricSecureDataHelper.FORMAT_SYMMETRIC);
        editor.putInt("secure_data_token_validity", 30);

        boolean predecessorInvalidated = AuthActivity.secureDataPredecessorInvalidatedForCommit(before, "data_token", true, false, false);
        assertFalse(predecessorInvalidated);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitProtectedMigrationWithPlainRemoval(
                prefs,
                editor,
                before,
                predecessorInvalidated,
                (ignoredPrefs, plainEditor) -> {},
                "data_token"
            );
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("rsa-cipher", prefs.getString("secure_data_token", null));
        assertEquals(
            AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC,
            prefs.getInt(AsymmetricSecureDataHelper.secureFormatKey("data_token"), -1)
        );
        assertFalse(prefs.contains("secure_data_token_validity"));
    }

    @Test
    public void asymmetricInvalidation_ignoresStaleAsymmetricFormatWhenOwnerIsCredentials() {
        java.util.Map<String, Object> before = new java.util.HashMap<>();
        before.put("secure_acct-username", "rsa-cipher");
        before.put(AsymmetricSecureDataHelper.secureFormatKey("acct-username"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC);
        before.put(LegacyItemCleanup.ownerKey("acct-username"), LegacyItemCleanup.OWNER_CREDENTIALS);

        assertFalse(LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(before, "acct-username", true));
    }

    @Test
    public void replacesEarlierCiphertext_falseWhenUnmarkedPlainCredentialPairExists() {
        prefs.edit().putString("secure_acct-username", "cipher-u").putString("acct-password", "p").commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "acct-username", true));
    }

    @Test
    public void replacesEarlierCiphertext_falseWhenProtectedSuffixSiblingsShareSecurePrefix() {
        java.util.Map<String, Object> before = new java.util.HashMap<>();
        before.put("secure_acct-username", "cipher-u");
        before.put("secure_acct-password", "p");
        assertFalse(LegacyItemCleanup.replacesEarlierCiphertext(before, "acct-username", true));
    }

    @Test
    public void replacesEarlierCiphertext_trueWhenUsernameProtectedSuffixIsCredentialMarkedOnly() {
        prefs
            .edit()
            .putString("secure_acct-username", "cipher-u")
            .putString("secure_acct-password", "cipher-p")
            .putInt(LegacyItemCleanup.ownerKey("acct-username"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "acct-username", true));
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "acct-password", true));
    }

    @Test
    public void replacesEarlierCiphertext_trueWhenBothProtectedCredentialSuffixSiblingsExist() {
        prefs
            .edit()
            .putString("secure_acct-username", "cipher-u")
            .putString("secure_acct-password", "cipher-p")
            .putInt(LegacyItemCleanup.ownerKey("acct-username"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .putInt(LegacyItemCleanup.ownerKey("acct-password"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "acct-username", true));
        assertTrue(LegacyItemCleanup.replacesEarlierCiphertext(before, "acct-password", true));
    }

    @Test
    public void failedCommitAfterKeyReplacement_keepsCiphertextWhenBothProtectedSuffixSiblingsExist() {
        prefs
            .edit()
            .putString("secure_acct-username", "old-u")
            .putString("secure_acct-password", "old-p")
            .putInt(LegacyItemCleanup.ownerKey("acct-username"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .putInt(LegacyItemCleanup.ownerKey("acct-password"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_acct-username", "new-cipher-u");
        LegacyItemCleanup.markOwner(editor, "acct-username", LegacyItemCleanup.OWNER_CREDENTIALS);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, true);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("new-cipher-u", prefs.getString("secure_acct-username", null));
        assertEquals("old-p", prefs.getString("secure_acct-password", null));
    }

    @Test
    public void dropCredentialsIfProtected_suppressesPlainReadWhileProtectedWritePending() {
        prefs
            .edit()
            .putString("secure_example.com", "cipher")
            .putInt(LegacyItemCleanup.ownerKey("example.com"), LegacyItemCleanup.OWNER_CREDENTIALS)
            .putString("example.com-username", "u")
            .putString("example.com-password", "p")
            .commit();
        LegacyItemCleanup.beginProtectedWrite("example.com");
        try {
            assertTrue(LegacyItemCleanup.dropCredentialsIfProtected(prefs, "example.com"));
            assertEquals("u", prefs.getString("example.com-username", null));
        } finally {
            LegacyItemCleanup.endProtectedWrite("example.com");
        }
    }

    @Test
    public void dropDataIfProtected_suppressesPlainReadWhileProtectedWritePending() {
        prefs
            .edit()
            .putString("data_token", "plain")
            .putString("secure_data_token", "cipher")
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        LegacyItemCleanup.beginProtectedWrite("data_token");
        try {
            assertTrue(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
            assertEquals("plain", prefs.getString("data_token", null));
        } finally {
            LegacyItemCleanup.endProtectedWrite("data_token");
        }
    }

    @Test
    public void keyReplacedDataCommitFailure_retainsOwnerSoPlainSetDataReplacesProtectedCopy() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        prefs
            .edit()
            .putString("data_token", "plain-value")
            .putString("secure_data_token", "old-cipher")
            .putInt(LegacyItemCleanup.ownerKey("data_token"), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_data_token", "new-cipher");
        LegacyItemCleanup.markOwner(editor, "data_token", LegacyItemCleanup.OWNER_DATA);

        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, true);
        } catch (java.io.IOException expected) {
            // expected
        }

        assertEquals("new-cipher", prefs.getString("secure_data_token", null));
        assertEquals(LegacyItemCleanup.OWNER_DATA, prefs.getInt(LegacyItemCleanup.ownerKey("data_token"), -1));
        assertTrue(LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_DATA));

        LegacyItemCleanup.commitPlainWriteReplacingProtected(
            context,
            prefs,
            "data_token",
            LegacyItemCleanup.OWNER_DATA,
            (ignoredPrefs, plainEditor) -> plainEditor.putString("data_token", "new-plain")
        );

        assertFalse(LegacyItemCleanup.hasProtected(prefs, "data_token", LegacyItemCleanup.OWNER_DATA));
        assertEquals("new-plain", prefs.getString("data_token", null));
        assertNull(prefs.getString("secure_data_token", null));
        assertFalse(LegacyItemCleanup.dropDataIfProtected(prefs, "data_token"));
    }

    @Test
    public void keyReplacedCommitFailure_restoresOwnerMarkerButKeepsNewCiphertextInMemory() throws java.io.IOException {
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_example.com", "new-cipher");
        LegacyItemCleanup.markOwner(editor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, true);
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("new-cipher", prefs.getString("secure_example.com", null));
        assertFalse(prefs.contains(LegacyItemCleanup.ownerKey("example.com")));
    }

    @Test
    public void protectedCommitFailure_preservesPlainCredentialsWhenKeyReplaced() throws java.io.IOException {
        prefs.edit().putString("example.com-username", "plain-u").putString("example.com-password", "plain-p").commit();
        storeProtectedCredentials();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor protectedEditor = new FailingDiskEditor(prefs.edit());
        protectedEditor.putString("secure_example.com", "new-cipher");
        LegacyItemCleanup.markOwner(protectedEditor, "example.com", LegacyItemCleanup.OWNER_CREDENTIALS);

        boolean threw = false;
        try {
            LegacyItemCleanup.commitProtectedMigrationWithPlainRemoval(
                prefs,
                protectedEditor,
                before,
                true,
                (prefsArg, plainEditor) -> LegacyItemCleanup.removeCredentials(prefsArg, plainEditor, "example.com"),
                "example.com"
            );
        } catch (java.io.IOException expected) {
            threw = true;
        }

        assertTrue(threw);
        assertEquals("plain-u", prefs.getString("example.com-username", null));
        assertEquals("plain-p", prefs.getString("example.com-password", null));
    }

    @Test
    public void plainWriteReplacingProtected_holdsCommitLockWhileEditorRuns() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        java.util.concurrent.CountDownLatch editorRunning = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch unblockEditor = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch secondWriteEntered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<Exception> failure = new java.util.concurrent.atomic.AtomicReference<>();

        Thread writer = new Thread(
            () -> {
                try {
                    LegacyItemCleanup.commitPlainWriteReplacingProtected(
                        context,
                        prefs,
                        "example.com",
                        LegacyItemCleanup.OWNER_CREDENTIALS,
                        (ignored, editor) -> {
                            editorRunning.countDown();
                            try {
                                if (!unblockEditor.await(5, java.util.concurrent.TimeUnit.SECONDS)) {
                                    throw new java.io.IOException("timed out waiting to unblock editor");
                                }
                            } catch (InterruptedException interrupted) {
                                Thread.currentThread().interrupt();
                                throw new java.io.IOException(interrupted);
                            }
                            editor.putString("example.com-username", "u");
                            editor.putString("example.com-password", "p");
                        }
                    );
                } catch (Exception e) {
                    failure.set(e);
                }
            },
            "plain-write-holding-lock"
        );
        writer.start();
        assertTrue(editorRunning.await(5, java.util.concurrent.TimeUnit.SECONDS));

        Thread blockedSecond = new Thread(
            () -> {
                try {
                    LegacyItemCleanup.commitPlainWriteReplacingProtected(
                        context,
                        prefs,
                        "other.com",
                        LegacyItemCleanup.OWNER_CREDENTIALS,
                        (ignored, editor) -> secondWriteEntered.countDown()
                    );
                } catch (Exception e) {
                    failure.set(e);
                }
            },
            "plain-write-blocked"
        );
        blockedSecond.start();
        assertFalse(secondWriteEntered.await(200, java.util.concurrent.TimeUnit.MILLISECONDS));

        unblockEditor.countDown();
        writer.join(5000);
        blockedSecond.join(5000);
        assertNull(failure.get());
        assertEquals(0, secondWriteEntered.getCount());
    }
}

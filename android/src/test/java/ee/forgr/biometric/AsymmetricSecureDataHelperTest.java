package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class AsymmetricSecureDataHelperTest {

    private static final String PREFS = "NativeBiometricSharedPreferences";
    private static final String STORAGE_KEY = "data_rotation_test";

    private Context context;
    private SharedPreferences prefs;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @Test
    public void secureFormatKey_usesExpectedSuffix() {
        assertEquals("secure_data_mykey_format", SecureCredentialPreferences.legacyFormatKey("data_mykey"));
        assertEquals("secureMetadata:secure_data_mykey_format:value", AsymmetricSecureDataHelper.secureFormatKey("data_mykey"));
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

    @Test
    public void stagedAsymmetricAlias_doesNotCollideWithSiblingStorageKeyCanonicalAlias() {
        String primary = "data_foo";
        String sibling = "data_foo_staged";
        assertNotEquals(AsymmetricSecureDataHelper.stagedAsymmetricAlias(primary), AsymmetricSecureDataHelper.asymmetricAlias(sibling));
    }

    @Test
    public void formatStoredAsymmetricPayload_canonicalAliasStoresRawBase64Only() {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        assertEquals("cipher-only", AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(STORAGE_KEY, canonical, "cipher-only"));
    }

    @Test
    public void parseStoredAsymmetricPayload_embeddedAliasRoundTripIncludingColonInStorageKey() throws GeneralSecurityException {
        String storageKey = "data_host:port";
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(storageKey);
        String base64 = "YWJjZGVm";
        String stored = AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(storageKey, staged, base64);
        assertTrue(stored.startsWith(AsymmetricSecureDataHelper.STORED_EMBEDDED_ALIAS_PREFIX));
        AsymmetricSecureDataHelper.StoredAsymmetricPayload parsed = AsymmetricSecureDataHelper.parseStoredAsymmetricPayload(
            storageKey,
            stored
        );
        assertEquals(staged, parsed.alias);
        assertEquals(base64, parsed.base64Ciphertext);
    }

    @Test
    public void parseStoredAsymmetricPayload_legacyRawBase64UsesCanonicalAlias() throws GeneralSecurityException {
        String legacy = "legacyRawCipher";
        AsymmetricSecureDataHelper.StoredAsymmetricPayload parsed = AsymmetricSecureDataHelper.parseStoredAsymmetricPayload(
            STORAGE_KEY,
            legacy
        );
        assertEquals(AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY), parsed.alias);
        assertEquals(legacy, parsed.base64Ciphertext);
    }

    @Test
    public void resolveAsymmetricAlias_readsEmbeddedAliasFromSecurePayload() throws GeneralSecurityException {
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        AsymmetricSecureDataHelper.putStoredAsymmetricPayloadForTests(prefs, STORAGE_KEY, staged, "cipher");
        assertEquals(staged, AsymmetricSecureDataHelper.resolveAsymmetricAlias(context, STORAGE_KEY));
    }

    @Test
    public void resolveAsymmetricAlias_ignoresSiblingPayloadStoredAtLegacyCollisionKeyName() throws GeneralSecurityException {
        String primary = "data_foo";
        String siblingPayloadKey = "secure_data_foo_asymmetric_alias";
        prefs.edit().putString(siblingPayloadKey, "sibling-cipher").commit();
        assertEquals(
            AsymmetricSecureDataHelper.asymmetricAlias(primary),
            AsymmetricSecureDataHelper.resolveAsymmetricAlias(context, primary)
        );
    }

    @Test
    public void requiresRotation_whenStoredAccessControlDiffers() {
        prefs.edit().putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 1).commit();
        assertTrue(AsymmetricSecureDataHelper.requiresAsymmetricAccessControlRotation(prefs, STORAGE_KEY, 2));
        assertFalse(AsymmetricSecureDataHelper.requiresAsymmetricAccessControlRotation(prefs, STORAGE_KEY, 1));
    }

    @Test
    public void accessControlRotationPlan_rotatesAgainstActiveCanonicalAlias() throws GeneralSecurityException {
        prefs.edit().putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 1).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan plan = AsymmetricSecureDataHelper.accessControlRotationPlan(
            context,
            prefs,
            STORAGE_KEY,
            2,
            true
        );
        assertTrue(plan.rotate);
        assertEquals(AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY), plan.activeAlias);
        assertEquals(AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY), plan.stagedAlias);
    }

    @Test
    public void accessControlRotationPlan_rotatesBackToCanonicalWhenActiveIsStaged() throws GeneralSecurityException {
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        AsymmetricSecureDataHelper.putStoredAsymmetricPayloadForTests(prefs, STORAGE_KEY, staged, "cipher");
        prefs.edit().putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 2).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan plan = AsymmetricSecureDataHelper.accessControlRotationPlan(
            context,
            prefs,
            STORAGE_KEY,
            1,
            true
        );
        assertTrue(plan.rotate);
        assertEquals(staged, plan.activeAlias);
        assertEquals(AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY), plan.stagedAlias);
    }

    @Test
    public void accessControlRotationPlan_skipsWhenAccessControlMatches() throws GeneralSecurityException {
        prefs.edit().putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 2).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan plan = AsymmetricSecureDataHelper.accessControlRotationPlan(
            context,
            prefs,
            STORAGE_KEY,
            2,
            true
        );
        assertFalse(plan.rotate);
        assertNull(plan.stagedAlias);
    }

    @Test
    public void refuseRotationDestinationReservedByPlainCredentials_rejectsOccupiedAlias() throws GeneralSecurityException {
        String destination = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs.edit().putString(LegacyItemCleanup.credentialUsernameKey(destination), "u").commit();
        try {
            AsymmetricSecureDataHelper.refuseRotationDestinationReservedByPlainCredentials(prefs, destination);
            fail("Expected rotation rejection");
        } catch (GeneralSecurityException expected) {
            // expected
        }
    }

    @Test
    public void suffixNamedStringPayloadParticipatesInAsymmetricAliasReservation() throws GeneralSecurityException {
        String storageKey = "data_token_suffix";
        String rotationAlias = AsymmetricSecureDataHelper.stagedAsymmetricAlias(storageKey);
        String stored = AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(storageKey, rotationAlias, "cipher");
        prefs
            .edit()
            .putString("secure_" + storageKey, stored)
            .putInt(AsymmetricSecureDataHelper.secureFormatKey(storageKey), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .commit();
        assertTrue(AsymmetricSecureDataHelper.isAliasReservedByOtherProtectedAsymmetricData(prefs, rotationAlias, "data_other"));
    }

    @Test
    public void pickAsymmetricRotationDestination_skipsAliasReservedByPlainCredentials() throws GeneralSecurityException {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs.edit().putString(LegacyItemCleanup.credentialUsernameKey(staged), "u").commit();
        String picked = AsymmetricSecureDataHelper.pickAsymmetricRotationDestination(prefs, STORAGE_KEY, canonical);
        assertNotEquals(staged, picked);
        assertFalse(LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, picked));
    }

    @Test
    public void refuseStorageKeyCollidingWithCredentialFormatSlot_rejectsOccupiedFormatPref() throws GeneralSecurityException {
        prefs.edit().putString(AsymmetricSecureDataHelper.secureFormatKey(STORAGE_KEY), "credential-cipher").commit();
        try {
            AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithCredentialFormatSlot(prefs, STORAGE_KEY);
            fail("Expected collision rejection");
        } catch (GeneralSecurityException expected) {
            // expected
        }
    }

    @Test
    public void abortPendingRotation_onlyWhenStagedAliasWasCreatedThisOperation() {
        AsymmetricSecureDataHelper.EncryptResult skipAbort = new AsymmetricSecureDataHelper.EncryptResult(
            "cipher",
            true,
            AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY),
            AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY),
            false
        );
        AsymmetricSecureDataHelper.abortPendingAsymmetricRotation(context, STORAGE_KEY, skipAbort);

        AsymmetricSecureDataHelper.EncryptResult nullResult = null;
        AsymmetricSecureDataHelper.abortPendingAsymmetricRotation(context, STORAGE_KEY, nullResult);
    }

    @Test
    public void shouldAbortStagedAlias_falseWhenRetainedCiphertextMatchesRotation() {
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        String stored = AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(STORAGE_KEY, staged, "cipher");
        AsymmetricSecureDataHelper.EncryptResult retained = new AsymmetricSecureDataHelper.EncryptResult(
            stored,
            true,
            AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY),
            staged,
            true
        );
        prefs.edit().putString("secure_" + STORAGE_KEY, stored).commit();
        assertFalse(AsymmetricSecureDataHelper.shouldAbortStagedAliasAfterFailure(context, STORAGE_KEY, retained));
    }

    @Test
    public void accessControlRotation_encryptPlansNeverRetireDestinationAlias() throws GeneralSecurityException {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs.edit().putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 1).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan first = AsymmetricSecureDataHelper.accessControlRotationPlan(
            context,
            prefs,
            STORAGE_KEY,
            2,
            true
        );
        assertNotEquals(first.stagedAlias, first.activeAlias);
        AsymmetricSecureDataHelper.putStoredAsymmetricPayloadForTests(prefs, STORAGE_KEY, first.stagedAlias, "cipher");
        prefs.edit().putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 2).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan second = AsymmetricSecureDataHelper.accessControlRotationPlan(
            context,
            prefs,
            STORAGE_KEY,
            1,
            true
        );
        assertEquals(staged, second.activeAlias);
        assertEquals(canonical, second.stagedAlias);
        assertNotEquals(second.stagedAlias, second.activeAlias);
    }

    @Test
    public void accessControlRotation_1_2_1_secondRotationNeverRetiresDestinationAlias() throws GeneralSecurityException {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        AsymmetricSecureDataHelper.EncryptResult firstRotation = new AsymmetricSecureDataHelper.EncryptResult(
            AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(STORAGE_KEY, staged, "cipher-one"),
            false,
            canonical,
            staged,
            true
        );
        assertFalse(firstRotation.keyReplaced);
        assertNotEquals(firstRotation.aliasOverrideForCommit, firstRotation.retireAliasAfterCommit);
        AsymmetricSecureDataHelper.putStoredAsymmetricPayloadForTests(prefs, STORAGE_KEY, staged, "cipher-one");
        prefs.edit().putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 2).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan thirdRotationPlan = AsymmetricSecureDataHelper.accessControlRotationPlan(
            context,
            prefs,
            STORAGE_KEY,
            1,
            true
        );
        AsymmetricSecureDataHelper.EncryptResult thirdRotation = new AsymmetricSecureDataHelper.EncryptResult(
            AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(STORAGE_KEY, canonical, "cipher-three"),
            false,
            thirdRotationPlan.activeAlias,
            thirdRotationPlan.stagedAlias,
            true
        );
        assertEquals(staged, thirdRotation.retireAliasAfterCommit);
        assertEquals(canonical, thirdRotation.aliasOverrideForCommit);
        assertNotEquals(thirdRotation.retireAliasAfterCommit, thirdRotation.aliasOverrideForCommit);
        AsymmetricSecureDataHelper.finishPendingAsymmetricRotation(context, STORAGE_KEY, thirdRotation);
    }

    @Test
    public void stagedRotationCommitFailure_restoresCiphertextAndAlias() throws java.io.IOException {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs
            .edit()
            .putString("secure_" + STORAGE_KEY, "old-cipher")
            .putInt(AsymmetricSecureDataHelper.secureFormatKey(STORAGE_KEY), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 1)
            .putInt(SecureCredentialPreferences.validityKey(STORAGE_KEY), 0)
            .putInt(LegacyItemCleanup.ownerKey(STORAGE_KEY), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_" + STORAGE_KEY, "new-cipher");
        editor.putInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), 2);
        boolean keyReplaced = LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(before, STORAGE_KEY, false);
        assertFalse(keyReplaced);
        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, keyReplaced);
        } catch (java.io.IOException expected) {
            // expected
        }
        assertEquals("old-cipher", prefs.getString("secure_" + STORAGE_KEY, null));
        assertEquals(1, prefs.getInt(SecureCredentialPreferences.accessControlKey(STORAGE_KEY), -1));
        AsymmetricSecureDataHelper.EncryptResult pending = new AsymmetricSecureDataHelper.EncryptResult(
            "new-cipher",
            false,
            canonical,
            staged,
            true
        );
        AsymmetricSecureDataHelper.abortPendingAsymmetricRotation(context, STORAGE_KEY, pending);
    }

    @Test
    public void isAsymmetricFormat_falseWhenFormatSlotStoresCredentialCiphertextString() {
        prefs.edit().putString(AsymmetricSecureDataHelper.secureFormatKey("site"), "credential-ciphertext").commit();
        assertFalse(AsymmetricSecureDataHelper.isAsymmetricFormat(prefs, "site"));
    }

    @Test
    public void refuseStorageKeyCollidingWithCredentialFormatSlot_allowsOwnSymmetricFormatMarker() throws Exception {
        // A timed write of the same key records FORMAT_SYMMETRIC; changing that value to per-use protection is allowed.
        prefs.edit().putInt(AsymmetricSecureDataHelper.secureFormatKey(STORAGE_KEY), AsymmetricSecureDataHelper.FORMAT_SYMMETRIC).commit();
        AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithCredentialFormatSlot(prefs, STORAGE_KEY);

        prefs.edit().putInt(AsymmetricSecureDataHelper.secureFormatKey(STORAGE_KEY), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC).commit();
        AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithCredentialFormatSlot(prefs, STORAGE_KEY);
    }

    @Test
    public void refuseStorageKeyCollidingWithCredentialFormatSlot_rejectsUnknownFormatInteger() throws Exception {
        prefs.edit().putInt(AsymmetricSecureDataHelper.secureFormatKey(STORAGE_KEY), 99).commit();
        try {
            AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithCredentialFormatSlot(prefs, STORAGE_KEY);
            fail("Expected collision rejection");
        } catch (GeneralSecurityException expected) {
            // expected
        }
    }

    @Test
    public void refuseStorageKeyCollidingWithOccupiedPayloadSlot_allowsRewriteOfOwnDataPayload() throws Exception {
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString(LegacyItemCleanup.securePayloadPreferenceKey(STORAGE_KEY), "earlier-ciphertext");
        LegacyItemCleanup.markOwner(editor, STORAGE_KEY, LegacyItemCleanup.OWNER_DATA);
        editor.commit();
        AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithOccupiedPayloadSlot(prefs, STORAGE_KEY);
    }

    @Test
    public void refuseStorageKeyCollidingWithOccupiedPayloadSlot_allowsRewriteOfUnmarkedEarlierReleasePayload() throws Exception {
        prefs.edit().putString(LegacyItemCleanup.securePayloadPreferenceKey(STORAGE_KEY), "earlier-ciphertext").commit();
        AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithOccupiedPayloadSlot(prefs, STORAGE_KEY);
    }

    @Test
    public void refuseStorageKeyCollidingWithOccupiedPayloadSlot_rejectsPayloadOwnedByCredentials() throws Exception {
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString(LegacyItemCleanup.securePayloadPreferenceKey(STORAGE_KEY), "credential-ciphertext");
        LegacyItemCleanup.markOwner(editor, STORAGE_KEY, LegacyItemCleanup.OWNER_CREDENTIALS);
        editor.commit();
        try {
            AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithOccupiedPayloadSlot(prefs, STORAGE_KEY);
            fail("Expected collision rejection");
        } catch (GeneralSecurityException expected) {
            // expected
        }
    }

    @Test
    public void refuseStorageKeyCollidingWithOccupiedPayloadSlot_rejectsPlainCredentialHalf() throws Exception {
        // secure_data_x-username is also the username entry of plain credential server secure_data_x.
        String storageKey = "data_x-username";
        prefs
            .edit()
            .putString(LegacyItemCleanup.securePayloadPreferenceKey(storageKey), "u")
            .putString("secure_data_x-password", "p")
            .commit();
        try {
            AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithOccupiedPayloadSlot(prefs, storageKey);
            fail("Expected collision rejection");
        } catch (GeneralSecurityException expected) {
            // expected
        }
    }

    @Test
    public void refuseStorageKeyCollidingWithOccupiedPayloadSlot_rejectsIntegerInPayloadSlot() throws Exception {
        prefs
            .edit()
            .putInt(LegacyItemCleanup.securePayloadPreferenceKey("token_format"), AsymmetricSecureDataHelper.FORMAT_SYMMETRIC)
            .commit();
        try {
            AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithOccupiedPayloadSlot(prefs, "token_format");
            fail("Expected collision rejection");
        } catch (GeneralSecurityException expected) {
            // expected
        }
    }

    @Test
    public void resolveAsymmetricAlias_treatsIntegerPayloadSlotAsAbsent() throws Exception {
        prefs
            .edit()
            .putInt(LegacyItemCleanup.securePayloadPreferenceKey("token_format"), AsymmetricSecureDataHelper.FORMAT_SYMMETRIC)
            .commit();
        assertEquals(
            AsymmetricSecureDataHelper.asymmetricAlias("token_format"),
            AsymmetricSecureDataHelper.resolveAsymmetricAlias(context, "token_format")
        );
    }

    @Test
    public void isAliasReservedByOtherProtectedServer_includesMetadataSuffixNamedAsymmetricDataKey() throws Exception {
        String storageKey = "data_token_format";
        String rotationAlias = AsymmetricSecureDataHelper.stagedAsymmetricAlias(storageKey);
        String stored = AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(storageKey, rotationAlias, "cipher");
        prefs
            .edit()
            .putString("secure_" + storageKey, stored)
            .putInt(AsymmetricSecureDataHelper.secureFormatKey(storageKey), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .commit();
        assertTrue(CredentialKeyRegeneration.isAliasReservedByOtherProtectedServer(prefs, rotationAlias, "other-server"));
        assertFalse(CredentialKeyRegeneration.mayDeletePlainServerNameKeystoreAlias(prefs, rotationAlias));
    }

    @Test
    public void isAliasReservedByOtherProtectedServer_includesEmbeddedAsymmetricRotationAlias() throws Exception {
        String rotationAlias = AsymmetricSecureDataHelper.stagedAsymmetricAlias("token");
        String stored = AsymmetricSecureDataHelper.formatStoredAsymmetricPayload("token", rotationAlias, "cipher");
        prefs
            .edit()
            .putString("secure_token", stored)
            .putInt(AsymmetricSecureDataHelper.secureFormatKey("token"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .commit();
        assertTrue(CredentialKeyRegeneration.isAliasReservedByOtherProtectedServer(prefs, rotationAlias, "other-server"));
        assertFalse(CredentialKeyRegeneration.mayDeletePlainServerNameKeystoreAlias(prefs, rotationAlias));
    }

    @Test
    public void listProtectedAsymmetricStorageKeys_ignoresFormatMetadataPreferenceKeys() {
        prefs
            .edit()
            .putInt(AsymmetricSecureDataHelper.secureFormatKey("token"), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putString("secure_token", AsymmetricSecureDataHelper.STORED_EMBEDDED_ALIAS_PREFIX + "a:c")
            .commit();
        assertTrue(AsymmetricSecureDataHelper.hasAsymmetricProtectedPayloadInSnapshot(prefs.getAll(), "token"));
        prefs.edit().remove("secure_token").commit();
        prefs.edit().putInt("secure_token_format", AsymmetricSecureDataHelper.FORMAT_SYMMETRIC).commit();
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricProtectedPayloadInSnapshot(prefs.getAll(), "token_format"));
    }

    @Test
    public void pickAsymmetricRotationDestination_includesStagedWhenActiveIsNumbered() throws GeneralSecurityException {
        String active = AsymmetricSecureDataHelper.numberedAsymmetricRotationAlias(STORAGE_KEY, 2);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        prefs.edit().putString(LegacyItemCleanup.credentialUsernameKey(canonical), "u").commit();
        String picked = AsymmetricSecureDataHelper.pickAsymmetricRotationDestination(prefs, STORAGE_KEY, active);
        assertEquals(staged, picked);
    }

    @Test
    public void pickAsymmetricRotationDestination_neverSelectsActiveAlias() throws GeneralSecurityException {
        String active = AsymmetricSecureDataHelper.numberedAsymmetricRotationAlias(STORAGE_KEY, 2);
        String picked = AsymmetricSecureDataHelper.pickAsymmetricRotationDestination(prefs, STORAGE_KEY, active);
        assertNotEquals(active, picked);
    }

    @Test
    public void legacyNumberedAsymmetricAlias_collidesWithOtherStorageKeyStagedAlias() {
        assertEquals(
            AsymmetricSecureDataHelper.stagedAsymmetricAlias("data_foo_2"),
            AsymmetricSecureDataHelper.legacyNumberedAsymmetricRotationAlias("data_foo", 2)
        );
        assertNotEquals(
            AsymmetricSecureDataHelper.stagedAsymmetricAlias("data_foo_2"),
            AsymmetricSecureDataHelper.numberedAsymmetricRotationAlias("data_foo", 2)
        );
    }

    @Test
    public void rotatingDataFoo_doesNotSelectDataFoo2StagedAlias() throws GeneralSecurityException {
        String foo = "data_foo";
        String foo2 = "data_foo_2";
        String foo2Staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(foo2);
        AsymmetricSecureDataHelper.putStoredAsymmetricPayloadForTests(prefs, foo2, foo2Staged, "cipher2");
        prefs.edit().putInt(AsymmetricSecureDataHelper.secureFormatKey(foo2), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC).commit();
        prefs
            .edit()
            .putString(LegacyItemCleanup.credentialUsernameKey(AsymmetricSecureDataHelper.stagedAsymmetricAlias(foo)), "u")
            .commit();
        String picked = AsymmetricSecureDataHelper.pickAsymmetricRotationDestination(
            prefs,
            foo,
            AsymmetricSecureDataHelper.asymmetricAlias(foo)
        );
        assertNotEquals(foo2Staged, picked);
        assertNotEquals(AsymmetricSecureDataHelper.legacyNumberedAsymmetricRotationAlias(foo, 2), picked);
        assertEquals(AsymmetricSecureDataHelper.numberedAsymmetricRotationAlias(foo, 2), picked);
    }

    @Test
    public void protectedDataSnapshot_includesEmbeddedAliasFromPayload() {
        String storageKey = STORAGE_KEY;
        String embedded = AsymmetricSecureDataHelper.numberedAsymmetricRotationAlias(storageKey, 3);
        java.util.Map<String, Object> before = new java.util.HashMap<>();
        before.put("secure_" + storageKey, AsymmetricSecureDataHelper.formatStoredAsymmetricPayload(storageKey, embedded, "cipher"));
        assertTrue(
            LegacyItemCleanup.keystoreAliasesRetiredByPlainWrite(before, storageKey, LegacyItemCleanup.OWNER_DATA).contains(embedded)
        );
    }

    @Test
    public void deletingDataFoo_preservesDataFoo2StagedAlias() throws Exception {
        String foo = "data_foo";
        String foo2 = "data_foo_2";
        String foo2Staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(foo2);
        AsymmetricSecureDataHelper.putStoredAsymmetricPayloadForTests(prefs, foo2, foo2Staged, "cipher2");
        prefs.edit().putInt(AsymmetricSecureDataHelper.secureFormatKey(foo2), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC).commit();
        assertTrue(AsymmetricSecureDataHelper.isAliasReservedByOtherProtectedAsymmetricData(prefs, foo2Staged, foo));
        assertFalse(AsymmetricSecureDataHelper.mayDeleteAsymmetricKeystoreAlias(prefs, foo2Staged, foo));
        KeyStore ks = TestAliasKeyStore.create(foo2Staged);
        AsymmetricSecureDataHelper.deleteAsymmetricKeystoreAliasesForStorageKey(ks, prefs, foo);
        assertTrue(ks.containsAlias(foo2Staged));
    }

    @Test
    public void deleteKeystoreAliasIfUnused_retainsRotationAliasReservedByPlainCredentials() throws Exception {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs.edit().putString(LegacyItemCleanup.credentialUsernameKey(staged), "u").commit();
        KeyStore ks = TestAliasKeyStore.create(canonical, staged);
        AsymmetricSecureDataHelper.deleteKeystoreAliasIfUnused(ks, prefs, staged, STORAGE_KEY);
        AsymmetricSecureDataHelper.deleteKeystoreAliasIfUnused(ks, prefs, canonical, STORAGE_KEY);
        assertTrue(ks.containsAlias(staged));
        assertFalse(ks.containsAlias(canonical));
        assertTrue(TestAliasKeyStore.deletedAliases.contains(canonical));
        assertFalse(TestAliasKeyStore.deletedAliases.contains(staged));
    }

    private static final class TestAliasKeyStore {

        static final Set<String> aliases = new HashSet<>();
        static final List<String> deletedAliases = new ArrayList<>();

        static KeyStore create(String... initialAliases) throws Exception {
            aliases.clear();
            deletedAliases.clear();
            Collections.addAll(aliases, initialAliases);
            KeyStore ks = new KeyStore(new TestAliasKeyStoreSpi(), null, "TestAliasKeyStore") {};
            ks.load(null);
            return ks;
        }
    }

    private static final class TestAliasKeyStoreSpi extends KeyStoreSpi {

        @Override
        public Key engineGetKey(String alias, char[] password) {
            return null;
        }

        @Override
        public Certificate[] engineGetCertificateChain(String alias) {
            return null;
        }

        @Override
        public Certificate engineGetCertificate(String alias) {
            return null;
        }

        @Override
        public Date engineGetCreationDate(String alias) {
            return null;
        }

        @Override
        public void engineSetKeyEntry(String alias, Key key, char[] password, Certificate[] chain) {}

        @Override
        public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain) {}

        @Override
        public void engineSetCertificateEntry(String alias, Certificate cert) {}

        @Override
        public void engineDeleteEntry(String alias) {
            TestAliasKeyStore.deletedAliases.add(alias);
            TestAliasKeyStore.aliases.remove(alias);
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(TestAliasKeyStore.aliases);
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return TestAliasKeyStore.aliases.contains(alias);
        }

        @Override
        public int engineSize() {
            return TestAliasKeyStore.aliases.size();
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            return TestAliasKeyStore.aliases.contains(alias);
        }

        @Override
        public boolean engineIsCertificateEntry(String alias) {
            return false;
        }

        @Override
        public String engineGetCertificateAlias(Certificate cert) {
            return null;
        }

        @Override
        public void engineLoad(InputStream stream, char[] password) {}

        @Override
        public void engineStore(OutputStream stream, char[] password) {}

        @Override
        public void engineLoad(KeyStore.LoadStoreParameter param) {}

        @Override
        public void engineStore(KeyStore.LoadStoreParameter param) {}
    }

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
}

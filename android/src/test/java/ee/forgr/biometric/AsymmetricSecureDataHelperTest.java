package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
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
        assertEquals("secure_data_mykey_format", AsymmetricSecureDataHelper.secureFormatKey("data_mykey"));
    }

    @Test
    public void asymmetricAlias_usesExpectedPrefix() {
        assertEquals("NativeBiometricAsymmetric_data_mykey", AsymmetricSecureDataHelper.asymmetricAlias("data_mykey"));
    }

    @Test
    public void stagedAsymmetricAlias_doesNotCollideWithSiblingStorageKeyCanonicalAlias() {
        String primary = "data_foo";
        String sibling = "data_foo_staged";
        assertNotEquals(AsymmetricSecureDataHelper.stagedAsymmetricAlias(primary), AsymmetricSecureDataHelper.asymmetricAlias(sibling));
    }

    @Test
    public void asymmetricAliasOverrideKey_doesNotCollideWithSiblingSecurePayloadKey() {
        String primary = "data_foo";
        String sibling = "data_foo_asymmetric_alias";
        assertNotEquals(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(primary), "secure_" + sibling);
    }

    @Test
    public void resolveAsymmetricAlias_ignoresSiblingPayloadStoredAtLegacyCollisionKeyName() {
        String primary = "data_foo";
        String siblingPayloadKey = "secure_data_foo_asymmetric_alias";
        prefs.edit().putString(siblingPayloadKey, "sibling-cipher").commit();
        assertEquals(
            AsymmetricSecureDataHelper.asymmetricAlias(primary),
            AsymmetricSecureDataHelper.resolveAsymmetricAlias(prefs, primary)
        );
    }

    @Test
    public void clearAliasOverridePreferences_doesNotRemoveSiblingSecurePayload() {
        String primary = "data_foo";
        String siblingPayloadKey = "secure_data_foo_asymmetric_alias";
        prefs
            .edit()
            .putString(siblingPayloadKey, "sibling-cipher")
            .putString(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(primary), "alias-override")
            .commit();
        SharedPreferences.Editor editor = prefs.edit();
        AsymmetricSecureDataHelper.clearAliasOverridePreferences(editor, primary);
        editor.commit();
        assertEquals("sibling-cipher", prefs.getString(siblingPayloadKey, null));
        assertFalse(prefs.contains(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(primary)));
    }

    @Test
    public void requiresRotation_whenStoredAccessControlDiffers() {
        prefs.edit().putInt("secure_" + STORAGE_KEY + "_access_control", 1).commit();
        assertTrue(AsymmetricSecureDataHelper.requiresAsymmetricAccessControlRotation(prefs, STORAGE_KEY, 2));
        assertFalse(AsymmetricSecureDataHelper.requiresAsymmetricAccessControlRotation(prefs, STORAGE_KEY, 1));
    }

    @Test
    public void resolveAsymmetricAlias_prefersStoredOverride() {
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs.edit().putString(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY), staged).commit();
        assertEquals(staged, AsymmetricSecureDataHelper.resolveAsymmetricAlias(prefs, STORAGE_KEY));
    }

    @Test
    public void accessControlRotationPlan_rotatesAgainstActiveCanonicalAlias() {
        prefs.edit().putInt("secure_" + STORAGE_KEY + "_access_control", 1).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan plan = AsymmetricSecureDataHelper.accessControlRotationPlan(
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
    public void accessControlRotationPlan_rotatesBackToCanonicalWhenActiveIsStaged() {
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs
            .edit()
            .putString(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY), staged)
            .putInt("secure_" + STORAGE_KEY + "_access_control", 2)
            .commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan plan = AsymmetricSecureDataHelper.accessControlRotationPlan(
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
    public void accessControlRotationPlan_skipsWhenAccessControlMatches() {
        prefs.edit().putInt("secure_" + STORAGE_KEY + "_access_control", 2).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan plan = AsymmetricSecureDataHelper.accessControlRotationPlan(
            prefs,
            STORAGE_KEY,
            2,
            true
        );
        assertFalse(plan.rotate);
        assertNull(plan.stagedAlias);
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
        AsymmetricSecureDataHelper.EncryptResult retained = new AsymmetricSecureDataHelper.EncryptResult(
            "cipher",
            true,
            AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY),
            staged,
            true
        );
        prefs
            .edit()
            .putString("secure_" + STORAGE_KEY, "cipher")
            .putString(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY), staged)
            .commit();
        assertFalse(AsymmetricSecureDataHelper.shouldAbortStagedAliasAfterFailure(context, STORAGE_KEY, retained));
    }

    @Test
    public void accessControlRotation_encryptPlansNeverRetireDestinationAlias() {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs.edit().putInt("secure_" + STORAGE_KEY + "_access_control", 1).commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan first = AsymmetricSecureDataHelper.accessControlRotationPlan(
            prefs,
            STORAGE_KEY,
            2,
            true
        );
        assertNotEquals(first.stagedAlias, first.activeAlias);
        prefs
            .edit()
            .putString(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY), first.stagedAlias)
            .putInt("secure_" + STORAGE_KEY + "_access_control", 2)
            .commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan second = AsymmetricSecureDataHelper.accessControlRotationPlan(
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
    public void accessControlRotation_1_2_1_secondRotationNeverRetiresDestinationAlias() {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        AsymmetricSecureDataHelper.EncryptResult firstRotation = new AsymmetricSecureDataHelper.EncryptResult(
            "cipher-one",
            false,
            canonical,
            staged,
            true
        );
        assertFalse(firstRotation.keyReplaced);
        assertNotEquals(firstRotation.aliasOverrideForCommit, firstRotation.retireAliasAfterCommit);
        prefs
            .edit()
            .putString(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY), staged)
            .putInt("secure_" + STORAGE_KEY + "_access_control", 2)
            .commit();
        AsymmetricSecureDataHelper.AccessControlRotationPlan thirdRotationPlan = AsymmetricSecureDataHelper.accessControlRotationPlan(
            prefs,
            STORAGE_KEY,
            1,
            true
        );
        AsymmetricSecureDataHelper.EncryptResult thirdRotation = new AsymmetricSecureDataHelper.EncryptResult(
            "cipher-three",
            false,
            thirdRotationPlan.activeAlias,
            thirdRotationPlan.stagedAlias,
            true
        );
        assertEquals(staged, thirdRotation.retireAliasAfterCommit);
        assertEquals(canonical, thirdRotation.aliasOverrideForCommit);
        assertNotEquals(thirdRotation.retireAliasAfterCommit, thirdRotation.aliasOverrideForCommit);
        AsymmetricSecureDataHelper.finishPendingAsymmetricRotation(context, thirdRotation);
    }

    @Test
    public void stagedRotationCommitFailure_restoresCiphertextAndAlias() throws java.io.IOException {
        String canonical = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        String staged = AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY);
        prefs
            .edit()
            .putString("secure_" + STORAGE_KEY, "old-cipher")
            .putInt(AsymmetricSecureDataHelper.secureFormatKey(STORAGE_KEY), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC)
            .putInt("secure_" + STORAGE_KEY + "_access_control", 1)
            .putInt("secure_" + STORAGE_KEY + "_validity", 0)
            .putInt(LegacyItemCleanup.ownerKey(STORAGE_KEY), LegacyItemCleanup.OWNER_DATA)
            .commit();
        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
        LegacyItemCleanup.TrackingEditor editor = new FailingDiskEditor(prefs.edit());
        editor.putString("secure_" + STORAGE_KEY, "new-cipher");
        editor.putString(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY), staged);
        editor.putInt("secure_" + STORAGE_KEY + "_access_control", 2);
        boolean keyReplaced = LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(before, STORAGE_KEY, false);
        assertFalse(keyReplaced);
        try {
            LegacyItemCleanup.commitPairedWithKey(prefs, editor, before, keyReplaced);
        } catch (java.io.IOException expected) {
            // expected
        }
        assertEquals("old-cipher", prefs.getString("secure_" + STORAGE_KEY, null));
        assertFalse(prefs.contains(AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY)));
        assertEquals(1, prefs.getInt("secure_" + STORAGE_KEY + "_access_control", -1));
        AsymmetricSecureDataHelper.EncryptResult pending = new AsymmetricSecureDataHelper.EncryptResult(
            "new-cipher",
            false,
            canonical,
            staged,
            true
        );
        AsymmetricSecureDataHelper.abortPendingAsymmetricRotation(context, STORAGE_KEY, pending);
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

    @Test
    public void finishPendingRotation_doesNotWriteAliasOverrideToPrefs() {
        String overrideKey = AsymmetricSecureDataHelper.asymmetricAliasOverrideKey(STORAGE_KEY);
        prefs.edit().putString(overrideKey, "pending-staged").commit();
        AsymmetricSecureDataHelper.EncryptResult retired = new AsymmetricSecureDataHelper.EncryptResult(
            "cipher",
            true,
            AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY),
            AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY),
            true
        );
        AsymmetricSecureDataHelper.finishPendingAsymmetricRotation(context, retired);
        assertEquals("pending-staged", prefs.getString(overrideKey, null));
    }
}

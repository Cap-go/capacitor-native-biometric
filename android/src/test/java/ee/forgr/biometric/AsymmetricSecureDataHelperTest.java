package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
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
        AsymmetricSecureDataHelper.AccessControlRotationPlan plan = AsymmetricSecureDataHelper.accessControlRotationPlan(
            prefs,
            STORAGE_KEY,
            2,
            true
        );
        prefs.edit().putInt("secure_" + STORAGE_KEY + "_access_control", 1).commit();
        plan = AsymmetricSecureDataHelper.accessControlRotationPlan(prefs, STORAGE_KEY, 2, true);
        assertTrue(plan.rotate);
        assertEquals(AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY), plan.activeAlias);
        assertEquals(AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY), plan.stagedAlias);
    }

    @Test
    public void accessControlRotationPlan_rotatesAgainstActiveStagedOverride() {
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
        assertEquals(AsymmetricSecureDataHelper.stagedAsymmetricAlias(STORAGE_KEY), plan.stagedAlias);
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

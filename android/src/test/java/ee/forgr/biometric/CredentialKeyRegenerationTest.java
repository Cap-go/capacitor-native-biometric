package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

@RunWith(RobolectricTestRunner.class)
public class CredentialKeyRegenerationTest {

    private SharedPreferences prefs;

    @Before
    public void setUp() {
        Context context = RuntimeEnvironment.getApplication();
        prefs = context.getSharedPreferences("CredentialKeyRegenerationTest", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @Test
    public void detectsAccessControlChange() {
        assertTrue(CredentialKeyRegeneration.needsRegenerationForExistingAlias(0, 0, 2, 1));
        assertFalse(CredentialKeyRegeneration.needsRegenerationForExistingAlias(0, 0, 1, 1));
    }

    @Test
    public void detectsValidityDurationChange() {
        assertTrue(CredentialKeyRegeneration.needsRegenerationForExistingAlias(30, 60, 2, 2));
        assertFalse(CredentialKeyRegeneration.needsRegenerationForExistingAlias(30, 30, 2, 2));
    }

    @Test
    public void ignoresRequestedZeroAccessControl() {
        assertFalse(CredentialKeyRegeneration.needsRegenerationForExistingAlias(0, 0, 2, 0));
    }

    @Test
    public void rotationDestination_alternatesBetweenCanonicalAndStaged() {
        String server = "example.com";
        String canonical = CredentialKeyRegeneration.canonicalAlias(server);
        String staged = CredentialKeyRegeneration.stagedAlias(server);
        assertEquals(staged, CredentialKeyRegeneration.rotationDestinationForActiveAlias(canonical, server));
        assertEquals(canonical, CredentialKeyRegeneration.rotationDestinationForActiveAlias(staged, server));
        assertFalse(staged.equals(CredentialKeyRegeneration.canonicalAlias("Rotation_example.com")));
    }

    @Test
    public void pickRotationDestination_avoidsCanonicalAliasOfAnotherServer() throws Exception {
        String other = "Rotation_example.com";
        prefs.edit().putString("secure_" + other, "ciphertext").commit();
        String picked = CredentialKeyRegeneration.pickRotationDestination(
            prefs,
            "example.com",
            CredentialKeyRegeneration.canonicalAlias("example.com")
        );
        assertNotEquals(CredentialKeyRegeneration.canonicalAlias(other), picked);
    }

    @Test
    public void legacyNumberedAliasForExample_collidesWithExample2StagedAlias() {
        assertEquals(
            CredentialKeyRegeneration.stagedAlias("example_2"),
            CredentialKeyRegeneration.legacyNumberedRotationAlias("example", 2)
        );
        assertNotEquals(CredentialKeyRegeneration.stagedAlias("example_2"), CredentialKeyRegeneration.numberedRotationAlias("example", 2));
    }

    @Test
    public void example2ProtectedPayload_reservesStagedAliasFromExampleDeletion() throws Exception {
        String example2Staged = CredentialKeyRegeneration.stagedAlias("example_2");
        prefs
            .edit()
            .putString("secure_example_2", ProtectedCredentialPreferences.formatStoredCredentialPayload("example_2", example2Staged, "c"))
            .commit();
        assertTrue(CredentialKeyRegeneration.isAliasReservedByOtherProtectedServer(prefs, example2Staged, "example"));
        assertFalse(CredentialKeyRegeneration.mayDeleteCredentialKeystoreAlias(prefs, example2Staged, "example"));
    }
}

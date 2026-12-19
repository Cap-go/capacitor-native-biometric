package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class CredentialKeyRegenerationTest {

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
    }
}

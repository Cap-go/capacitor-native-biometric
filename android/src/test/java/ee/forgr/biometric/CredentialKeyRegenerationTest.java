package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.KeyStoreSpi;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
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
    public void pickRotationDestination_neverSelectsActiveAlias() throws Exception {
        String server = "example.com";
        String active = CredentialKeyRegeneration.numberedRotationAlias(server, 2);
        String picked = CredentialKeyRegeneration.pickRotationDestination(prefs, server, active);
        assertNotEquals(active, picked);
    }

    @Test
    public void pickRotationDestination_includesUnnumberedStagedWhenActiveIsNumbered() throws Exception {
        String server = "example.com";
        String active = CredentialKeyRegeneration.numberedRotationAlias(server, 2);
        String staged = CredentialKeyRegeneration.stagedAlias(server);
        String canonical = CredentialKeyRegeneration.canonicalAlias(server);
        prefs.edit().putString(LegacyItemCleanup.credentialUsernameKey(canonical), "u").commit();
        String picked = CredentialKeyRegeneration.pickRotationDestination(prefs, server, active);
        assertEquals(staged, picked);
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

    @Test
    public void mayDeletePlainServerNameKeystoreAlias_respectsOtherProtectedReservation() throws Exception {
        String example2Staged = CredentialKeyRegeneration.stagedAlias("example_2");
        prefs
            .edit()
            .putString("secure_example_2", ProtectedCredentialPreferences.formatStoredCredentialPayload("example_2", example2Staged, "c"))
            .commit();
        assertFalse(CredentialKeyRegeneration.mayDeletePlainServerNameKeystoreAlias(prefs, example2Staged));
        assertTrue(CredentialKeyRegeneration.mayDeletePlainServerNameKeystoreAlias(prefs, "orphan-server"));
    }

    @Test
    public void resolveCredentialKeyAlias_returnsPrefsAliasWhenKeystoreContainsIt() throws Exception {
        String server = "example.com";
        String embedded = CredentialKeyRegeneration.numberedRotationAlias(server, 2);
        prefs
            .edit()
            .putString("secure_" + server, ProtectedCredentialPreferences.formatStoredCredentialPayload(server, embedded, "cipher"))
            .commit();
        KeyStore ks = FailingDeleteKeyStore.create(embedded);
        assertEquals(embedded, CredentialKeyRegeneration.resolveCredentialKeyAlias(prefs, server, ks));
    }

    @Test
    public void aliasesFromSnapshot_includesEmbeddedAliasFromPayload() {
        String server = "example.com";
        String embedded = CredentialKeyRegeneration.numberedRotationAlias(server, 3);
        java.util.Map<String, Object> before = new java.util.HashMap<>();
        before.put("secure_" + server, ProtectedCredentialPreferences.formatStoredCredentialPayload(server, embedded, "cipher"));
        assertTrue(
            LegacyItemCleanup.keystoreAliasesRetiredByPlainWrite(before, server, LegacyItemCleanup.OWNER_CREDENTIALS).contains(embedded)
        );
    }

    @Test
    public void deleteCredentialKeystoreAliases_propagatesDeleteFailure() throws Exception {
        String server = "example.com";
        String canonical = CredentialKeyRegeneration.canonicalAlias(server);
        KeyStore ks = FailingDeleteKeyStore.create(canonical);
        try {
            CredentialKeyRegeneration.deleteCredentialKeystoreAliasesForServer(ks, prefs, server);
            fail("Expected delete failure");
        } catch (GeneralSecurityException expected) {
            // expected
        }
    }

    private static final class FailingDeleteKeyStore {

        static KeyStore create(String alias) throws Exception {
            KeyStore ks = new KeyStore(new FailingDeleteKeyStoreSpi(alias), null, "FailingDeleteKeyStore") {};
            ks.load(null);
            return ks;
        }
    }

    @Test
    public void ensureAliasAvailableForPlainCredentialWrite_rejectsReservedAliasBeforeKeystoreLookup() throws Exception {
        String alias = "plainWriteReservedExistingAlias";
        CredentialKeyRegeneration.reserveCredentialRotationDestination(alias);
        try {
            try {
                CredentialKeyRegeneration.ensureAliasAvailableForPlainCredentialWrite(alias);
                fail("expected GeneralSecurityException");
            } catch (GeneralSecurityException expected) {
                assertTrue(expected.getMessage().contains("reserved"));
            }
        } finally {
            CredentialKeyRegeneration.releaseCredentialRotationDestination(alias);
        }
        CredentialKeyRegeneration.ensureAliasAvailableForPlainCredentialWrite(alias);
    }

    private static final class FailingDeleteKeyStoreSpi extends KeyStoreSpi {

        private final Set<String> aliases = new HashSet<>();

        FailingDeleteKeyStoreSpi(String alias) {
            aliases.add(alias);
        }

        @Override
        public void engineDeleteEntry(String alias) throws KeyStoreException {
            throw new KeyStoreException("simulated delete failure");
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return aliases.contains(alias);
        }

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
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(aliases);
        }

        @Override
        public int engineSize() {
            return aliases.size();
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            return aliases.contains(alias);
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
}

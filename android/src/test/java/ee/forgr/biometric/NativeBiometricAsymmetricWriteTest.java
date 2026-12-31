package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.KeySpec;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.util.ReflectionHelpers;

/** Asymmetric writes that follow a rotation interrupted between committing its bundle and promoting it. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class NativeBiometricAsymmetricWriteTest {

    private static final String DATA_KEY = "token";
    private static final String STORAGE_KEY = "data_token";
    private static final String SYMMETRIC_STAGED_ALIAS = "NativeBiometricSecurePending_" + STORAGE_KEY;
    private static final int CURRENT_SET = 1;
    private static final int BIOMETRY_ANY = 2;

    private Context context;
    private KeyStore keyStore;
    private String defaultAlias;
    private String stagingAlias;

    @Before
    public void setUp() throws Exception {
        context = RuntimeEnvironment.getApplication();
        InMemoryKeyStoreSpi.ENTRIES.clear();
        Security.addProvider(new InMemoryKeyStoreProvider());
        keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        defaultAlias = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        stagingAlias = AsymmetricSecureDataHelper.asymmetricStagingKeystoreAlias(STORAGE_KEY);
    }

    @After
    public void tearDown() {
        Security.removeProvider(InMemoryKeyStoreProvider.NAME);
    }

    @Test
    public void setData_afterInterruptedRotationToDefaultKey_readsNewValue() throws Exception {
        seedInterruptedRotationToDefaultKey();

        assertTrue(setData(context, "new", BIOMETRY_ANY).resolved);

        assertEquals("new", readSecureData());
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPersistBundle(context, STORAGE_KEY));
        assertEquals(defaultAlias, AsymmetricSecureDataHelper.resolveActiveAsymmetricAlias(context, STORAGE_KEY));
        assertFalse("previous active key survived", keyStore.containsAlias(stagingAlias));
    }

    @Test
    public void setData_afterInterruptedRotationInLegacyMetadata_readsNewValue() throws Exception {
        seedInterruptedRotationToDefaultKey();
        String raw = AsymmetricSecureDataHelper.readAsymmetricPersistBundleRaw(context, STORAGE_KEY);
        assertTrue(AsymmetricSecureDataHelper.clearAsymmetricPersistBundle(context, STORAGE_KEY));
        AsymmetricSecureDataHelper.keystoreAliasMetadataPrefs(context)
            .edit()
            .putString("asymmetric_persist_record_" + STORAGE_KEY, raw)
            .commit();
        assertEquals("previous", readSecureData());

        assertTrue(setData(context, "new", BIOMETRY_ANY).resolved);

        assertEquals("new", readSecureData());
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPersistBundle(context, STORAGE_KEY));
    }

    @Test
    public void setData_whenBundleReplacementIsNotPersisted_rejectsAndKeepsPreviousValue() throws Exception {
        seedInterruptedRotationToDefaultKey();

        RecordingCall call = setData(
            new FailingCommitContext(context, AsymmetricSecureDataHelper.KEYSTORE_PERSIST_BUNDLE_PREFS),
            "new",
            BIOMETRY_ANY
        );

        assertFalse("write reported success", call.resolved);
        assertEquals("Failed to save data", call.rejection);
        assertEquals("previous", readSecureData());
    }

    @Test
    public void cleanupInvalidatedData_afterInterruptedRotation_removesBundle() throws Exception {
        seedInterruptedRotationToStagedKey();

        cleanupInvalidatedData();

        assertFalse("persist bundle survived", AsymmetricSecureDataHelper.hasAsymmetricPersistBundle(context, STORAGE_KEY));
        assertNull(AsymmetricSecureDataHelper.readProtectedAsymmetricCiphertext(context, STORAGE_KEY));
        assertFalse(keyStore.containsAlias(stagingAlias));
        assertFalse(keyStore.containsAlias(defaultAlias));
    }

    @Test
    public void setData_afterInterruptedRotationAndInvalidatedDataCleanup_readsNewValue() throws Exception {
        seedInterruptedRotationToStagedKey();
        cleanupInvalidatedData();

        assertTrue(setData(context, "new", CURRENT_SET).resolved);

        assertEquals("new", readSecureData());
    }

    @Test
    public void setData_whenBundleOutlivesItsKey_readsNewValue() throws Exception {
        seedInterruptedRotationToStagedKey();
        // Process death between deleting the keys and clearing the bundle.
        AsymmetricSecureDataHelper.deleteAsymmetricKey(context, STORAGE_KEY);
        assertTrue(AsymmetricSecureDataHelper.hasAsymmetricPersistBundle(context, STORAGE_KEY));

        assertTrue(setData(context, "new", CURRENT_SET).resolved);

        assertEquals("new", readSecureData());
        assertFalse(AsymmetricSecureDataHelper.hasAsymmetricPersistBundle(context, STORAGE_KEY));
    }

    @Test
    public void setData_afterInterruptedFirstRotation_removesLeftoverDefaultKey() throws Exception {
        seedInterruptedRotationToStagedKey();
        assertTrue(keyStore.containsAlias(defaultAlias));

        // The staged key already matches the request, so this write reuses it instead of rotating again.
        assertTrue(setData(context, "new", CURRENT_SET, true).resolved);

        assertEquals(stagingAlias, AsymmetricSecureDataHelper.resolveActiveAsymmetricAlias(context, STORAGE_KEY));
        assertTrue("key of the current value was removed", keyStore.containsAlias(stagingAlias));
        assertEquals("new", readSecureData());
        assertFalse("leftover default key survived", keyStore.containsAlias(defaultAlias));
    }

    @Test
    public void setData_replacesSymmetricBundle() throws Exception {
        seedSymmetricBundle();

        assertTrue(setData(context, "new", BIOMETRY_ANY).resolved);

        assertEquals("new", readSecureData());
        assertFalse(AsymmetricSecureDataHelper.hasCredentialPersistBundle(context, STORAGE_KEY));
        assertEquals(0, AsymmetricSecureDataHelper.readEffectiveCredentialValidity(context, STORAGE_KEY));
    }

    @Test
    public void setData_replacingSymmetricBundle_removesItsStagedKey() throws Exception {
        seedSymmetricBundle();
        putKey(SYMMETRIC_STAGED_ALIAS);
        putKey("NativeBiometricSecurePending_data_other");

        assertTrue(setData(context, "new", BIOMETRY_ANY).resolved);

        assertEquals("new", readSecureData());
        assertFalse("staged key survived", keyStore.containsAlias(SYMMETRIC_STAGED_ALIAS));
        assertTrue("key of another value was removed", keyStore.containsAlias("NativeBiometricSecurePending_data_other"));
    }

    @Test
    public void setData_replacingRotatedSymmetricValue_removesItsKeyAndAlias() throws Exception {
        seedSymmetricBundle();
        putKey(SYMMETRIC_STAGED_ALIAS);
        assertTrue(AsymmetricSecureDataHelper.promoteCredentialPersistBundle(context, STORAGE_KEY));

        assertTrue(setData(context, "new", BIOMETRY_ANY).resolved);

        assertEquals("new", readSecureData());
        assertFalse("staged key survived", keyStore.containsAlias(SYMMETRIC_STAGED_ALIAS));
        assertNull(AsymmetricSecureDataHelper.readCredentialActiveAliasOverride(context, STORAGE_KEY));
    }

    @Test
    public void setData_whenSymmetricBundleRemainsStored_keepsItsStagedKey() throws Exception {
        seedSymmetricBundle();
        putKey(SYMMETRIC_STAGED_ALIAS);

        assertSymmetricBundleRemovalFailure(AsymmetricSecureDataHelper.KEYSTORE_PERSIST_BUNDLE_PREFS);

        assertTrue("key of the stored value was removed", keyStore.containsAlias(SYMMETRIC_STAGED_ALIAS));
    }

    @Test
    public void setData_whileAnotherPromptIsOpen_keepsSymmetricKeysUntilNextWrite() throws Exception {
        AtomicLong inFlight = ReflectionHelpers.getStaticField(NativeBiometric.class, "AUTH_ACTIVITY_IN_FLIGHT");
        putKey(SYMMETRIC_STAGED_ALIAS);
        inFlight.set(1);
        try {
            assertTrue(setData(context, "first", BIOMETRY_ANY).resolved);
            assertTrue("key of an open write was removed", keyStore.containsAlias(SYMMETRIC_STAGED_ALIAS));
        } finally {
            inFlight.set(NativeBiometric.NO_AUTH_REQUEST);
        }

        assertTrue(setData(context, "second", BIOMETRY_ANY).resolved);

        assertFalse("staged key survived", keyStore.containsAlias(SYMMETRIC_STAGED_ALIAS));
    }

    @Test
    public void setData_whenSymmetricBundleRemovalIsNotPersisted_rejectsAndKeepsPreviousValue() throws Exception {
        seedSymmetricBundle();
        assertSymmetricBundleRemovalFailure(AsymmetricSecureDataHelper.KEYSTORE_PERSIST_BUNDLE_PREFS);
    }

    @Test
    public void setData_whenLegacySymmetricBundleRemovalIsNotPersisted_rejectsAndKeepsPreviousValue() throws Exception {
        seedSymmetricBundle();
        String raw = AsymmetricSecureDataHelper.readCredentialPersistBundleRaw(context, STORAGE_KEY);
        assertTrue(AsymmetricSecureDataHelper.clearCredentialPersistBundle(context, STORAGE_KEY));
        AsymmetricSecureDataHelper.keystoreAliasMetadataPrefs(context)
            .edit()
            .putString("credential_persist_record_" + STORAGE_KEY, raw)
            .commit();
        assertSymmetricBundleRemovalFailure(AsymmetricSecureDataHelper.KEYSTORE_ALIAS_METADATA_PREFS);
    }

    @Test
    public void setData_afterPromotionWithoutKeyCleanup_removesLeftoverDefaultKey() throws Exception {
        seedInterruptedRotationToStagedKey();
        assertTrue(AsymmetricSecureDataHelper.promoteAsymmetricPersistBundle(context, STORAGE_KEY));
        assertTrue(keyStore.containsAlias(defaultAlias));

        assertTrue(setData(context, "new", CURRENT_SET, true).resolved);

        assertEquals("new", readSecureData());
        assertFalse("leftover default key survived", keyStore.containsAlias(defaultAlias));
    }

    @Test
    public void setDataWithValidityWindow_whenBundleRemovalIsNotPersisted_doesNotStartWrite() throws Exception {
        seedInterruptedRotationToStagedKey();
        KeyStore credentialKeys = KeyStore.getInstance("PKCS12");
        credentialKeys.load(null, null);
        AuthActivityCredentialRecoveryTest.TestAuthActivity activity = new AuthActivityCredentialRecoveryTest.TestAuthActivity(
            credentialKeys,
            new HashSet<>()
        );
        activity.attachTestContext(new FailingCommitContext(context, AsymmetricSecureDataHelper.KEYSTORE_PERSIST_BUNDLE_PREFS));
        activity.setIntent(new Intent().putExtra("server", STORAGE_KEY).putExtra("accessControl", BIOMETRY_ANY));
        activity.mode = "setSecureData";
        activity.authValidityDuration = 30;

        assertNull(activity.createCredentialEncryptCryptoObject());

        assertEquals("previous", readSecureData());
        assertEquals(0, credentialKeys.size());
    }

    private void assertSymmetricBundleRemovalFailure(String failingPreferences) {
        RecordingCall call = setData(new FailingCommitContext(context, failingPreferences), "new", BIOMETRY_ANY);

        assertFalse("write reported success", call.resolved);
        assertEquals("Failed to save data", call.rejection);
        assertEquals("symmetric-ciphertext", AsymmetricSecureDataHelper.readProtectedAsymmetricCiphertext(context, STORAGE_KEY));
        assertEquals(30, AsymmetricSecureDataHelper.readEffectiveCredentialValidity(context, STORAGE_KEY));
        assertFalse(SecureCredentialPreferences.open(context).contains("secure_" + STORAGE_KEY));
    }

    private void putKey(String alias) {
        new InMemoryKeyPairGeneratorSpi(alias).generateKeyPair();
    }

    private void seedSymmetricBundle() {
        assertTrue(
            AsymmetricSecureDataHelper.commitCredentialPersistBundle(
                context,
                STORAGE_KEY,
                new AsymmetricSecureDataHelper.CredentialPersistBundle(
                    "symmetric-ciphertext",
                    SYMMETRIC_STAGED_ALIAS,
                    30,
                    BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION,
                    BIOMETRY_ANY
                )
            )
        );
    }

    /** The staging key is active and a rotation back to the default key stopped before promotion. */
    private void seedInterruptedRotationToDefaultKey() throws Exception {
        assertTrue(setData(context, "first", BIOMETRY_ANY).resolved);
        assertTrue(setData(context, "second", CURRENT_SET).resolved);
        assertEquals(stagingAlias, AsymmetricSecureDataHelper.resolveActiveAsymmetricAlias(context, STORAGE_KEY));
        interruptRotation(BIOMETRY_ANY, defaultAlias);
    }

    /** The default key is active and a rotation to the staging key stopped before promotion. */
    private void seedInterruptedRotationToStagedKey() throws Exception {
        assertTrue(setData(context, "first", BIOMETRY_ANY).resolved);
        interruptRotation(CURRENT_SET, stagingAlias);
    }

    private void interruptRotation(int accessControl, String expectedAlias) throws Exception {
        AsymmetricSecureDataHelper.EncryptResult rotation = AsymmetricSecureDataHelper.encryptAndEncode(
            context,
            STORAGE_KEY,
            "previous".getBytes(StandardCharsets.UTF_8),
            accessControl,
            false
        );
        assertEquals(expectedAlias, rotation.rotationKeyAlias);
        assertTrue(
            AsymmetricSecureDataHelper.commitAsymmetricPersistBundle(
                context,
                STORAGE_KEY,
                new AsymmetricSecureDataHelper.AsymmetricPersistBundle(rotation.encoded, expectedAlias, accessControl)
            )
        );
        assertEquals("previous", readSecureData());
    }

    private void cleanupInvalidatedData() {
        AuthActivityCredentialRecoveryTest.TestAuthActivity activity = new AuthActivityCredentialRecoveryTest.TestAuthActivity(
            keyStore,
            new HashSet<>()
        );
        activity.attachTestContext(context);
        ReflectionHelpers.callInstanceMethod(
            AuthActivity.class,
            activity,
            "cleanupInvalidatedAsymmetricData",
            ReflectionHelpers.ClassParameter.from(String.class, STORAGE_KEY)
        );
    }

    private String readSecureData() throws Exception {
        String ciphertext = AsymmetricSecureDataHelper.readProtectedAsymmetricCiphertext(context, STORAGE_KEY);
        assertNotNull(ciphertext);
        return AsymmetricSecureDataHelper.decryptPayload(
            AsymmetricSecureDataHelper.createDecryptCryptoObject(context, STORAGE_KEY).getCipher(),
            ciphertext
        );
    }

    private RecordingCall setData(Context pluginContext, String value, int accessControl) {
        return setData(pluginContext, value, accessControl, false);
    }

    private RecordingCall setData(Context pluginContext, String value, int accessControl, boolean allowDowngrade) {
        JSObject options = new JSObject();
        options.put("key", DATA_KEY);
        options.put("value", value);
        options.put("accessControl", accessControl);
        options.put("allowBiometricBindingDowngrade", allowDowngrade);
        RecordingCall call = new RecordingCall(options);
        new TestPlugin(pluginContext).setData(call);
        return call;
    }

    private static final class TestPlugin extends NativeBiometric {

        private final Context context;

        TestPlugin(Context context) {
            this.context = context;
        }

        @Override
        public Context getContext() {
            return context;
        }
    }

    private static final class RecordingCall extends PluginCall {

        boolean resolved;
        String rejection;

        RecordingCall(JSObject options) {
            super(null, "NativeBiometric", "callback", "setData", options);
        }

        @Override
        public void resolve(JSObject data) {
            resolved = true;
        }

        @Override
        public void reject(String message, String code, Exception exception, JSObject data) {
            rejection = message;
        }
    }

    /** Drops every change to one preference file and reports the commit as failed. */
    private static final class FailingCommitContext extends ContextWrapper {

        private final String failingName;

        FailingCommitContext(Context base, String failingName) {
            super(base);
            this.failingName = failingName;
        }

        @Override
        public SharedPreferences getSharedPreferences(String name, int mode) {
            SharedPreferences preferences = super.getSharedPreferences(name, mode);
            if (!failingName.equals(name)) {
                return preferences;
            }
            SharedPreferences.Editor editor = proxy(SharedPreferences.Editor.class, (proxy, method, args) ->
                "commit".equals(method.getName()) ? false : "apply".equals(method.getName()) ? null : proxy
            );
            return proxy(SharedPreferences.class, (proxy, method, args) ->
                "edit".equals(method.getName()) ? editor : method.invoke(preferences, args)
            );
        }

        private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
            return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
        }
    }

    private static final class InMemoryKeyStoreProvider extends Provider {

        static final String NAME = "AndroidKeyStore";

        InMemoryKeyStoreProvider() {
            super(NAME, 1.0, "In-memory AndroidKeyStore for unit tests");
            register("KeyStore", NAME, InMemoryKeyStoreSpi::new);
            register("KeyPairGenerator", "RSA", InMemoryKeyPairGeneratorSpi::new);
            register("KeyFactory", "RSA", NoKeyInfoFactorySpi::new);
        }

        private void register(String type, String algorithm, Supplier<Object> factory) {
            putService(
                new Service(this, type, algorithm, factory.getClass().getName(), null, null) {
                    @Override
                    public Object newInstance(Object parameter) {
                        return factory.get();
                    }
                }
            );
        }
    }

    private static final class InMemoryKeyPairGeneratorSpi extends KeyPairGeneratorSpi {

        private String alias;

        InMemoryKeyPairGeneratorSpi() {}

        InMemoryKeyPairGeneratorSpi(String alias) {
            this.alias = alias;
        }

        @Override
        public void initialize(int keySize, SecureRandom random) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void initialize(AlgorithmParameterSpec params, SecureRandom random) {
            alias = ((KeyGenParameterSpec) params).getKeystoreAlias();
        }

        @Override
        public KeyPair generateKeyPair() {
            try {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                generator.initialize(2048);
                KeyPair pair = generator.generateKeyPair();
                InMemoryKeyStoreSpi.ENTRIES.put(
                    alias,
                    new KeyStore.PrivateKeyEntry(pair.getPrivate(), new Certificate[] { new PublicKeyCertificate(pair.getPublic()) })
                );
                return pair;
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new ProviderException(e);
            }
        }
    }

    /** Key details are unavailable off device; the plugin then reports an unknown level. */
    private static final class NoKeyInfoFactorySpi extends KeyFactorySpi {

        @Override
        protected PublicKey engineGeneratePublic(KeySpec keySpec) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected PrivateKey engineGeneratePrivate(KeySpec keySpec) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> keySpec) {
            throw new ProviderException("Key info unavailable");
        }

        @Override
        protected Key engineTranslateKey(Key key) {
            throw new UnsupportedOperationException();
        }
    }

    private static final class PublicKeyCertificate extends Certificate {

        private final transient PublicKey publicKey;

        PublicKeyCertificate(PublicKey publicKey) {
            super("X.509");
            this.publicKey = publicKey;
        }

        @Override
        public byte[] getEncoded() {
            return publicKey.getEncoded();
        }

        @Override
        public void verify(PublicKey key) {}

        @Override
        public void verify(PublicKey key, String signatureProvider) {}

        @Override
        public String toString() {
            return "PublicKeyCertificate";
        }

        @Override
        public PublicKey getPublicKey() {
            return publicKey;
        }
    }

    /** Every instance shares one store, like the platform keystore. */
    private static final class InMemoryKeyStoreSpi extends KeyStoreSpi {

        static final Map<String, KeyStore.PrivateKeyEntry> ENTRIES = new HashMap<>();

        @Override
        public KeyStore.Entry engineGetEntry(String alias, KeyStore.ProtectionParameter protection) {
            return ENTRIES.get(alias);
        }

        @Override
        public Key engineGetKey(String alias, char[] password) {
            KeyStore.PrivateKeyEntry entry = ENTRIES.get(alias);
            return entry == null ? null : entry.getPrivateKey();
        }

        @Override
        public Certificate[] engineGetCertificateChain(String alias) {
            KeyStore.PrivateKeyEntry entry = ENTRIES.get(alias);
            return entry == null ? null : entry.getCertificateChain();
        }

        @Override
        public Certificate engineGetCertificate(String alias) {
            KeyStore.PrivateKeyEntry entry = ENTRIES.get(alias);
            return entry == null ? null : entry.getCertificate();
        }

        @Override
        public Date engineGetCreationDate(String alias) {
            return new Date(0);
        }

        @Override
        public void engineSetKeyEntry(String alias, Key key, char[] password, Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetCertificateEntry(String alias, Certificate certificate) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineDeleteEntry(String alias) {
            ENTRIES.remove(alias);
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(new HashSet<>(ENTRIES.keySet()));
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return ENTRIES.containsKey(alias);
        }

        @Override
        public int engineSize() {
            return ENTRIES.size();
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            return ENTRIES.containsKey(alias);
        }

        @Override
        public boolean engineIsCertificateEntry(String alias) {
            return false;
        }

        @Override
        public String engineGetCertificateAlias(Certificate certificate) {
            return null;
        }

        @Override
        public void engineStore(OutputStream stream, char[] password) {}

        @Override
        public void engineLoad(InputStream stream, char[] password) {}
    }
}

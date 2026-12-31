package ee.forgr.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.Activity;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.SharedPreferences;
import android.util.Base64;
import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowActivity;

/** Deletion after a process death between committing a persist bundle and promoting it. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class NativeBiometricDeleteTest {

    private static final String DATA_KEY = "token";
    private static final String STORAGE_KEY = "data_token";
    private static final String SERVER = "example.com";
    private static final int VALIDITY = 30;

    private Context context;
    private KeyStore keyStore;

    @Before
    public void setUp() throws Exception {
        context = RuntimeEnvironment.getApplication();
        InMemoryKeyStoreSpi.KEYS.clear();
        Security.addProvider(new InMemoryKeyStoreProvider());
        keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
    }

    @After
    public void tearDown() {
        Security.removeProvider(InMemoryKeyStoreProvider.NAME);
    }

    @Test
    public void deleteData_afterInterruptedValidityWindowRotation_removesBundleStagedKeyAndCiphertext() throws Exception {
        String stagedAlias = seedInterruptedRotation(STORAGE_KEY, "rotated-token");
        Intent before = readSecureData();
        assertEquals("success", before.getStringExtra("result"));
        assertEquals("rotated-token", before.getStringExtra("value"));

        RecordingCall call = deleteData(context);

        assertTrue(call.resolved);
        assertNull(
            "protected ciphertext is still readable",
            AsymmetricSecureDataHelper.readProtectedAsymmetricCiphertext(context, STORAGE_KEY)
        );
        assertFalse("persist bundle survived", AsymmetricSecureDataHelper.hasCredentialPersistBundle(context, STORAGE_KEY));
        assertFalse("staged key survived", keyStore.containsAlias(stagedAlias));
        assertFalse(keyStore.containsAlias("NativeBiometricSecure_" + STORAGE_KEY));
        Intent after = readSecureData();
        assertEquals("error", after.getStringExtra("result"));
        assertEquals("21", after.getStringExtra("errorCode"));
    }

    @Test
    public void deleteData_removesPromotedStagedKeyAndAliasOverride() throws Exception {
        String stagedAlias = seedInterruptedRotation(STORAGE_KEY, "rotated-token");
        assertTrue(AsymmetricSecureDataHelper.promoteCredentialPersistBundle(context, STORAGE_KEY));

        assertTrue(deleteData(context).resolved);

        assertFalse("staged key survived", keyStore.containsAlias(stagedAlias));
        assertNull(AsymmetricSecureDataHelper.readCredentialActiveAliasOverride(context, STORAGE_KEY));
    }

    @Test
    public void deleteData_removesLegacyBundleMetadata() throws Exception {
        String stagedAlias = seedInterruptedRotation(STORAGE_KEY, "rotated-token");
        moveBundleToLegacyMetadata(STORAGE_KEY);

        assertTrue(deleteData(context).resolved);

        assertFalse("legacy bundle survived", AsymmetricSecureDataHelper.hasCredentialPersistBundle(context, STORAGE_KEY));
        assertFalse("staged key survived", keyStore.containsAlias(stagedAlias));
    }

    @Test
    public void deleteData_rejectsWhenBundleRemovalIsNotPersisted() throws Exception {
        seedInterruptedRotation(STORAGE_KEY, "rotated-token");

        RecordingCall call = deleteData(new FailingBundleRemovalContext(context, "credential:" + STORAGE_KEY));

        assertFalse("deletion reported success", call.resolved);
        assertEquals("Failed to delete data", call.rejection);
    }

    @Test
    public void deleteCredentials_afterInterruptedRotation_removesBundleStagedKeyAndCiphertext() throws Exception {
        String stagedAlias = seedInterruptedRotation(SERVER, "credentials");
        assertCredentialsDeleted(stagedAlias);
    }

    @Test
    public void deleteCredentials_removesLegacyBundleMetadata() throws Exception {
        String stagedAlias = seedInterruptedRotation(SERVER, "credentials");
        moveBundleToLegacyMetadata(SERVER);
        assertCredentialsDeleted(stagedAlias);
    }

    @Test
    public void deleteCredentials_removesPersistedActiveKeyShadowedByBundle() throws Exception {
        // Rotating away from the legacy pending alias stages the replacement under the default alias.
        String previousAlias = "NativeBiometricSecure_" + SERVER + "__pending";
        seedKey(previousAlias);
        AsymmetricSecureDataHelper.keystoreAliasMetadataPrefs(context)
            .edit()
            .putString(AsymmetricSecureDataHelper.credentialActiveAliasPrefsKey(SERVER), previousAlias)
            .commit();
        String stagedAlias = "NativeBiometricSecure_" + SERVER;
        commitCredentialBundle(SERVER, stagedAlias, "credentials");

        assertCredentialsDeleted(stagedAlias);
        assertFalse("previous active key survived", keyStore.containsAlias(previousAlias));
    }

    @Test
    public void deleteData_removesPersistedAsymmetricKeyShadowedByBundle() throws Exception {
        String previousAlias = AsymmetricSecureDataHelper.legacyAsymmetricPendingAlias(STORAGE_KEY);
        String stagedAlias = AsymmetricSecureDataHelper.asymmetricAlias(STORAGE_KEY);
        seedKey(previousAlias);
        seedKey(stagedAlias);
        AsymmetricSecureDataHelper.keystoreAliasMetadataPrefs(context)
            .edit()
            .putString(AsymmetricSecureDataHelper.asymmetricActiveAliasPrefsKey(STORAGE_KEY), previousAlias)
            .commit();
        assertTrue(
            AsymmetricSecureDataHelper.commitAsymmetricPersistBundle(
                context,
                STORAGE_KEY,
                new AsymmetricSecureDataHelper.AsymmetricPersistBundle("ciphertext", stagedAlias, 1)
            )
        );

        assertTrue(deleteData(context).resolved);

        assertNull(AsymmetricSecureDataHelper.readProtectedAsymmetricCiphertext(context, STORAGE_KEY));
        assertFalse(keyStore.containsAlias(stagedAlias));
        assertFalse("previous active key survived", keyStore.containsAlias(previousAlias));
    }

    private void assertCredentialsDeleted(String stagedAlias) throws Exception {
        JSObject options = new JSObject();
        options.put("server", SERVER);
        RecordingCall call = new RecordingCall(options);
        new TestPlugin(context).deleteCredentials(call);

        assertTrue(call.resolved);
        assertNull(AsymmetricSecureDataHelper.readProtectedCredentialCiphertext(context, SERVER));
        assertFalse("persist bundle survived", AsymmetricSecureDataHelper.hasCredentialPersistBundle(context, SERVER));
        assertFalse("staged key survived", keyStore.containsAlias(stagedAlias));
        assertFalse(keyStore.containsAlias("NativeBiometricSecure_" + SERVER));
        assertNull(AsymmetricSecureDataHelper.readCredentialActiveAliasOverride(context, SERVER));
    }

    /** Old key and payload are still committed; the staged replacement exists only in the bundle. */
    private String seedInterruptedRotation(String storageKey, String plaintext) throws Exception {
        seedKey("NativeBiometricSecure_" + storageKey);
        SecureCredentialPreferences.open(context).edit().putString("secure_" + storageKey, "previous-ciphertext").commit();
        String stagedAlias = "NativeBiometricSecurePending_" + storageKey;
        commitCredentialBundle(storageKey, stagedAlias, plaintext);
        return stagedAlias;
    }

    private void commitCredentialBundle(String storageKey, String alias, String plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, seedKey(alias));
        byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        byte[] iv = cipher.getIV();
        byte[] combined = ByteBuffer.allocate(iv.length + encrypted.length).put(iv).put(encrypted).array();
        assertTrue(
            AsymmetricSecureDataHelper.commitCredentialPersistBundle(
                context,
                storageKey,
                new AsymmetricSecureDataHelper.CredentialPersistBundle(
                    Base64.encodeToString(combined, Base64.DEFAULT),
                    alias,
                    VALIDITY,
                    BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION,
                    2
                )
            )
        );
    }

    private SecretKey seedKey(String alias) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();
        keyStore.setKeyEntry(alias, key, null, null);
        return key;
    }

    private void moveBundleToLegacyMetadata(String storageKey) {
        String raw = AsymmetricSecureDataHelper.readCredentialPersistBundleRaw(context, storageKey);
        assertNotNull(raw);
        assertTrue(AsymmetricSecureDataHelper.clearCredentialPersistBundle(context, storageKey));
        AsymmetricSecureDataHelper.keystoreAliasMetadataPrefs(context)
            .edit()
            .putString("credential_persist_record_" + storageKey, raw)
            .commit();
        assertTrue(AsymmetricSecureDataHelper.hasCredentialPersistBundle(context, storageKey));
    }

    private RecordingCall deleteData(Context pluginContext) {
        JSObject options = new JSObject();
        options.put("key", DATA_KEY);
        RecordingCall call = new RecordingCall(options);
        new TestPlugin(pluginContext).deleteData(call);
        return call;
    }

    private Intent readSecureData() throws Exception {
        AuthActivityCredentialRecoveryTest.TestAuthActivity activity = new AuthActivityCredentialRecoveryTest.TestAuthActivity(
            keyStore,
            new HashSet<>()
        );
        activity.attachTestContext(context);
        activity.setIntent(new Intent().putExtra("mode", "getSecureData").putExtra("server", STORAGE_KEY));
        activity.mode = "getSecureData";
        activity.authValidityDuration = AsymmetricSecureDataHelper.readEffectiveCredentialValidity(context, STORAGE_KEY);
        activity.readCredentialWithinValidityWindow(STORAGE_KEY);
        ShadowActivity shadow = Shadow.extract(activity);
        assertEquals(Activity.RESULT_OK, shadow.getResultCode());
        return shadow.getResultIntent();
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
            super(null, "NativeBiometric", "callback", "delete", options);
        }

        @Override
        public void resolve() {
            resolved = true;
        }

        @Override
        public void reject(String message, String code, Exception exception, JSObject data) {
            rejection = message;
        }
    }

    /** Reports a failed commit whenever {@code failingKey} is removed from the persist bundle store. */
    private static final class FailingBundleRemovalContext extends ContextWrapper {

        private final String failingKey;

        FailingBundleRemovalContext(Context base, String failingKey) {
            super(base);
            this.failingKey = failingKey;
        }

        @Override
        public SharedPreferences getSharedPreferences(String name, int mode) {
            SharedPreferences preferences = super.getSharedPreferences(name, mode);
            if (!AsymmetricSecureDataHelper.KEYSTORE_PERSIST_BUNDLE_PREFS.equals(name)) {
                return preferences;
            }
            return proxy(SharedPreferences.class, (proxy, method, args) ->
                "edit".equals(method.getName()) ? failingEditor(preferences.edit()) : method.invoke(preferences, args)
            );
        }

        private SharedPreferences.Editor failingEditor(SharedPreferences.Editor editor) {
            boolean[] fail = { false };
            return proxy(SharedPreferences.Editor.class, (proxy, method, args) -> {
                if ("remove".equals(method.getName()) && failingKey.equals(args[0])) {
                    fail[0] = true;
                    return proxy;
                }
                if ("commit".equals(method.getName()) && fail[0]) {
                    return false;
                }
                Object result = method.invoke(editor, args);
                return result == editor ? proxy : result;
            });
        }

        private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
            return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
        }
    }

    private static final class InMemoryKeyStoreProvider extends Provider {

        static final String NAME = "TestAndroidKeyStore";

        InMemoryKeyStoreProvider() {
            super(NAME, 1.0, "In-memory AndroidKeyStore for unit tests");
            putService(
                new Service(this, "KeyStore", "AndroidKeyStore", InMemoryKeyStoreSpi.class.getName(), null, null) {
                    @Override
                    public Object newInstance(Object parameter) {
                        return new InMemoryKeyStoreSpi();
                    }
                }
            );
        }
    }

    /** Every instance shares one store, like the platform keystore. */
    private static final class InMemoryKeyStoreSpi extends KeyStoreSpi {

        static final Map<String, Key> KEYS = new HashMap<>();

        @Override
        public Key engineGetKey(String alias, char[] password) {
            return KEYS.get(alias);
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
            return new Date(0);
        }

        @Override
        public void engineSetKeyEntry(String alias, Key key, char[] password, Certificate[] chain) {
            KEYS.put(alias, key);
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
            KEYS.remove(alias);
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(new HashSet<>(KEYS.keySet()));
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return KEYS.containsKey(alias);
        }

        @Override
        public int engineSize() {
            return KEYS.size();
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            return KEYS.containsKey(alias);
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

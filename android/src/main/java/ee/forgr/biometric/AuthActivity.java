package ee.forgr.biometric;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Base64;
import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;
import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import ee.forgr.biometric.capacitornativebiometric.R;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.util.Objects;
import java.util.concurrent.Executor;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

public class AuthActivity extends AppCompatActivity {

    private static final String AUTH_KEY_ALIAS = "NativeBiometricAuthKey";
    private static final String AUTH_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String SECURE_KEY_PREFIX = "NativeBiometricSecure_";
    private static final int CREDENTIAL_GCM_IV_LENGTH = 12;
    private static final int NO_PROTECTED_CREDENTIALS = 21;

    private BiometricPrompt biometricPrompt;
    private Cipher authCipher;
    String mode;
    private SecretKey pendingAsymmetricReplacement;
    private int counter = 0;
    private boolean resultDelivered;
    int authValidityDuration;
    private BiometricAuthenticatorConfig authenticatorConfig;
    private static final String AUTH_KEY_AUTH_TYPES = "auth_key_auth_types";
    private static final String AUTH_KEY_AUTH_TYPES_SCHEME = "auth_key_auth_types_scheme";

    // Mirrors KeyProperties auth-type flags when older compile stubs omit symbols.
    private static final int KEY_AUTH_BIOMETRIC_STRONG = 1;
    private static final int KEY_AUTH_BIOMETRIC_WEAK = 2;
    private static final int KEY_AUTH_DEVICE_CREDENTIAL = 4;

    private boolean isSecureStorageMode() {
        return (
            "setSecureCredentials".equals(mode) ||
            "getSecureCredentials".equals(mode) ||
            "setSecureData".equals(mode) ||
            "getSecureData".equals(mode)
        );
    }

    private boolean isSecureWriteMode() {
        return "setSecureCredentials".equals(mode) || "setSecureData".equals(mode);
    }

    private boolean isSecureReadMode() {
        return "getSecureCredentials".equals(mode) || "getSecureData".equals(mode);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_auth_acitivy);

        startAuthentication();
    }

    void startAuthentication() {
        mode = getIntent().getStringExtra("mode");
        if (mode == null) mode = "verify";

        String server = getIntent().getStringExtra("server");
        if ("setSecureCredentials".equals(mode) || "setSecureData".equals(mode)) {
            // Not yet persisted — this call establishes the mode for the alias.
            authValidityDuration = Math.max(0, getIntent().getIntExtra("authValidityDuration", 0));
        } else if (isSecureReadMode()) {
            authValidityDuration = getStoredAuthValidityDuration(server);
        }

        if (isSecureStorageMode() && authValidityDuration > 0) {
            // Opt-in validity-window mode: try the Keystore operation without a prompt first.
            // If the window already covers us, we can finish immediately with no BiometricPrompt.
            if (tryWithoutPrompt()) {
                return;
            }
        }

        Executor executor;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            executor = this.getMainExecutor();
        } else {
            executor = new Executor() {
                @Override
                public void execute(Runnable command) {
                    new Handler().post(command);
                }
            };
        }

        BiometricPrompt.PromptInfo.Builder builder = new BiometricPrompt.PromptInfo.Builder()
            .setTitle(getIntent().hasExtra("title") ? Objects.requireNonNull(getIntent().getStringExtra("title")) : "Authenticate")
            .setSubtitle(getIntent().hasExtra("subtitle") ? getIntent().getStringExtra("subtitle") : null)
            .setDescription(getIntent().hasExtra("description") ? getIntent().getStringExtra("description") : null);

        int[] allowedTypes = getIntent().getIntArrayExtra("allowedBiometryTypes");
        // Crypto-bound secure storage modes must not use STRONG|WEAK: BiometricPrompt rejects
        // CryptoObject when Class 2 (Weak) authenticators are included.
        if (isSecureStorageMode()) {
            authenticatorConfig = BiometricAuthenticatorConfig.ensureCryptoCompatible(
                BiometricAuthenticatorConfig.fromAllowedTypes(allowedTypes)
            );
        } else {
            authenticatorConfig = BiometricAuthenticatorConfig.forVerification(
                allowedTypes,
                getIntent().getBooleanExtra("useFallback", false),
                Build.VERSION.SDK_INT
            );
        }
        builder.setAllowedAuthenticators(authenticatorConfig.promptAuthenticators);
        boolean allowsDeviceCredential =
            (authenticatorConfig.promptAuthenticators & BiometricManager.Authenticators.DEVICE_CREDENTIAL) != 0;
        boolean systemManagesRetries = allowsDeviceCredential && !getIntent().hasExtra(MaxAttemptsIntentExtra.KEY);
        int maxAttempts = Math.max(1, Math.min(5, getIntent().getIntExtra(MaxAttemptsIntentExtra.KEY, 1)));

        if (authenticatorConfig.allowNegativeButton) {
            String negativeText = getIntent().getStringExtra("negativeButtonText");
            builder.setNegativeButtonText(negativeText != null ? negativeText : "Cancel");
        }

        ConfirmationRequiredIntentExtra.applyToPromptInfoBuilder(getIntent(), builder);

        BiometricPrompt.PromptInfo promptInfo;
        try {
            promptInfo = builder.build();
        } catch (IllegalArgumentException e) {
            finishActivity("error", 0, "Invalid biometric prompt configuration");
            return;
        }

        biometricPrompt = new BiometricPrompt(
            this,
            executor,
            new BiometricPrompt.AuthenticationCallback() {
                @Override
                public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                    super.onAuthenticationError(errorCode, errString);
                    // Handle lockout cases explicitly
                    if (errorCode == BiometricPrompt.ERROR_LOCKOUT || errorCode == BiometricPrompt.ERROR_LOCKOUT_PERMANENT) {
                        int pluginErrorCode = convertToPluginErrorCode(errorCode);
                        finishActivity("error", pluginErrorCode, errString.toString());
                        return;
                    }
                    int pluginErrorCode = convertToPluginErrorCode(errorCode);
                    finishActivity("error", pluginErrorCode, errString.toString());
                }

                @Override
                public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                    super.onAuthenticationSucceeded(result);
                    boolean isValidityWindowMode = isSecureStorageMode() && authValidityDuration > 0;
                    if (isValidityWindowMode) {
                        // The prompt carries no CryptoObject in this mode (see tryWithoutPrompt) — the
                        // successful authentication merely unlocks the Keystore key for the validity
                        // window. Retry the plain cipher operation now that the device is authenticated.
                        retryAfterPrompt();
                    } else if ("setSecureCredentials".equals(mode) || "setSecureData".equals(mode)) {
                        handleSetSecureCredentials(result);
                    } else if ("getSecureData".equals(mode) && isAsymmetricSecureData(getIntent().getStringExtra("server"))) {
                        handleGetSecureDataAsymmetric(result);
                    } else if ("getSecureCredentials".equals(mode) || "getSecureData".equals(mode)) {
                        handleGetSecureCredentials(result);
                    } else if ("verify".equals(mode)) {
                        finishActivity();
                    } else if (authenticatorConfig.requiresCryptoObject) {
                        if (!validateCryptoObject(result)) {
                            finishActivity("error", 10, "Biometric security check failed");
                            return;
                        }
                        finishActivity();
                    } else {
                        finishActivity();
                    }
                }

                @Override
                public void onAuthenticationFailed() {
                    super.onAuthenticationFailed();
                    if (systemManagesRetries) {
                        return;
                    }
                    counter++;
                    if (counter >= maxAttempts) {
                        // Deliver the failure before cancellation can trigger onAuthenticationError.
                        finishActivity("error", 10, "Too many failed attempts");
                        biometricPrompt.cancelAuthentication();
                    }
                }
            }
        );

        if (isSecureStorageMode() && authValidityDuration > 0) {
            // Validity-window mode: a single authentication unlocks the Keystore key for
            // `authValidityDuration` seconds, so the prompt is not bound to a CryptoObject.
            biometricPrompt.authenticate(promptInfo);
            return;
        }

        if ("verify".equals(mode) || !authenticatorConfig.requiresCryptoObject) {
            biometricPrompt.authenticate(promptInfo);
            return;
        }

        BiometricPrompt.CryptoObject cryptoObject;
        if ("setSecureCredentials".equals(mode) || "setSecureData".equals(mode)) {
            cryptoObject = createCredentialEncryptCryptoObject();
        } else if ("getSecureData".equals(mode) && isAsymmetricSecureData(getIntent().getStringExtra("server"))) {
            cryptoObject = createAsymmetricDecryptCryptoObject();
            if (isFinishing()) {
                return;
            }
        } else if ("getSecureCredentials".equals(mode) || "getSecureData".equals(mode)) {
            cryptoObject = createCredentialDecryptCryptoObject();
        } else {
            cryptoObject = createCryptoObject();
        }
        if (cryptoObject == null) {
            finishActivity("error", 0, "Biometric crypto object unavailable");
            return;
        }
        biometricPrompt.authenticate(promptInfo, cryptoObject);
    }

    void finishActivity() {
        finishActivity("success", null, null);
    }

    void finishActivity(String result, Integer errorCode, String errorDetails) {
        if (resultDelivered) {
            return;
        }
        resultDelivered = true;

        Intent intent = new Intent();
        intent.putExtra("result", result);
        if (errorCode != null) {
            intent.putExtra("errorCode", String.valueOf(errorCode));
        }
        if (errorDetails != null) {
            intent.putExtra("errorDetails", errorDetails);
        }
        setResult(RESULT_OK, intent);
        finish();
    }

    private BiometricPrompt.CryptoObject createCryptoObject() {
        try {
            authCipher = createCipher();
            return new BiometricPrompt.CryptoObject(authCipher);
        } catch (GeneralSecurityException | IOException e) {
            return null;
        }
    }

    private Cipher createCipher() throws GeneralSecurityException, IOException {
        SecretKey secretKey = getOrCreateSecretKey();
        Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
        try {
            cipher.init(Cipher.ENCRYPT_MODE, secretKey);
        } catch (InvalidKeyException e) {
            // Handles KeyPermanentlyInvalidatedException (biometric enrollment changed) and
            // UserNotAuthenticatedException (key was created with time-based auth on older Android).
            deleteSecretKey();
            secretKey = getOrCreateSecretKey();
            cipher.init(Cipher.ENCRYPT_MODE, secretKey);
        }
        return cipher;
    }

    private SecretKey getOrCreateSecretKey() throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        try {
            keyStore.load(null);
        } catch (CertificateException e) {
            throw new GeneralSecurityException("Failed to load AndroidKeyStore", e);
        }
        SharedPreferences prefs = SecureCredentialPreferences.open(this);
        int storedScheme = prefs.getInt(AUTH_KEY_AUTH_TYPES_SCHEME, 0);
        if (keyStore.containsAlias(AUTH_KEY_ALIAS) && shouldRegenerateAuthKey(storedScheme)) {
            keyStore.deleteEntry(AUTH_KEY_ALIAS);
        }
        int expectedAuthTypes = getAuthKeyTypes();
        int storedAuthTypes = prefs.getInt(AUTH_KEY_AUTH_TYPES, -1);
        if (keyStore.containsAlias(AUTH_KEY_ALIAS) && storedAuthTypes != expectedAuthTypes) {
            keyStore.deleteEntry(AUTH_KEY_ALIAS);
        }
        if (!keyStore.containsAlias(AUTH_KEY_ALIAS)) {
            generateSecretKey();
            storeAuthKeyTypes(expectedAuthTypes);
            storeAuthKeyTypesScheme(BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION);
        }
        try {
            return (SecretKey) keyStore.getKey(AUTH_KEY_ALIAS, null);
        } catch (UnrecoverableKeyException e) {
            throw new GeneralSecurityException("Failed to retrieve biometric auth key", e);
        }
    }

    private void generateSecretKey() throws GeneralSecurityException {
        try {
            buildAuthKey(true, getAuthKeyTypes());
        } catch (ProviderException e) {
            // Some OEM Keymaster/TEE implementations (notably Xiaomi/MIUI and Oppo/ColorOS) reject
            // setInvalidatedByBiometricEnrollment(true) and throw a generic ProviderException
            // ("Keystore key generation failed"). Retry once without that flag.
            try {
                buildAuthKey(false, getAuthKeyTypes());
            } catch (ProviderException retryError) {
                // ProviderException is unchecked and would otherwise crash AuthActivity.onCreate.
                // Convert it so callers handle it gracefully (return null -> error result).
                throw new GeneralSecurityException("Keystore key generation failed", retryError);
            }
        }
    }

    private void buildAuthKey(boolean invalidatedByEnrollment, int keyAuthTypes) throws GeneralSecurityException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            AUTH_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            int authTypes = keyAuthTypes > 0 ? keyAuthTypes : defaultKeyAuthTypes();
            builder.setUserAuthenticationParameters(0, BiometricAuthenticatorConfig.toKeyPropertiesAuthTypes(authTypes));
        } else {
            // Use -1 for per-operation authentication, required for BiometricPrompt CryptoObject binding.
            // A positive value creates a time-based key that throws UserNotAuthenticatedException
            // when cipher.init() is called before authentication, breaking CryptoObject creation.
            builder.setUserAuthenticationValidityDurationSeconds(-1);
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && invalidatedByEnrollment) {
            builder.setInvalidatedByBiometricEnrollment(true);
        }

        keyGenerator.init(builder.build());
        keyGenerator.generateKey();
    }

    private void deleteSecretKey() throws GeneralSecurityException, IOException {
        try {
            KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
            keyStore.load(null);
            keyStore.deleteEntry(AUTH_KEY_ALIAS);
        } catch (KeyStoreException | NoSuchAlgorithmException | CertificateException e) {
            throw new GeneralSecurityException("Failed to delete biometric auth key", e);
        }
    }

    private boolean validateCryptoObject(BiometricPrompt.AuthenticationResult result) {
        BiometricPrompt.CryptoObject cryptoObject = result.getCryptoObject();
        if (cryptoObject == null || cryptoObject.getCipher() == null) {
            return false;
        }
        if (authCipher != null && cryptoObject.getCipher() != authCipher) {
            return false;
        }
        try {
            cryptoObject.getCipher().doFinal(new byte[] { 0x00 });
            return true;
        } catch (GeneralSecurityException | IllegalStateException e) {
            return false;
        }
    }

    private SecretKey getOrCreateCredentialKey(String server, int accessControl) throws GeneralSecurityException, IOException {
        return getOrCreateCredentialKey(server, accessControl, 0);
    }

    private SecretKey getOrCreateCredentialKey(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        String alias = SECURE_KEY_PREFIX + server;
        KeyStore ks = loadCredentialKeyStore();

        int effectiveAccessControl = resolveAccessControl(server, accessControl);
        SecretKey existingKey;
        try {
            existingKey = lookupCredentialKey(ks, server);
        } catch (UnrecoverableKeyException e) {
            if (e.getCause() != null) {
                throw e;
            }
            removeCredentialKey(server, ks);
            existingKey = null;
        }
        boolean replacingAsymmetric = isAsymmetricSecureData(server);
        if (
            existingKey != null &&
            !replacingAsymmetric &&
            !requiresCredentialKeyRecovery(server, existingKey) &&
            getStoredAuthValidityDuration(server) == authValidityDuration &&
            (accessControl <= 0 || getStoredAccessControl(server) == accessControl)
        ) {
            return existingKey;
        }

        // The RSA payload remains readable until the authenticated AES write succeeds.
        if (existingKey != null) {
            removeCredentialKey(server, ks);
        }
        if (!replacingAsymmetric) {
            clearCredentialData(server);
        }

        boolean invalidatedByEnrollment = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && effectiveAccessControl == 1;
        SecretKey key;
        try {
            key = buildCredentialKey(alias, invalidatedByEnrollment, authValidityDuration);
        } catch (ProviderException e) {
            // Xiaomi/MIUI and Oppo/ColorOS Keymasters may reject setInvalidatedByBiometricEnrollment(true)
            // with a generic ProviderException. Retry without it when it was requested.
            if (invalidatedByEnrollment) {
                try {
                    key = buildCredentialKey(alias, false, authValidityDuration);
                } catch (ProviderException retryError) {
                    throw new GeneralSecurityException("Keystore key generation failed", retryError);
                }
            } else {
                // ProviderException is unchecked; convert it so callers handle it gracefully
                // (return null -> error result) instead of crashing AuthActivity.onCreate.
                throw new GeneralSecurityException("Keystore key generation failed", e);
            }
        }
        if (replacingAsymmetric) {
            // Keep the new key for the post-prompt retry without changing the saved format or validity.
            pendingAsymmetricReplacement = key;
        } else {
            SharedPreferences.Editor editor = SecureCredentialPreferences.open(this).edit();
            putCredentialMetadata(editor, server, authValidityDuration, effectiveAccessControl);
            editor.apply();
        }
        return key;
    }

    private boolean shouldRegenerateAuthKey(int storedScheme) {
        if (storedScheme > 0 && storedScheme < BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION) {
            return true;
        }
        // Missing metadata on API 30+ may mean the plugin KEY_AUTH_* flags were passed straight
        // through to setUserAuthenticationParameters. Pre-API-30 keys also lack metadata but used
        // setUserAuthenticationValidityDurationSeconds instead, so only regenerate on API 30+.
        return storedScheme == 0 && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R;
    }

    private int resolveAccessControl(String server, int accessControl) {
        if (accessControl > 0) {
            return accessControl;
        }
        return getStoredAccessControl(server);
    }

    private static final class CredentialKeyAuthInfo {

        final Integer authType;
        final Integer validityDurationSeconds;

        CredentialKeyAuthInfo(Integer authType, Integer validityDurationSeconds) {
            this.authType = authType;
            this.validityDurationSeconds = validityDurationSeconds;
        }
    }

    private boolean requiresCredentialKeyRecovery(String server, SecretKey key) {
        int storedScheme = getStoredCredentialAuthScheme(server);
        CredentialKeyAuthInfo info = storedScheme == 0 && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
            ? readCredentialKeyAuthInfo(key)
            : new CredentialKeyAuthInfo(null, null);
        return BiometricAuthenticatorConfig.shouldRecoverLegacyCredentialKey(
            storedScheme,
            Build.VERSION.SDK_INT,
            info.authType,
            info.validityDurationSeconds
        );
    }

    SecretKey lookupCredentialKey(KeyStore keyStore, String server) throws GeneralSecurityException {
        return findCredentialKey(keyStore, server);
    }

    /** Looks up the current protected credential key in a loaded keystore without modifying it. */
    static SecretKey findCredentialKey(KeyStore keyStore, String server) throws GeneralSecurityException {
        Key key = keyStore.getKey(SECURE_KEY_PREFIX + server, null);
        return key instanceof SecretKey ? (SecretKey) key : null;
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private CredentialKeyAuthInfo readCredentialKeyAuthInfo(SecretKey key) {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            return new CredentialKeyAuthInfo(info.getUserAuthenticationType(), info.getUserAuthenticationValidityDurationSeconds());
        } catch (GeneralSecurityException | RuntimeException e) {
            // Unreadable KeyInfo: treat as unconfirmed so the caller recovers rather than
            // keeping a key that a strong-biometric prompt cannot satisfy.
            return new CredentialKeyAuthInfo(null, null);
        }
    }

    KeyStore loadCredentialKeyStore() throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        return keyStore;
    }

    Cipher initCredentialEncryptCipher(SecretKey key) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    Cipher initCredentialDecryptCipher(SecretKey key, byte[] combined) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, combined, 0, CREDENTIAL_GCM_IV_LENGTH));
        return cipher;
    }

    private void clearCredentialData(String server) {
        SharedPreferences.Editor editor = SecureCredentialPreferences.open(this).edit();
        editor.remove("secure_" + server);
        SecureCredentialPreferences.removeMetadata(editor, server);
        editor.apply();
    }

    private void removeCredentialKey(String server, KeyStore keyStore) throws KeyStoreException {
        String alias = SECURE_KEY_PREFIX + server;
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias);
        }
    }

    SecretKey buildCredentialKey(String alias, boolean invalidatedByEnrollment, int authValidityDuration) throws GeneralSecurityException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            int authTypes = getAuthKeyTypes();
            if (authTypes == 0) {
                authTypes = defaultKeyAuthTypes();
            }
            builder.setUserAuthenticationParameters(
                Math.max(0, authValidityDuration),
                BiometricAuthenticatorConfig.toKeyPropertiesAuthTypes(authTypes)
            );
        } else if (authValidityDuration > 0) {
            builder.setUserAuthenticationValidityDurationSeconds(authValidityDuration);
        } else {
            // Use -1 for per-operation authentication, required for BiometricPrompt CryptoObject binding.
            builder.setUserAuthenticationValidityDurationSeconds(-1);
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(invalidatedByEnrollment);
        }

        keyGenerator.init(builder.build());
        return keyGenerator.generateKey();
    }

    private int getStoredAuthValidityDuration(String server) {
        SharedPreferences prefs = SecureCredentialPreferences.open(this);
        return prefs.getInt(SecureCredentialPreferences.validityKey(server), 0);
    }

    private void putCredentialMetadata(SharedPreferences.Editor editor, String server, int validity, int accessControl) {
        editor.remove(SecureCredentialPreferences.formatKey(server));
        editor.putInt(SecureCredentialPreferences.validityKey(server), validity);
        editor.putInt(SecureCredentialPreferences.authSchemeKey(server), BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION);
        if (accessControl > 0) {
            editor.putInt(SecureCredentialPreferences.accessControlKey(server), accessControl);
        }
    }

    String getNoProtectedCredentialsMessage() {
        return "getSecureData".equals(mode) ? "No protected data found" : "No protected credentials found";
    }

    BiometricPrompt.CryptoObject createCredentialEncryptCryptoObject() {
        try {
            String server = getIntent().getStringExtra("server");
            int accessControl = getIntent().getIntExtra("accessControl", 2);
            SecretKey key = getOrCreateCredentialKey(server, accessControl);
            Cipher cipher;
            try {
                cipher = initCredentialEncryptCipher(key);
            } catch (InvalidKeyException e) {
                // Handles KeyPermanentlyInvalidatedException and UserNotAuthenticatedException
                // (key created with time-based auth on older Android).
                int effectiveAccessControl = resolveAccessControl(server, accessControl);
                KeyStore ks = loadCredentialKeyStore();
                removeCredentialKey(server, ks);
                if (!isAsymmetricSecureData(server)) {
                    clearCredentialData(server);
                }
                key = getOrCreateCredentialKey(server, effectiveAccessControl);
                cipher = initCredentialEncryptCipher(key);
            }
            return new BiometricPrompt.CryptoObject(cipher);
        } catch (GeneralSecurityException | IOException e) {
            return null;
        }
    }

    BiometricPrompt.CryptoObject createCredentialDecryptCryptoObject() {
        try {
            String server = getIntent().getStringExtra("server");
            Cipher cipher = createCredentialCipherForDecrypt(server);
            if (cipher == null) {
                finishActivity("error", NO_PROTECTED_CREDENTIALS, getNoProtectedCredentialsMessage());
                return null;
            }
            return new BiometricPrompt.CryptoObject(cipher);
        } catch (UserNotAuthenticatedException e) {
            finishActivity("error", 10, "Biometric authentication required");
            return null;
        } catch (GeneralSecurityException | IOException e) {
            return null;
        }
    }

    private void handleSetSecureCredentials(BiometricPrompt.AuthenticationResult result) {
        encryptAndStoreCredentials(result.getCryptoObject().getCipher());
    }

    private void handleGetSecureCredentials(BiometricPrompt.AuthenticationResult result) {
        decryptAndReturnCredentials(result.getCryptoObject().getCipher());
    }

    private boolean isAsymmetricSecureData(String server) {
        if (server == null) {
            return false;
        }
        SharedPreferences prefs = SecureCredentialPreferences.open(this);
        return AsymmetricSecureDataHelper.isAsymmetricFormat(prefs, server);
    }

    private BiometricPrompt.CryptoObject createAsymmetricDecryptCryptoObject() {
        try {
            String server = getIntent().getStringExtra("server");
            return AsymmetricSecureDataHelper.createDecryptCryptoObject(this, server);
        } catch (KeyPermanentlyInvalidatedException e) {
            cleanupInvalidatedAsymmetricData(getIntent().getStringExtra("server"));
            finishActivity("error", 0, "Biometric enrollment changed");
            return null;
        } catch (GeneralSecurityException | IOException e) {
            return null;
        }
    }

    private void handleGetSecureDataAsymmetric(BiometricPrompt.AuthenticationResult result) {
        try {
            String server = getIntent().getStringExtra("server");
            SharedPreferences prefs = SecureCredentialPreferences.open(this);
            String encryptedData = prefs.getString("secure_" + server, null);
            if (encryptedData == null) {
                finishActivity("error", NO_PROTECTED_CREDENTIALS, getNoProtectedCredentialsMessage());
                return;
            }
            String value = AsymmetricSecureDataHelper.decryptPayload(result.getCryptoObject().getCipher(), encryptedData);
            Intent intent = new Intent();
            intent.putExtra("result", "success");
            intent.putExtra("value", value);
            setResult(RESULT_OK, intent);
            finish();
        } catch (KeyPermanentlyInvalidatedException e) {
            cleanupInvalidatedAsymmetricData(getIntent().getStringExtra("server"));
            finishActivity("error", 0, "Biometric enrollment changed");
        } catch (Exception e) {
            finishActivity("error", 0, "Failed to decrypt data: " + e.getMessage());
        }
    }

    private void cleanupInvalidatedAsymmetricData(String server) {
        if (server == null) {
            return;
        }
        AsymmetricSecureDataHelper.deleteAsymmetricKey(this, server);
        SecureCredentialPreferences.open(this)
            .edit()
            .remove("secure_" + server)
            .remove(SecureCredentialPreferences.formatKey(server))
            .apply();
    }

    void encryptAndStoreCredentials(Cipher cipher) {
        try {
            String server = getIntent().getStringExtra("server");
            byte[] plaintext;
            if ("setSecureData".equals(mode)) {
                String value = getIntent().getStringExtra("value");
                plaintext = value.getBytes(StandardCharsets.UTF_8);
            } else {
                String username = getIntent().getStringExtra("username");
                String password = getIntent().getStringExtra("password");
                JSONObject json = new JSONObject();
                json.put("u", username);
                json.put("p", password);
                plaintext = json.toString().getBytes(StandardCharsets.UTF_8);
            }

            byte[] encrypted = cipher.doFinal(plaintext);
            byte[] iv = cipher.getIV();

            byte[] combined = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

            String encoded = Base64.encodeToString(combined, Base64.DEFAULT);

            SharedPreferences.Editor editor = SecureCredentialPreferences.open(this).edit();
            editor.putString("secure_" + server, encoded);
            if (pendingAsymmetricReplacement != null) {
                int accessControl = resolveAccessControl(server, getIntent().getIntExtra("accessControl", 2));
                putCredentialMetadata(editor, server, authValidityDuration, accessControl);
            } else {
                editor.remove(SecureCredentialPreferences.formatKey(server));
            }
            editor.apply();

            finishActivity();
        } catch (Exception e) {
            finishActivity("error", 0, "Failed to encrypt credentials: " + e.getMessage());
        }
    }

    void decryptAndReturnCredentials(Cipher cipher) {
        try {
            String server = getIntent().getStringExtra("server");

            SharedPreferences prefs = SecureCredentialPreferences.open(this);
            String encryptedData = prefs.getString("secure_" + server, null);
            if (encryptedData == null) {
                finishActivity("error", NO_PROTECTED_CREDENTIALS, getNoProtectedCredentialsMessage());
                return;
            }

            byte[] combined = Base64.decode(encryptedData, Base64.DEFAULT);
            byte[] ciphertext = new byte[combined.length - CREDENTIAL_GCM_IV_LENGTH];
            System.arraycopy(combined, CREDENTIAL_GCM_IV_LENGTH, ciphertext, 0, ciphertext.length);

            byte[] decrypted = cipher.doFinal(ciphertext);
            Intent intent = new Intent();
            intent.putExtra("result", "success");
            if ("getSecureData".equals(mode)) {
                intent.putExtra("value", new String(decrypted, StandardCharsets.UTF_8));
            } else {
                String jsonStr = new String(decrypted, StandardCharsets.UTF_8);
                JSONObject json = new JSONObject(jsonStr);
                intent.putExtra("username", json.getString("u"));
                intent.putExtra("password", json.getString("p"));
            }
            setResult(RESULT_OK, intent);
            finish();
        } catch (Exception e) {
            finishActivity("error", 0, "Failed to decrypt credentials: " + e.getMessage());
        }
    }

    /**
     * Validity-window mode (authValidityDuration > 0): attempt the Keystore cipher operation
     * directly, with no BiometricPrompt. If a prior authentication is still within the window,
     * this succeeds immediately and the credential read/write finishes without ever prompting
     * the user. Returns true if the activity was finished this way (success or a non-auth
     * error); returns false if a BiometricPrompt is required (window expired or never started),
     * in which case the caller should continue with the prompt-without-CryptoObject flow.
     */
    private boolean tryWithoutPrompt() {
        try {
            if (isSecureWriteMode()) {
                String server = getIntent().getStringExtra("server");
                int accessControl = getIntent().getIntExtra("accessControl", 2);
                Cipher cipher = createCredentialCipherForEncrypt(server, accessControl, authValidityDuration);
                encryptAndStoreCredentials(cipher);
            } else {
                readCredentialWithinValidityWindow(getIntent().getStringExtra("server"));
            }
            return true;
        } catch (UserNotAuthenticatedException e) {
            // Validity window expired (or this is the first use) — a prompt is required.
            return false;
        } catch (GeneralSecurityException | IOException e) {
            finishActivity("error", 0, "Keystore operation failed: " + e.getMessage());
            return true;
        }
    }

    /**
     * Called after a successful BiometricPrompt shown without a CryptoObject (validity-window
     * mode). The authentication just performed unlocks the Keystore key for the window, so the
     * same cipher operation that threw UserNotAuthenticatedException in tryWithoutPrompt() is
     * now expected to succeed.
     */
    void retryAfterPrompt() {
        try {
            if (isSecureWriteMode()) {
                String server = getIntent().getStringExtra("server");
                int accessControl = getIntent().getIntExtra("accessControl", 2);
                Cipher cipher = pendingAsymmetricReplacement != null
                    ? initCredentialEncryptCipher(pendingAsymmetricReplacement)
                    : createCredentialCipherForEncrypt(server, accessControl, authValidityDuration);
                encryptAndStoreCredentials(cipher);
            } else {
                readCredentialWithinValidityWindow(getIntent().getStringExtra("server"));
            }
        } catch (UserNotAuthenticatedException e) {
            finishActivity("error", 10, "Biometric authentication required");
        } catch (GeneralSecurityException | IOException e) {
            finishActivity("error", 0, "Keystore operation failed after authentication: " + e.getMessage());
        }
    }

    Cipher createCredentialCipherForEncrypt(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        SecretKey key = getOrCreateCredentialKey(server, accessControl, authValidityDuration);
        try {
            return initCredentialEncryptCipher(key);
        } catch (InvalidKeyException e) {
            if (e instanceof UserNotAuthenticatedException) {
                throw e;
            }
            // KeyPermanentlyInvalidatedException (biometric enrollment changed) — delete and recreate.
            int effectiveAccessControl = resolveAccessControl(server, accessControl);
            KeyStore ks = loadCredentialKeyStore();
            // The replacement path clears obsolete AES data, but must preserve a separate RSA payload.
            removeCredentialKey(server, ks);
            key = getOrCreateCredentialKey(server, effectiveAccessControl, authValidityDuration);
            return initCredentialEncryptCipher(key);
        }
    }

    void readCredentialWithinValidityWindow(String server) throws GeneralSecurityException, IOException {
        if (getStoredAuthValidityDuration(server) != authValidityDuration) {
            finishActivity("error", 10, "Protected credential settings changed. Authenticate again.");
            return;
        }

        Cipher cipher = createCredentialCipherForDecrypt(server);
        if (cipher == null) {
            finishActivity("error", NO_PROTECTED_CREDENTIALS, getNoProtectedCredentialsMessage());
            return;
        }
        decryptAndReturnCredentials(cipher);
    }

    private Cipher createCredentialCipherForDecrypt(String server) throws GeneralSecurityException, IOException {
        SharedPreferences prefs = SecureCredentialPreferences.open(this);
        String encryptedData = prefs.getString("secure_" + server, null);
        // A cancelled credential write can leave an AES key alongside a preserved RSA-wrapped data payload.
        if (encryptedData == null || AsymmetricSecureDataHelper.isAsymmetricFormat(prefs, server)) {
            return null;
        }

        KeyStore keyStore = loadCredentialKeyStore();
        try {
            SecretKey key = lookupCredentialKey(keyStore, server);
            if (key == null || requiresCredentialKeyRecovery(server, key)) {
                return null;
            }

            byte[] combined = Base64.decode(encryptedData, Base64.DEFAULT);
            return initCredentialDecryptCipher(key, combined);
        } catch (UserNotAuthenticatedException e) {
            throw e;
        } catch (UnrecoverableKeyException e) {
            if (e.getCause() != null) {
                throw e;
            }
            return null;
        } catch (InvalidKeyException e) {
            return null;
        }
    }

    /**
     * Convert Auth Error Codes to plugin expected Biometric Auth Errors (in README.md)
     * This way both iOS and Android return the same error codes for the same authentication failure reasons.
     * !!IMPORTANT!!: Whenever this is modified, check if similar function in iOS Plugin.swift needs to be modified as well
     * @see <a href="https://developer.android.com/reference/androidx/biometric/BiometricPrompt#constants">...</a>
     * @return BiometricAuthError
     */
    public static int convertToPluginErrorCode(int errorCode) {
        switch (errorCode) {
            case BiometricPrompt.ERROR_HW_UNAVAILABLE:
            case BiometricPrompt.ERROR_HW_NOT_PRESENT:
                return 1;
            case BiometricPrompt.ERROR_LOCKOUT_PERMANENT:
                return 2; // Permanent lockout
            case BiometricPrompt.ERROR_NO_BIOMETRICS:
                return 3;
            case BiometricPrompt.ERROR_LOCKOUT:
                return 4; // Temporary lockout (too many attempts)
            // Authentication Failure (10) Handled by `onAuthenticationFailed`.
            // App Cancel (11), Invalid Context (12), and Not Interactive (13) are not valid error codes for Android.
            case BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL:
                return 14;
            case BiometricPrompt.ERROR_TIMEOUT:
            case BiometricPrompt.ERROR_CANCELED:
                return 15;
            case BiometricPrompt.ERROR_USER_CANCELED:
            case BiometricPrompt.ERROR_NEGATIVE_BUTTON:
                return 16;
            case BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC:
                return 0; // Success case, should not be handled here
            default:
                return 0;
        }
    }

    private static int defaultKeyAuthTypes() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return KEY_AUTH_BIOMETRIC_STRONG | KEY_AUTH_BIOMETRIC_WEAK;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return KEY_AUTH_BIOMETRIC_STRONG;
        }
        return 0;
    }

    private int getAuthKeyTypes() {
        if (authenticatorConfig != null && authenticatorConfig.keyAuthTypes > 0) {
            return authenticatorConfig.keyAuthTypes;
        }
        return defaultKeyAuthTypes();
    }

    private void storeAuthKeyTypes(int authTypes) {
        SecureCredentialPreferences.open(this).edit().putInt(AUTH_KEY_AUTH_TYPES, authTypes).apply();
    }

    private void storeAuthKeyTypesScheme(int schemeVersion) {
        SecureCredentialPreferences.open(this).edit().putInt(AUTH_KEY_AUTH_TYPES_SCHEME, schemeVersion).apply();
    }

    private int getStoredCredentialAuthScheme(String server) {
        return SecureCredentialPreferences.open(this).getInt(SecureCredentialPreferences.authSchemeKey(server), 0);
    }

    private int getStoredAccessControl(String server) {
        return SecureCredentialPreferences.open(this).getInt(SecureCredentialPreferences.accessControlKey(server), 0);
    }
}

package ee.forgr.biometric;

import android.content.Context;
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
import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import ee.forgr.biometric.capacitornativebiometric.R;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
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
    private static final String SHARED_PREFS_NAME = "NativeBiometricSharedPreferences";
    private static final String SECURE_VALIDITY_SUFFIX = "_validity";
    private static final String SECURE_AUTH_SCHEME_SUFFIX = "_auth_scheme";
    private static final String SECURE_ACCESS_CONTROL_SUFFIX = "_access_control";
    private static final String CREDENTIAL_STAGING_PREFIX = "NativeBiometricSecurePending_";
    private static final String CREDENTIAL_PENDING_SUFFIX = "__pending";

    private BiometricPrompt biometricPrompt;
    private Cipher authCipher;
    private String mode;
    private int maxAttempts;
    private int counter = 0;
    private int authValidityDuration;
    private boolean allowBiometricBindingDowngrade;
    private Integer lastCredentialKeySecurityLevel;
    private String pendingCredentialKeyAlias;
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

        mode = getIntent().getStringExtra("mode");
        if (mode == null) mode = "verify";

        int rawMaxAttempts = getIntent().getIntExtra("maxAttempts", 1);
        maxAttempts = Math.max(1, Math.min(5, rawMaxAttempts));

        String server = getIntent().getStringExtra("server");
        if ("setSecureCredentials".equals(mode) || "setSecureData".equals(mode)) {
            // Not yet persisted — this call establishes the mode for the alias.
            authValidityDuration = Math.max(0, getIntent().getIntExtra("authValidityDuration", 0));
            allowBiometricBindingDowngrade = getIntent().getBooleanExtra("allowBiometricBindingDowngrade", false);
        } else if ("getSecureCredentials".equals(mode) || "getSecureData".equals(mode)) {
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
            authenticatorConfig = BiometricAuthenticatorConfig.fromAllowedTypes(allowedTypes);
        }
        builder.setAllowedAuthenticators(authenticatorConfig.promptAuthenticators);

        if (authenticatorConfig.allowNegativeButton) {
            String negativeText = getIntent().getStringExtra("negativeButtonText");
            builder.setNegativeButtonText(negativeText != null ? negativeText : "Cancel");
        }

        BiometricPrompt.PromptInfo promptInfo = builder.build();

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
                    counter++;
                    if (counter >= maxAttempts) {
                        biometricPrompt.cancelAuthentication();
                        // Use error code 4 for too many attempts to match iOS behavior
                        finishActivity("error", 4, "Too many failed attempts");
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
            if (isFinishing()) {
                return;
            }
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
            if (!isFinishing()) {
                finishActivity("error", 0, "Biometric crypto object unavailable");
            }
            return;
        }
        biometricPrompt.authenticate(promptInfo, cryptoObject);
    }

    void finishActivity() {
        finishActivity("success", null, null);
    }

    void finishActivity(String result, Integer errorCode, String errorDetails) {
        if (!"success".equals(result) && pendingCredentialKeyAlias != null) {
            String server = getIntent().getStringExtra("server");
            if (server != null && isSecureWriteMode()) {
                discardPendingCredentialKey(server);
            }
        }
        Intent intent = new Intent();
        intent.putExtra("result", result);
        if (errorCode != null) {
            intent.putExtra("errorCode", String.valueOf(errorCode));
        }
        if (errorDetails != null) {
            intent.putExtra("errorDetails", errorDetails);
        }
        if ("success".equals(result) && lastCredentialKeySecurityLevel != null) {
            intent.putExtra("keySecurityLevel", lastCredentialKeySecurityLevel);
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
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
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

    private static String credentialStagingKeystoreAlias(String server) {
        return CREDENTIAL_STAGING_PREFIX + server;
    }

    private static String legacyCredentialPendingAlias(String server) {
        return SECURE_KEY_PREFIX + server + CREDENTIAL_PENDING_SUFFIX;
    }

    private static String credentialStagingAlias(String server, String activeAlias) {
        String staging = credentialStagingKeystoreAlias(server);
        String defaultAlias = SECURE_KEY_PREFIX + server;
        if (activeAlias.equals(staging) || activeAlias.equals(legacyCredentialPendingAlias(server))) {
            return defaultAlias;
        }
        return staging;
    }

    private static String credentialKeystoreAliasPrefsKey(String server) {
        return AsymmetricSecureDataHelper.credentialActiveAliasPrefsKey(server);
    }

    private String readCommittedCredentialKeyAlias(String server) {
        return AsymmetricSecureDataHelper.readCredentialActiveAliasOverride(this, server);
    }

    private boolean isCredentialAliasCommitted(String server, String alias) {
        return alias != null && alias.equals(readCommittedCredentialKeyAlias(server));
    }

    private void rollbackCredentialCiphertextSnapshot(
        SharedPreferences prefs,
        String server,
        String snapCiphertext,
        int snapValidity,
        boolean snapHadValidity,
        int snapAuthScheme,
        boolean snapHadAuthScheme,
        int snapAccessControl,
        boolean snapHadAccessControl
    ) {
        SharedPreferences.Editor rollback = prefs.edit();
        if (snapCiphertext != null) {
            rollback.putString("secure_" + server, snapCiphertext);
        } else {
            rollback.remove("secure_" + server);
        }
        if (snapHadValidity) {
            rollback.putInt("secure_" + server + SECURE_VALIDITY_SUFFIX, snapValidity);
        } else {
            rollback.remove("secure_" + server + SECURE_VALIDITY_SUFFIX);
        }
        if (snapHadAuthScheme) {
            rollback.putInt("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX, snapAuthScheme);
        } else {
            rollback.remove("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX);
        }
        if (snapHadAccessControl) {
            rollback.putInt("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX, snapAccessControl);
        } else {
            rollback.remove("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX);
        }
        rollback.commit();
    }

    private String resolveCredentialKeyAlias(String server, KeyStore ks) {
        String override = readCommittedCredentialKeyAlias(server);
        try {
            if (override != null && ks.containsAlias(override)) {
                return override;
            }
        } catch (KeyStoreException ignored) {
            // Best effort
        }
        if (override != null) {
            AsymmetricSecureDataHelper.removeCredentialActiveAliasOverrides(this, server);
        }
        return SECURE_KEY_PREFIX + server;
    }

    static void purgeCredentialKeystoreAliases(Context context, String server) {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            String override = AsymmetricSecureDataHelper.readCredentialActiveAliasOverride(context, server);
            if (override != null && ks.containsAlias(override)) {
                ks.deleteEntry(override);
            }
            String defaultAlias = SECURE_KEY_PREFIX + server;
            if (ks.containsAlias(defaultAlias)) {
                ks.deleteEntry(defaultAlias);
            }
            String stagingAlias = CREDENTIAL_STAGING_PREFIX + server;
            if (ks.containsAlias(stagingAlias)) {
                ks.deleteEntry(stagingAlias);
            }
            AsymmetricSecureDataHelper.removeCredentialActiveAliasOverrides(context, server);
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort
        }
    }

    private void discardPendingCredentialKey(String server) {
        if (pendingCredentialKeyAlias == null) {
            return;
        }
        String alias = pendingCredentialKeyAlias;
        try {
            if (isCredentialAliasCommitted(server, alias)) {
                return;
            }
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias);
            }
        } catch (Exception ignored) {
            // Best effort
        } finally {
            pendingCredentialKeyAlias = null;
        }
    }

    private SecretKey getOrCreateCredentialKey(String server, int accessControl) throws GeneralSecurityException, IOException {
        return getOrCreateCredentialKey(server, accessControl, 0);
    }

    private SecretKey getOrCreateCredentialKey(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        if (accessControl == 1 && !allowBiometricBindingDowngrade && authValidityDuration > 0) {
            throw new BiometricBindingUnavailableException();
        }
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (pendingCredentialKeyAlias != null) {
            try {
                if (ks.containsAlias(pendingCredentialKeyAlias)) {
                    SecretKey staged = (SecretKey) ks.getKey(pendingCredentialKeyAlias, null);
                    lastCredentialKeySecurityLevel = KeystoreKeySecurityHelper.readSecretKeySecurityLevel(staged);
                    return staged;
                }
            } catch (KeyStoreException | NoSuchAlgorithmException | UnrecoverableKeyException e) {
                throw new GeneralSecurityException("Failed to load staged credential key", e);
            }
        }
        String activeAlias = resolveCredentialKeyAlias(server, ks);
        boolean stagedRotation = false;

        if (ks.containsAlias(activeAlias)) {
            int storedScheme = getStoredCredentialAuthScheme(server);
            Integer keystoreAuthType = null;
            Integer validityDurationSeconds = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                CredentialKeyAuthInfo info = readCredentialKeyAuthInfo(ks, activeAlias);
                keystoreAuthType = info.authType;
                validityDurationSeconds = info.validityDurationSeconds;
            }
            if (
                BiometricAuthenticatorConfig.shouldRecoverLegacyCredentialKey(
                    storedScheme,
                    Build.VERSION.SDK_INT,
                    keystoreAuthType,
                    validityDurationSeconds
                )
            ) {
                recoverCredentialKeyFromLegacyScheme(server, ks);
                activeAlias = resolveCredentialKeyAlias(server, ks);
            }
            if (ks.containsAlias(activeAlias)) {
                if (getStoredAuthValidityDuration(server) != authValidityDuration) {
                    stagedRotation = true;
                } else if (accessControl > 0 && getStoredAccessControl(server) != accessControl) {
                    stagedRotation = true;
                } else {
                    SecretKey existing = (SecretKey) ks.getKey(activeAlias, null);
                    if (
                        KeystoreKeySecurityHelper.shouldRegenerateDowngradedEnrollmentKey(
                            accessControl,
                            allowBiometricBindingDowngrade,
                            KeystoreKeySecurityHelper.readSecretKeyEnrollmentInvalidated(existing)
                        )
                    ) {
                        stagedRotation = true;
                    } else {
                        lastCredentialKeySecurityLevel = KeystoreKeySecurityHelper.readSecretKeySecurityLevel(existing);
                        return existing;
                    }
                }
            }
        }

        String generationAlias = stagedRotation ? credentialStagingAlias(server, activeAlias) : activeAlias;
        if (stagedRotation) {
            pendingCredentialKeyAlias = generationAlias;
            if (ks.containsAlias(generationAlias) && !isCredentialAliasCommitted(server, generationAlias)) {
                ks.deleteEntry(generationAlias);
            }
        } else {
            pendingCredentialKeyAlias = null;
        }

        try {
            SecretKey key = buildCredentialKeyWithEnrollmentPolicy(server, generationAlias, accessControl, authValidityDuration);
            lastCredentialKeySecurityLevel = KeystoreKeySecurityHelper.readSecretKeySecurityLevel(key);
            return key;
        } catch (GeneralSecurityException e) {
            if (stagedRotation) {
                discardPendingCredentialKey(server);
            }
            throw e;
        }
    }

    private SecretKey buildCredentialKeyWithEnrollmentPolicy(String server, String alias, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        int effectiveAccessControl = resolveAccessControl(server, accessControl);
        boolean invalidatedByEnrollment = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && effectiveAccessControl == 1;
        SecretKey key = null;
        try {
            key = buildCredentialKey(alias, invalidatedByEnrollment, authValidityDuration);
        } catch (ProviderException e) {
            String targetAlias = alias;
            try {
                KeystoreKeySecurityHelper.handleProviderExceptionOnKeyGeneration(
                    invalidatedByEnrollment,
                    allowBiometricBindingDowngrade,
                    e,
                    () -> {
                        try {
                            KeyStore ksDelete = KeyStore.getInstance("AndroidKeyStore");
                            ksDelete.load(null);
                            ksDelete.deleteEntry(targetAlias);
                        } catch (GeneralSecurityException | IOException ignored) {
                            // Best effort
                        }
                    }
                );
            } catch (KeystoreKeySecurityHelper.EnrollmentBindingRetryWithoutInvalidationSignal retrySignal) {
                try {
                    key = buildCredentialKey(alias, false, authValidityDuration);
                } catch (ProviderException retryError) {
                    throw new GeneralSecurityException("Keystore key generation failed", retryError);
                }
            }
        }
        if (key == null) {
            throw new GeneralSecurityException("Keystore key generation failed");
        }
        return key;
    }

    private SecretKey stageCredentialKeyAfterInvalidation(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        String activeAlias = resolveCredentialKeyAlias(server, ks);
        pendingCredentialKeyAlias = credentialStagingAlias(server, activeAlias);
        try {
            if (ks.containsAlias(pendingCredentialKeyAlias)) {
                ks.deleteEntry(pendingCredentialKeyAlias);
            }
        } catch (KeyStoreException ignored) {
            // Best effort
        }
        return buildCredentialKeyWithEnrollmentPolicy(server, pendingCredentialKeyAlias, accessControl, authValidityDuration);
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

    private CredentialKeyAuthInfo readCredentialKeyAuthInfo(KeyStore keyStore, String alias) {
        try {
            SecretKey key = (SecretKey) keyStore.getKey(alias, null);
            if (key == null) {
                return new CredentialKeyAuthInfo(null, null);
            }
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            Integer authType = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                authType = info.getUserAuthenticationType();
            }
            return new CredentialKeyAuthInfo(authType, info.getUserAuthenticationValidityDurationSeconds());
        } catch (GeneralSecurityException | RuntimeException e) {
            // Unreadable KeyInfo: treat as unconfirmed so the caller recovers rather than
            // keeping a key that a strong-biometric prompt cannot satisfy.
            return new CredentialKeyAuthInfo(null, null);
        }
    }

    private void recoverCredentialKeyFromLegacyScheme(String server, KeyStore keyStore) throws GeneralSecurityException, IOException {
        String alias = SECURE_KEY_PREFIX + server;
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias);
        }
        SharedPreferences.Editor editor = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE).edit();
        editor.remove("secure_" + server);
        editor.remove("secure_" + server + SECURE_VALIDITY_SUFFIX);
        editor.remove("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX);
        editor.remove("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX);
        editor.apply();
    }

    private SecretKey buildCredentialKey(String alias, boolean invalidatedByEnrollment, int authValidityDuration)
        throws GeneralSecurityException {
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
        return AsymmetricSecureDataHelper.readEffectiveCredentialValidity(this, server);
    }

    private void storeAuthValidityDuration(String server, int authValidityDuration) {
        SharedPreferences.Editor editor = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE).edit();
        editor.putInt("secure_" + server + SECURE_VALIDITY_SUFFIX, authValidityDuration);
        editor.apply();
    }

    private BiometricPrompt.CryptoObject createCredentialEncryptCryptoObject() {
        try {
            String server = getIntent().getStringExtra("server");
            int accessControl = getIntent().getIntExtra("accessControl", 2);
            SecretKey key = getOrCreateCredentialKey(server, accessControl, authValidityDuration);
            Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
            try {
                cipher.init(Cipher.ENCRYPT_MODE, key);
            } catch (InvalidKeyException e) {
                // Handles KeyPermanentlyInvalidatedException and UserNotAuthenticatedException
                // (key created with time-based auth on older Android).
                key = stageCredentialKeyAfterInvalidation(server, accessControl, authValidityDuration);
                lastCredentialKeySecurityLevel = KeystoreKeySecurityHelper.readSecretKeySecurityLevel(key);
                cipher.init(Cipher.ENCRYPT_MODE, key);
            }
            return new BiometricPrompt.CryptoObject(cipher);
        } catch (BiometricBindingUnavailableException e) {
            finishActivity("error", KeystoreKeySecurityHelper.PLUGIN_ERROR_BIOMETRIC_BINDING_UNAVAILABLE, e.getMessage());
            return null;
        } catch (GeneralSecurityException | IOException e) {
            return null;
        }
    }

    private BiometricPrompt.CryptoObject createCredentialDecryptCryptoObject() {
        try {
            String server = getIntent().getStringExtra("server");
            SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
            String encryptedData = AsymmetricSecureDataHelper.readProtectedCredentialCiphertext(this, server);
            if (encryptedData == null) return null;

            byte[] combined = Base64.decode(encryptedData, Base64.DEFAULT);
            byte[] iv = new byte[CREDENTIAL_GCM_IV_LENGTH];
            System.arraycopy(combined, 0, iv, 0, CREDENTIAL_GCM_IV_LENGTH);

            SecretKey key = getOrCreateCredentialKey(server, 0);
            Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
            try {
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            } catch (InvalidKeyException e) {
                // Key was created with incompatible parameters (e.g., time-based auth on older
                // Android). Delete the unusable key and the encrypted data so the user can
                // re-enroll credentials via setSecureCredentials.
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                ks.deleteEntry(SECURE_KEY_PREFIX + server);
                prefs.edit().remove("secure_" + server).apply();
                return null;
            }
            return new BiometricPrompt.CryptoObject(cipher);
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
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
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
            String encryptedData = AsymmetricSecureDataHelper.readProtectedAsymmetricCiphertext(this, server);
            if (encryptedData == null) {
                finishActivity("error", 21, "No protected data found");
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
        getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE)
            .edit()
            .remove("secure_" + server)
            .remove(AsymmetricSecureDataHelper.secureFormatKey(server))
            .apply();
    }

    private void encryptAndStoreCredentials(Cipher cipher) {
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

            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            String previousAlias = resolveCredentialKeyAlias(server, ks);

            int accessControl = getIntent().getIntExtra("accessControl", 2);

            SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
            SharedPreferences aliasMetadataPrefs = AsymmetricSecureDataHelper.keystoreAliasMetadataPrefs(this);
            String snapCiphertext = prefs.getString("secure_" + server, null);
            String snapAlias = aliasMetadataPrefs.getString(credentialKeystoreAliasPrefsKey(server), null);
            boolean snapHadAlias = aliasMetadataPrefs.contains(credentialKeystoreAliasPrefsKey(server));
            int snapValidity = prefs.getInt("secure_" + server + SECURE_VALIDITY_SUFFIX, 0);
            boolean snapHadValidity = prefs.contains("secure_" + server + SECURE_VALIDITY_SUFFIX);
            int snapAuthScheme = prefs.getInt("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX, 0);
            boolean snapHadAuthScheme = prefs.contains("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX);
            int snapAccessControl = prefs.getInt("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX, 0);
            boolean snapHadAccessControl = prefs.contains("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX);
            String aliasToPersist = pendingCredentialKeyAlias != null ? pendingCredentialKeyAlias : previousAlias;
            boolean persistAliasMetadata =
                pendingCredentialKeyAlias != null ||
                !aliasToPersist.equals(SECURE_KEY_PREFIX + server) ||
                AsymmetricSecureDataHelper.hasLegacyMainPrefsCredentialAlias(this, server);

            int persistedAccessControl = accessControl > 0 ? accessControl : 0;
            if (persistAliasMetadata) {
                String snapBundleRaw = AsymmetricSecureDataHelper.readCredentialPersistBundleRaw(this, server);
                boolean snapHadBundle = AsymmetricSecureDataHelper.hasCredentialPersistBundle(this, server);
                AsymmetricSecureDataHelper.CredentialPersistBundle bundle = new AsymmetricSecureDataHelper.CredentialPersistBundle(
                    encoded,
                    aliasToPersist,
                    authValidityDuration,
                    BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION,
                    persistedAccessControl
                );
                if (!AsymmetricSecureDataHelper.commitCredentialPersistBundle(this, server, bundle)) {
                    AsymmetricSecureDataHelper.restoreCredentialPersistBundleRecord(this, server, snapBundleRaw, snapHadBundle);
                    discardPendingCredentialKey(server);
                    finishActivity("error", 0, "Failed to persist encrypted credentials");
                    return;
                }
                if (!AsymmetricSecureDataHelper.promoteCredentialPersistBundle(this, server)) {
                    rollbackCredentialCiphertextSnapshot(
                        prefs,
                        server,
                        snapCiphertext,
                        snapValidity,
                        snapHadValidity,
                        snapAuthScheme,
                        snapHadAuthScheme,
                        snapAccessControl,
                        snapHadAccessControl
                    );
                    AsymmetricSecureDataHelper.rollbackCredentialAliasMetadata(
                        this,
                        server,
                        snapAlias,
                        snapHadAlias,
                        previousAlias,
                        SECURE_KEY_PREFIX
                    );
                    AsymmetricSecureDataHelper.restoreCredentialPersistBundleRecord(this, server, snapBundleRaw, snapHadBundle);
                    discardPendingCredentialKey(server);
                    finishActivity("error", 0, "Failed to persist encrypted credentials");
                    return;
                }
            } else {
                SharedPreferences.Editor editor = prefs.edit();
                editor.putString("secure_" + server, encoded);
                editor.putInt("secure_" + server + SECURE_VALIDITY_SUFFIX, authValidityDuration);
                editor.putInt("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX, BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION);
                if (accessControl > 0) {
                    editor.putInt("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX, accessControl);
                }
                if (!editor.commit()) {
                    rollbackCredentialCiphertextSnapshot(
                        prefs,
                        server,
                        snapCiphertext,
                        snapValidity,
                        snapHadValidity,
                        snapAuthScheme,
                        snapHadAuthScheme,
                        snapAccessControl,
                        snapHadAccessControl
                    );
                    discardPendingCredentialKey(server);
                    finishActivity("error", 0, "Failed to persist encrypted credentials");
                    return;
                }
            }

            SharedPreferences.Editor legacyEditor = prefs.edit();
            AsymmetricSecureDataHelper.removeLegacyMainPrefsCredentialAliasKeys(prefs, legacyEditor, server);
            legacyEditor.commit();

            if (pendingCredentialKeyAlias != null && !previousAlias.equals(pendingCredentialKeyAlias)) {
                try {
                    if (ks.containsAlias(previousAlias)) {
                        ks.deleteEntry(previousAlias);
                    }
                } catch (KeyStoreException ignored) {
                    // Best effort
                }
            }
            pendingCredentialKeyAlias = null;

            finishActivity();
        } catch (Exception e) {
            String server = getIntent().getStringExtra("server");
            if (server != null) {
                discardPendingCredentialKey(server);
            }
            finishActivity("error", 0, "Failed to encrypt credentials: " + e.getMessage());
        }
    }

    private void decryptAndReturnCredentials(Cipher cipher) {
        try {
            String server = getIntent().getStringExtra("server");

            String encryptedData = AsymmetricSecureDataHelper.readProtectedCredentialCiphertext(this, server);
            if (encryptedData == null) {
                finishActivity("error", 21, "No protected credentials found");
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
                String server = getIntent().getStringExtra("server");
                Cipher cipher = createCredentialCipherForDecrypt(server, authValidityDuration);
                if (cipher == null) {
                    finishActivity("error", 21, "No protected credentials found");
                    return true;
                }
                decryptAndReturnCredentials(cipher);
            }
            return true;
        } catch (UserNotAuthenticatedException e) {
            // Validity window expired (or this is the first use) — a prompt is required.
            return false;
        } catch (BiometricBindingUnavailableException e) {
            finishActivity("error", KeystoreKeySecurityHelper.PLUGIN_ERROR_BIOMETRIC_BINDING_UNAVAILABLE, e.getMessage());
            return true;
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
    private void retryAfterPrompt() {
        try {
            if (isSecureWriteMode()) {
                String server = getIntent().getStringExtra("server");
                int accessControl = getIntent().getIntExtra("accessControl", 2);
                Cipher cipher = createCredentialCipherForEncrypt(server, accessControl, authValidityDuration);
                encryptAndStoreCredentials(cipher);
            } else {
                String server = getIntent().getStringExtra("server");
                Cipher cipher = createCredentialCipherForDecrypt(server, authValidityDuration);
                if (cipher == null) {
                    finishActivity("error", 21, "No protected credentials found");
                    return;
                }
                decryptAndReturnCredentials(cipher);
            }
        } catch (BiometricBindingUnavailableException e) {
            finishActivity("error", KeystoreKeySecurityHelper.PLUGIN_ERROR_BIOMETRIC_BINDING_UNAVAILABLE, e.getMessage());
        } catch (GeneralSecurityException | IOException e) {
            finishActivity("error", 0, "Keystore operation failed after authentication: " + e.getMessage());
        }
    }

    private Cipher createCredentialCipherForEncrypt(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        SecretKey key = getOrCreateCredentialKey(server, accessControl, authValidityDuration);
        Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
        try {
            cipher.init(Cipher.ENCRYPT_MODE, key);
        } catch (InvalidKeyException e) {
            if (e instanceof UserNotAuthenticatedException) {
                throw e;
            }
            // KeyPermanentlyInvalidatedException (biometric enrollment changed) — stage replacement key.
            key = stageCredentialKeyAfterInvalidation(server, accessControl, authValidityDuration);
            lastCredentialKeySecurityLevel = KeystoreKeySecurityHelper.readSecretKeySecurityLevel(key);
            cipher.init(Cipher.ENCRYPT_MODE, key);
        }
        return cipher;
    }

    private Cipher createCredentialCipherForDecrypt(String server, int authValidityDuration) throws GeneralSecurityException, IOException {
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        String encryptedData = AsymmetricSecureDataHelper.readProtectedCredentialCiphertext(this, server);
        if (encryptedData == null) return null;

        byte[] combined = Base64.decode(encryptedData, Base64.DEFAULT);
        byte[] iv = new byte[CREDENTIAL_GCM_IV_LENGTH];
        System.arraycopy(combined, 0, iv, 0, CREDENTIAL_GCM_IV_LENGTH);

        SecretKey key = getOrCreateCredentialKey(server, 0, authValidityDuration);
        Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
        try {
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        } catch (InvalidKeyException e) {
            if (e instanceof UserNotAuthenticatedException) {
                throw e;
            }
            // Key was invalidated (e.g. biometric enrollment changed). Delete the unusable key
            // and encrypted data so the user can re-enroll via setSecureCredentials.
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            ks.deleteEntry(SECURE_KEY_PREFIX + server);
            prefs.edit().remove("secure_" + server).apply();
            return null;
        }
        return cipher;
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
        getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE).edit().putInt(AUTH_KEY_AUTH_TYPES, authTypes).apply();
    }

    private void storeAuthKeyTypesScheme(int schemeVersion) {
        getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE).edit().putInt(AUTH_KEY_AUTH_TYPES_SCHEME, schemeVersion).apply();
    }

    private int getStoredCredentialAuthScheme(String server) {
        return getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE).getInt("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX, 0);
    }

    private int getStoredAccessControl(String server) {
        return AsymmetricSecureDataHelper.readEffectiveCredentialAccessControl(this, server);
    }

    private void storeCredentialAuthScheme(String server, int schemeVersion) {
        getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE)
            .edit()
            .putInt("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX, schemeVersion)
            .apply();
    }

    private void storeAccessControl(String server, int accessControl) {
        getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE)
            .edit()
            .putInt("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX, accessControl)
            .apply();
    }
}

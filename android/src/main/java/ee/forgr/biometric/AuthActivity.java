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

    private BiometricPrompt biometricPrompt;
    private Cipher authCipher;
    private String mode;
    // Set when this activity generated a new credential key. A key is only generated when none is usable, so any
    // ciphertext stored before belongs to a key that is gone and can no longer be decrypted.
    private boolean credentialKeyGenerated;
    private CredentialRegenerationBackup credentialRegenerationBackup;
    private boolean credentialKeyRegenerationPrepared;
    private boolean credentialKeyRegeneratedForEncrypt;
    private boolean credentialEncryptPersisted;
    /** True once the new ciphertext is on the in-memory preferences editor; keeps the replacement key if disk commit fails. */
    private boolean credentialCiphertextInstalledInPreferences;
    private String credentialEncryptIntendedCiphertext;
    private String credentialRegenerationStagedAlias;
    private String credentialRegenerationRetireAlias;
    private String credentialRotationReservedDestination;
    private int maxAttempts;
    private int counter = 0;
    private int authValidityDuration;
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

    private String pendingProtectedWriteKey;

    @Override
    protected void onDestroy() {
        if (pendingProtectedWriteKey != null) {
            LegacyItemCleanup.endProtectedWrite(pendingProtectedWriteKey);
            pendingProtectedWriteKey = null;
        }
        releaseCredentialRotationReservation();
        super.onDestroy();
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
        if (server != null && ("setSecureCredentials".equals(mode) || "setSecureData".equals(mode))) {
            pendingProtectedWriteKey = server;
            LegacyItemCleanup.beginProtectedWrite(server);
        }
        if ("setSecureCredentials".equals(mode) || "setSecureData".equals(mode)) {
            // Not yet persisted — this call establishes the mode for the alias.
            authValidityDuration = Math.max(0, getIntent().getIntExtra("authValidityDuration", 0));
        } else if ("getSecureCredentials".equals(mode) || "getSecureData".equals(mode)) {
            try {
                authValidityDuration = getStoredAuthValidityDuration(server);
            } catch (GeneralSecurityException e) {
                finishActivity("error", 0, "Stored credential metadata is invalid");
                return;
            }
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
                        restoreCredentialKeyAfterFailedRegeneration(getIntent().getStringExtra("server"));
                        int pluginErrorCode = convertToPluginErrorCode(errorCode);
                        finishActivity("error", pluginErrorCode, errString.toString());
                        return;
                    }
                    restoreCredentialKeyAfterFailedRegeneration(getIntent().getStringExtra("server"));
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

    /**
     * Deletes the Keystore key of a protected entry. Plain credentials of a server named like the alias use the same
     * alias, so the key is never deleted or regenerated while they exist: the write fails instead, and their key stays.
     */
    private void deleteCredentialKeyAtAlias(KeyStore ks, String alias, String serverForPlainCredentialCheck)
        throws GeneralSecurityException {
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, alias)) {
            throw new GeneralSecurityException("The Keystore key is used by stored credentials of another server");
        }
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias);
        }
    }

    private void deleteCredentialKey(KeyStore ks, String server) throws GeneralSecurityException {
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        String alias = CredentialKeyRegeneration.resolveCredentialKeyAlias(prefs, server, ks);
        deleteCredentialKeyAtAlias(ks, alias, server);
    }

    private String resolveCredentialKeyAlias(KeyStore ks, String server) throws GeneralSecurityException {
        if (credentialKeyRegeneratedForEncrypt && credentialRegenerationStagedAlias != null) {
            return credentialRegenerationStagedAlias;
        }
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        return CredentialKeyRegeneration.resolveCredentialKeyAlias(prefs, server, ks);
    }

    private SecretKey getOrCreateCredentialKey(String server, int accessControl) throws GeneralSecurityException, IOException {
        return getOrCreateCredentialKey(server, accessControl, 0);
    }

    private SecretKey getOrCreateCredentialKey(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        String alias = resolveCredentialKeyAlias(ks, server);

        if (ks.containsAlias(alias)) {
            int storedScheme = getStoredCredentialAuthScheme(server);
            Integer keystoreAuthType = null;
            Integer validityDurationSeconds = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                CredentialKeyAuthInfo info = readCredentialKeyAuthInfo(ks, alias);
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
            } else {
                return (SecretKey) ks.getKey(alias, null);
            }
        }

        credentialKeyGenerated = true;
        int effectiveAccessControl = resolveAccessControl(server, accessControl);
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

    private int resolveAccessControl(String server, int accessControl) throws GeneralSecurityException {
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
            deleteCredentialKey(keyStore, server);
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

    private int getStoredAuthValidityDuration(String server) throws GeneralSecurityException {
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        return ProtectedCredentialPreferences.readMetadataInt(prefs, "secure_" + server + SECURE_VALIDITY_SUFFIX, 0);
    }

    private void storeAuthValidityDuration(String server, int authValidityDuration) {
        SharedPreferences.Editor editor = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE).edit();
        editor.putInt("secure_" + server + SECURE_VALIDITY_SUFFIX, authValidityDuration);
        editor.apply();
    }

    private void prepareCredentialKeyRegenerationForEncrypt(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        KeyStore ksProbe = KeyStore.getInstance("AndroidKeyStore");
        ksProbe.load(null);
        if (!credentialKeyNeedsRegenerationForEncrypt(server, accessControl, authValidityDuration, ksProbe)) {
            return;
        }
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        credentialRegenerationBackup = CredentialRegenerationBackup.capture(prefs, server);
        synchronized (LegacyItemCleanup.writeMonitor(prefs)) {
            String activeAlias = CredentialKeyRegeneration.resolveCredentialKeyAlias(prefs, server, ksProbe);
            String destinationAlias = CredentialKeyRegeneration.pickRotationDestination(prefs, server, activeAlias);
            CredentialKeyRegeneration.reserveCredentialRotationDestination(destinationAlias);
            credentialRotationReservedDestination = destinationAlias;
        }
        credentialKeyRegenerationPrepared = true;
    }

    private void ensureCredentialKeyRegeneratedForEncrypt(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        if (!credentialKeyRegenerationPrepared || credentialKeyRegeneratedForEncrypt) {
            return;
        }
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        String destinationAlias = credentialRotationReservedDestination;
        if (destinationAlias == null) {
            throw new GeneralSecurityException("Credential rotation destination was not reserved");
        }
        String activeAlias = CredentialKeyRegeneration.resolveCredentialKeyAlias(prefs, server, ks);
        credentialRegenerationRetireAlias = activeAlias;
        credentialRegenerationStagedAlias = destinationAlias;
        if (ks.containsAlias(destinationAlias)) {
            if (CredentialKeyRegeneration.isAliasReservedByOtherProtectedServer(prefs, destinationAlias, server)) {
                throw new GeneralSecurityException("Credential key rotation destination belongs to another server");
            }
            ks.deleteEntry(destinationAlias);
        }
        try {
            createNewCredentialKeyForAlias(destinationAlias, server, accessControl, authValidityDuration);
        } catch (GeneralSecurityException | IOException e) {
            credentialRegenerationStagedAlias = null;
            credentialRegenerationRetireAlias = null;
            if (ks.containsAlias(destinationAlias)) {
                try {
                    ks.deleteEntry(destinationAlias);
                } catch (KeyStoreException ignored) {
                    // Best effort only.
                }
            }
            throw e;
        }
        credentialKeyGenerated = true;
        credentialKeyRegeneratedForEncrypt = true;
    }

    private BiometricPrompt.CryptoObject createCredentialEncryptCryptoObject() {
        try {
            String server = getIntent().getStringExtra("server");
            int accessControl = getIntent().getIntExtra("accessControl", 2);
            SecretKey key;
            prepareCredentialKeyRegenerationForEncrypt(server, accessControl, authValidityDuration);
            ensureCredentialKeyRegeneratedForEncrypt(server, accessControl, authValidityDuration);
            key = getOrCreateCredentialKey(server, accessControl, authValidityDuration);
            Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
            try {
                cipher.init(Cipher.ENCRYPT_MODE, key);
            } catch (InvalidKeyException e) {
                // Handles KeyPermanentlyInvalidatedException and UserNotAuthenticatedException
                // (key created with time-based auth on older Android).
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                String failedAlias = resolveCredentialKeyAlias(ks, server);
                deleteCredentialKeyAtAlias(ks, failedAlias, server);
                key = getOrCreateCredentialKey(server, accessControl, authValidityDuration);
                cipher.init(Cipher.ENCRYPT_MODE, key);
            }
            return new BiometricPrompt.CryptoObject(cipher);
        } catch (GeneralSecurityException | IOException e) {
            restoreCredentialKeyAfterFailedRegeneration(getIntent().getStringExtra("server"));
            return null;
        }
    }

    private SecretKey createNewCredentialKey(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        return createNewCredentialKeyForAlias(
            CredentialKeyRegeneration.canonicalAlias(server),
            server,
            accessControl,
            authValidityDuration
        );
    }

    private SecretKey createNewCredentialKeyForAlias(String alias, String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        int effectiveAccessControl = resolveAccessControl(server, accessControl);
        boolean invalidatedByEnrollment = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && effectiveAccessControl == 1;
        SecretKey key;
        try {
            key = buildCredentialKey(alias, invalidatedByEnrollment, authValidityDuration);
        } catch (ProviderException e) {
            if (invalidatedByEnrollment) {
                try {
                    key = buildCredentialKey(alias, false, authValidityDuration);
                } catch (ProviderException retryError) {
                    throw new GeneralSecurityException("Keystore key generation failed", retryError);
                }
            } else {
                throw new GeneralSecurityException("Keystore key generation failed", e);
            }
        }
        return key;
    }

    private void stageCredentialKeyMetadata(
        LegacyItemCleanup.TrackingEditor editor,
        String server,
        int accessControl,
        int authValidityDuration
    ) {
        editor.putInt("secure_" + server + SECURE_VALIDITY_SUFFIX, authValidityDuration);
        editor.putInt("secure_" + server + SECURE_AUTH_SCHEME_SUFFIX, BiometricAuthenticatorConfig.KEY_AUTH_TYPES_SCHEME_VERSION);
        if (accessControl > 0) {
            editor.putInt("secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX, accessControl);
        }
    }

    private SecretKey requireCredentialKeyAfterRegeneration(KeyStore ks, String server) throws GeneralSecurityException {
        String alias = resolveCredentialKeyAlias(ks, server);
        SecretKey key = (SecretKey) ks.getKey(alias, null);
        if (key == null) {
            throw new GeneralSecurityException("Credential key missing after regeneration");
        }
        return key;
    }

    private void finishCredentialKeyRotationAfterSuccessfulEncrypt(String server) throws GeneralSecurityException, IOException {
        if (!credentialKeyRegeneratedForEncrypt || credentialRegenerationStagedAlias == null) {
            return;
        }
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        String retireAlias = credentialRegenerationRetireAlias;
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        if (
            retireAlias != null &&
            !retireAlias.equals(credentialRegenerationStagedAlias) &&
            ks.containsAlias(retireAlias) &&
            mayDeleteCredentialKeystoreAliasForRotation(prefs, retireAlias, server, credentialRegenerationStagedAlias)
        ) {
            deleteCredentialKeyAtAlias(ks, retireAlias, server);
        }
        credentialRegenerationStagedAlias = null;
        credentialRegenerationRetireAlias = null;
        releaseCredentialRotationReservation();
    }

    private void restoreCredentialKeyAfterFailedRegeneration(String server) {
        if (server == null || credentialEncryptPersisted || credentialCiphertextInstalledInPreferences) {
            return;
        }
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        if (!credentialKeyRegenerationPrepared && !credentialKeyRegeneratedForEncrypt) {
            return;
        }
        try {
            if (credentialKeyRegeneratedForEncrypt && credentialRegenerationStagedAlias != null) {
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                if (ks.containsAlias(credentialRegenerationStagedAlias)) {
                    try {
                        ks.deleteEntry(credentialRegenerationStagedAlias);
                    } catch (KeyStoreException ignored) {
                        // Best effort only.
                    }
                }
            } else if (credentialRegenerationStagedAlias != null && !credentialKeyRegeneratedForEncrypt) {
                KeyStore stagedKs = KeyStore.getInstance("AndroidKeyStore");
                stagedKs.load(null);
                if (stagedKs.containsAlias(credentialRegenerationStagedAlias)) {
                    try {
                        stagedKs.deleteEntry(credentialRegenerationStagedAlias);
                    } catch (KeyStoreException ignored) {
                        // Best effort only.
                    }
                }
            } else if (
                shouldDeleteActiveCredentialKeyAfterFailedRegeneration(
                    credentialKeyRegenerationPrepared,
                    credentialKeyRegeneratedForEncrypt
                ) &&
                shouldDeleteReplacementCredentialKeyOnRestore(
                    credentialEncryptPersisted,
                    credentialCiphertextInstalledInPreferences,
                    prefs,
                    server,
                    credentialEncryptIntendedCiphertext
                )
            ) {
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                deleteCredentialKey(ks, server);
            }
            if (
                credentialKeyRegeneratedForEncrypt &&
                credentialRegenerationBackup != null &&
                credentialRegenerationBackup.hasRecoverableCiphertext() &&
                credentialRegenerationBackup.canRestorePreferences(prefs, server)
            ) {
                credentialRegenerationBackup.restorePreferences(prefs, server);
                if (shouldRecreateCanonicalCredentialKeyAfterFailedRestore(prefs, server, credentialRegenerationStagedAlias)) {
                    createNewCredentialKey(
                        server,
                        credentialRegenerationBackup.accessControl,
                        credentialRegenerationBackup.validityDuration
                    );
                }
            }
        } catch (GeneralSecurityException | IOException ignored) {
            // Best effort recovery only.
        } finally {
            credentialKeyRegenerationPrepared = false;
            credentialKeyRegeneratedForEncrypt = false;
            credentialKeyGenerated = false;
            credentialRegenerationBackup = null;
            credentialCiphertextInstalledInPreferences = false;
            credentialEncryptIntendedCiphertext = null;
            credentialRegenerationStagedAlias = null;
            credentialRegenerationRetireAlias = null;
            releaseCredentialRotationReservation();
        }
    }

    private void releaseCredentialRotationReservation() {
        if (credentialRotationReservedDestination != null) {
            CredentialKeyRegeneration.releaseCredentialRotationDestination(credentialRotationReservedDestination);
            credentialRotationReservedDestination = null;
        }
    }

    /** Package-visible for unit tests. */
    static boolean shouldRegenerateCanonicalKeyAfterFailedRotationRestore(String stagedRotationAlias) {
        return stagedRotationAlias == null;
    }

    /** Package-visible for unit tests. */
    static boolean shouldRecreateCanonicalCredentialKeyAfterFailedRestore(
        SharedPreferences prefs,
        String server,
        String stagedRotationAlias
    ) {
        if (!shouldRegenerateCanonicalKeyAfterFailedRotationRestore(stagedRotationAlias)) {
            return false;
        }
        return !LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, CredentialKeyRegeneration.canonicalAlias(server));
    }

    /** Package-visible for unit tests. */
    static boolean predecessorKeyInvalidatedForCommit(boolean keyReplaced, boolean stagedCredentialKeyRotation) {
        return keyReplaced && !stagedCredentialKeyRotation;
    }

    /**
     * Whether a failed {@code setSecureData} commit must keep new timed-AES ciphertext. RSA asymmetric predecessors stay
     * restorable until the migration commits and retires the RSA key, so key generation alone must not force retention.
     */
    static boolean secureDataPredecessorInvalidatedForCommit(
        java.util.Map<String, ?> before,
        String server,
        boolean credentialKeyGenerated,
        boolean stagedCredentialKeyRotation,
        boolean rsaPredecessorInvalidated
    ) {
        Object validity = before.get("secure_" + server + "_validity");
        boolean timedPredecessor = validity instanceof Integer && (Integer) validity > 0;
        Object format = before.get(AsymmetricSecureDataHelper.secureFormatKey(server));
        boolean predecessorAsymmetric = format instanceof Integer && (Integer) format == AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC;
        if (predecessorAsymmetric && !timedPredecessor) {
            return predecessorKeyInvalidatedForCommit(
                LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(before, server, rsaPredecessorInvalidated),
                stagedCredentialKeyRotation
            );
        }
        boolean keyReplaced = LegacyItemCleanup.replacesEarlierCiphertext(before, server, credentialKeyGenerated);
        return predecessorKeyInvalidatedForCommit(keyReplaced, stagedCredentialKeyRotation);
    }

    /**
     * Whether the predecessor alias of a staged credential-key rotation may be deleted after prefs record the staged
     * alias. Ignores the pending protected-write guard for this server so the encrypting activity can retire its own
     * predecessor once the migration commits.
     */
    static boolean mayDeleteCredentialKeystoreAliasForRotation(
        SharedPreferences prefs,
        String retireAlias,
        String server,
        String stagedActiveAlias
    ) {
        if (retireAlias == null || retireAlias.equals(stagedActiveAlias)) {
            return false;
        }
        if (LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, retireAlias)) {
            return false;
        }
        if (CredentialKeyRegeneration.isAliasReservedByOtherProtectedServer(prefs, retireAlias, server)) {
            return false;
        }
        try {
            String activeAlias = CredentialKeyRegeneration.resolveCredentialKeyAlias(prefs, server, null);
            if (!stagedActiveAlias.equals(activeAlias)) {
                return false;
            }
        } catch (GeneralSecurityException e) {
            return false;
        }
        return true;
    }

    /** Package-visible for unit tests. */
    static boolean shouldDeleteActiveCredentialKeyAfterFailedRegeneration(boolean regenerationPrepared, boolean regeneratedForEncrypt) {
        if (regenerationPrepared && !regeneratedForEncrypt) {
            return false;
        }
        return true;
    }

    /** Package-visible for unit tests. */
    static boolean shouldPersistSymmetricFormatMarker(String mode, int authValidityDuration) {
        return authValidityDuration > 0 && "setSecureData".equals(mode);
    }

    /**
     * {@link AsymmetricSecureDataHelper#secureFormatKey} for storage {@code data_site} equals the credential payload
     * pref for server {@code data_site_format}. When that slot already holds ciphertext, it must not be overwritten
     * with symmetric format metadata.
     */
    static boolean symmetricFormatMetadataSlotAvailable(SharedPreferences prefs, String dataStorageKey) {
        if (prefs == null || dataStorageKey == null) {
            return true;
        }
        Object existing = prefs.getAll().get(AsymmetricSecureDataHelper.secureFormatKey(dataStorageKey));
        return !(existing instanceof String);
    }

    /** Package-visible for unit tests. */
    static boolean shouldPersistSymmetricFormatMarker(String mode, int authValidityDuration, SharedPreferences prefs, String storageKey) {
        return (shouldPersistSymmetricFormatMarker(mode, authValidityDuration) && symmetricFormatMetadataSlotAvailable(prefs, storageKey));
    }

    /** Package-visible for unit tests. */
    static boolean shouldDeleteReplacementCredentialKeyOnRestore(
        boolean encryptPersisted,
        boolean ciphertextInstalledInPreferences,
        SharedPreferences prefs,
        String server,
        String intendedCiphertext
    ) {
        if (encryptPersisted || ciphertextInstalledInPreferences) {
            return false;
        }
        if (server != null && intendedCiphertext != null && prefs != null) {
            String stored = LegacyItemCleanup.readSecurePayloadStringOrNull(prefs, server);
            if (intendedCiphertext.equals(stored)) {
                return false;
            }
        }
        return true;
    }

    private BiometricPrompt.CryptoObject createCredentialDecryptCryptoObject() {
        try {
            String server = getIntent().getStringExtra("server");
            SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
            String encryptedData = ProtectedCredentialPreferences.readCiphertext(prefs, server);
            if (encryptedData == null) return null;

            byte[] combined = Base64.decode(encryptedData, Base64.DEFAULT);
            byte[] iv = new byte[CREDENTIAL_GCM_IV_LENGTH];
            System.arraycopy(combined, 0, iv, 0, CREDENTIAL_GCM_IV_LENGTH);

            SecretKey key = getOrCreateCredentialKey(server, 0);
            Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
            try {
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            } catch (InvalidKeyException e) {
                if (e instanceof UserNotAuthenticatedException) {
                    return new BiometricPrompt.CryptoObject(cipher);
                }
                // Key was created with incompatible parameters (e.g., time-based auth on older
                // Android). Delete the unusable key and the encrypted data so the user can
                // re-enroll credentials via setSecureCredentials.
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                deleteCredentialKey(ks, server);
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
            SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
            String encryptedData = LegacyItemCleanup.readSecurePayloadStringOrNull(prefs, server);
            if (encryptedData == null) {
                finishActivity("error", 21, "No protected data found");
                return;
            }
            String value = AsymmetricSecureDataHelper.decryptPayload(result.getCryptoObject().getCipher(), encryptedData, server);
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
            SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
            if (
                "setSecureData".equals(mode) &&
                shouldPersistSymmetricFormatMarker(mode, authValidityDuration, prefs, server) &&
                !symmetricFormatMetadataSlotAvailable(prefs, server)
            ) {
                finishActivity("error", 0, "Storage key conflicts with an existing protected entry");
                return;
            }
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
            String activeKeyAlias = resolveCredentialKeyAlias(ks, server);
            String storedPayload = ProtectedCredentialPreferences.formatStoredCredentialPayload(server, activeKeyAlias, encoded);
            credentialEncryptIntendedCiphertext = storedPayload;

            java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
            LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
            editor.putString("secure_" + server, storedPayload);
            if ("setSecureData".equals(mode)) {
                LegacyItemCleanup.markOwner(editor, server, LegacyItemCleanup.OWNER_DATA);
            } else {
                LegacyItemCleanup.markProtectedCredentialOwners(editor, server, before);
            }
            final boolean recordCredentialKeyMetadata = credentialKeyGenerated || credentialKeyRegeneratedForEncrypt;
            final int accessControlForMetadata = getIntent().getIntExtra("accessControl", 2);
            if (recordCredentialKeyMetadata) {
                stageCredentialKeyMetadata(editor, server, accessControlForMetadata, authValidityDuration);
            }
            // The migration reports success only once the protected entry and the plain removal are on disk. When the
            // key replaced the key of an earlier protected value, a failed commit keeps the new ciphertext, the only one
            // its key can read. A first protected write restores the snapshot, so the plain value stays.
            boolean stagedCredentialKeyRotation = credentialKeyRegeneratedForEncrypt && credentialRegenerationStagedAlias != null;
            final boolean secureDataMode = "setSecureData".equals(mode);
            boolean predecessorKeyInvalidatedForCommit;
            if (secureDataMode) {
                predecessorKeyInvalidatedForCommit = secureDataPredecessorInvalidatedForCommit(
                    before,
                    server,
                    credentialKeyGenerated,
                    stagedCredentialKeyRotation,
                    false
                );
            } else {
                boolean keyReplaced = LegacyItemCleanup.replacesEarlierCiphertext(before, server, credentialKeyGenerated);
                predecessorKeyInvalidatedForCommit = predecessorKeyInvalidatedForCommit(keyReplaced, stagedCredentialKeyRotation);
            }
            if (predecessorKeyInvalidatedForCommit) {
                credentialCiphertextInstalledInPreferences = true;
            }
            final String serverForCleanup = server;
            final boolean[] keyCleanupIncomplete = { false };
            final String[] keyCleanupDetail = { null };
            LegacyItemCleanup.commitProtectedMigrationWithPlainRemoval(
                prefs,
                editor,
                before,
                predecessorKeyInvalidatedForCommit,
                (prefsArg, plainEditor) -> {
                    if (secureDataMode) {
                        LegacyItemCleanup.removeData(prefsArg, plainEditor, server);
                    } else {
                        LegacyItemCleanup.removeCredentials(prefsArg, plainEditor, server);
                    }
                    if (recordCredentialKeyMetadata && shouldPersistSymmetricFormatMarker(mode, authValidityDuration, prefsArg, server)) {
                        plainEditor.putInt(AsymmetricSecureDataHelper.secureFormatKey(server), AsymmetricSecureDataHelper.FORMAT_SYMMETRIC);
                    }
                },
                server,
                () -> {
                    credentialEncryptPersisted = true;
                    try {
                        finishCredentialKeyRotationAfterSuccessfulEncrypt(serverForCleanup);
                    } catch (Exception e) {
                        keyCleanupIncomplete[0] = true;
                        keyCleanupDetail[0] = e.getMessage();
                    }
                }
            );

            credentialCiphertextInstalledInPreferences = false;
            credentialKeyRegenerationPrepared = false;
            credentialKeyRegeneratedForEncrypt = false;
            credentialRegenerationBackup = null;
            if (keyCleanupIncomplete[0]) {
                finishActivity("success", null, "Saved credentials but key cleanup was incomplete: " + keyCleanupDetail[0]);
            } else {
                finishActivity();
            }
        } catch (Exception e) {
            restoreCredentialKeyAfterFailedRegeneration(getIntent().getStringExtra("server"));
            finishActivity("error", 0, "Failed to encrypt credentials: " + e.getMessage());
        }
    }

    private void decryptAndReturnCredentials(Cipher cipher) {
        try {
            String server = getIntent().getStringExtra("server");

            SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
            String encryptedData = ProtectedCredentialPreferences.readCiphertext(prefs, server);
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
    private boolean credentialKeyNeedsRegenerationForEncrypt(String server, int accessControl, int authValidityDuration, KeyStore ks)
        throws GeneralSecurityException, IOException {
        String alias = resolveCredentialKeyAlias(ks, server);
        if (!ks.containsAlias(alias)) {
            return false;
        }
        return CredentialKeyRegeneration.needsRegenerationForExistingAlias(
            getStoredAuthValidityDuration(server),
            authValidityDuration,
            getStoredAccessControl(server),
            accessControl
        );
    }

    private boolean tryWithoutPrompt() {
        try {
            if (isSecureWriteMode()) {
                String server = getIntent().getStringExtra("server");
                int accessControl = getIntent().getIntExtra("accessControl", 2);
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                if (credentialKeyNeedsRegenerationForEncrypt(server, accessControl, authValidityDuration, ks)) {
                    return false;
                }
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
                prepareCredentialKeyRegenerationForEncrypt(server, accessControl, authValidityDuration);
                ensureCredentialKeyRegeneratedForEncrypt(server, accessControl, authValidityDuration);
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
        } catch (GeneralSecurityException | IOException e) {
            String server = getIntent().getStringExtra("server");
            restoreCredentialKeyAfterFailedRegeneration(server);
            finishActivity("error", 0, "Keystore operation failed after authentication: " + e.getMessage());
        }
    }

    private Cipher createCredentialCipherForEncrypt(String server, int accessControl, int authValidityDuration)
        throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (
            !credentialKeyRegeneratedForEncrypt && credentialKeyNeedsRegenerationForEncrypt(server, accessControl, authValidityDuration, ks)
        ) {
            throw new UserNotAuthenticatedException("Credential key must be regenerated with a biometric prompt");
        }
        SecretKey key;
        if (credentialKeyRegeneratedForEncrypt) {
            key = requireCredentialKeyAfterRegeneration(ks, server);
        } else {
            key = getOrCreateCredentialKey(server, accessControl, authValidityDuration);
        }
        Cipher cipher = Cipher.getInstance(AUTH_TRANSFORMATION);
        try {
            cipher.init(Cipher.ENCRYPT_MODE, key);
        } catch (InvalidKeyException e) {
            if (e instanceof UserNotAuthenticatedException) {
                throw e;
            }
            if (credentialKeyRegeneratedForEncrypt && credentialRegenerationStagedAlias != null) {
                throw e;
            }
            // KeyPermanentlyInvalidatedException (biometric enrollment changed) — delete and recreate.
            deleteCredentialKey(ks, server);
            key = getOrCreateCredentialKey(server, accessControl, authValidityDuration);
            cipher.init(Cipher.ENCRYPT_MODE, key);
        }
        return cipher;
    }

    private Cipher createCredentialCipherForDecrypt(String server, int authValidityDuration) throws GeneralSecurityException, IOException {
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        String encryptedData = ProtectedCredentialPreferences.readCiphertext(prefs, server);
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
            deleteCredentialKey(ks, server);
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

    private int getStoredAccessControl(String server) throws GeneralSecurityException {
        SharedPreferences prefs = getSharedPreferences(SHARED_PREFS_NAME, MODE_PRIVATE);
        return ProtectedCredentialPreferences.readMetadataInt(prefs, "secure_" + server + SECURE_ACCESS_CONTROL_SUFFIX, 0);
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

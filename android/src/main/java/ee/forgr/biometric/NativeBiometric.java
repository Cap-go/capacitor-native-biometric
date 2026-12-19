package ee.forgr.biometric;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.text.TextUtils;
import android.util.Base64;
import androidx.activity.result.ActivityResult;
import androidx.annotation.RequiresApi;
import androidx.biometric.BiometricManager;
import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.UnrecoverableEntryException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONException;

@CapacitorPlugin(name = "NativeBiometric")
public class NativeBiometric extends Plugin {

    private final String pluginVersion = "7.5.4";

    //protected final static int AUTH_CODE = 0102;

    private static final int NONE = 0;
    private static final int FINGERPRINT = 3;
    private static final int FACE_AUTHENTICATION = 4;
    private static final int IRIS_AUTHENTICATION = 5;
    private static final int MULTIPLE = 6;
    private static final int DEVICE_CREDENTIAL = 7;

    // AuthenticationStrength enum values
    private static final int AUTH_STRENGTH_NONE = 0;
    private static final int AUTH_STRENGTH_STRONG = 1;
    private static final int AUTH_STRENGTH_WEAK = 2;

    private KeyStore keyStore;
    private static final String ANDROID_KEY_STORE = "AndroidKeyStore";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String RSA_MODE = "RSA/ECB/PKCS1Padding";
    private static final String AES_MODE = "AES/ECB/PKCS7Padding";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BYTES = 16;
    private static final int MIN_NEW_FORMAT_LENGTH = GCM_IV_LENGTH + GCM_TAG_LENGTH_BYTES;
    private static final String ENCRYPTED_KEY = "NativeBiometricKey";
    private static final String NATIVE_BIOMETRIC_SHARED_PREFERENCES = "NativeBiometricSharedPreferences";
    private static final String DATA_KEY_PREFIX = "data_";
    private static final String DATA_KEYSTORE_PREFIX = "NativeBiometricData_";

    private SharedPreferences encryptedSharedPreferences;

    /**
     * Last value passed to {@code isAvailable()}, reused so the {@code biometryChange} event
     * reports the same biometry type the app asked for.
     */
    private boolean preferMultipleBiometryType = false;

    @Override
    protected void handleOnResume() {
        super.handleOnResume();
        // Notify listeners when app resumes from background
        JSObject result = checkBiometryAvailability(false, this.preferMultipleBiometryType);
        notifyListeners("biometryChange", result);
    }

    /**
     * Check biometry availability and return result as JSObject.
     * This is a helper method used by both isAvailable() and handleOnResume().
     */
    private JSObject checkBiometryAvailability(boolean useFallback, boolean preferMultipleBiometryType) {
        JSObject ret = new JSObject();

        BiometricManager biometricManager = BiometricManager.from(getContext());

        // Check for strong biometrics first
        int strongAuthenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG;
        int strongResult = biometricManager.canAuthenticate(strongAuthenticators);
        boolean hasStrongBiometric = (strongResult == BiometricManager.BIOMETRIC_SUCCESS);

        // Check for weak biometrics
        int weakAuthenticators = BiometricManager.Authenticators.BIOMETRIC_WEAK;
        int weakResult = biometricManager.canAuthenticate(weakAuthenticators);
        boolean hasWeakBiometric = (weakResult == BiometricManager.BIOMETRIC_SUCCESS);

        // Check if device has credentials (PIN/pattern/password)
        boolean deviceIsSecure = this.deviceHasCredentials();
        boolean fallbackAvailable = useFallback && deviceIsSecure;

        // Determine biometry type
        int biometryType = detectBiometryType(hasStrongBiometric || hasWeakBiometric, preferMultipleBiometryType);
        ret.put("biometryType", biometryType);

        // Device is secure if it has PIN/pattern/password
        ret.put("deviceIsSecure", deviceIsSecure);

        // Strong biometry is available only if strong biometric check passes
        ret.put("strongBiometryIsAvailable", hasStrongBiometric);

        // Determine authentication strength
        int authenticationStrength = AUTH_STRENGTH_NONE;
        boolean isAvailable = false;

        if (hasStrongBiometric) {
            authenticationStrength = AUTH_STRENGTH_STRONG;
            isAvailable = true;
        } else if (hasWeakBiometric) {
            authenticationStrength = AUTH_STRENGTH_WEAK;
            isAvailable = true;
        } else if (fallbackAvailable) {
            authenticationStrength = AUTH_STRENGTH_WEAK;
            isAvailable = true;
        }

        // Handle error codes when authentication is not available
        if (!isAvailable) {
            int biometricManagerErrorCode;
            if (strongResult != BiometricManager.BIOMETRIC_SUCCESS) {
                biometricManagerErrorCode = strongResult;
            } else if (weakResult != BiometricManager.BIOMETRIC_SUCCESS) {
                biometricManagerErrorCode = weakResult;
            } else {
                biometricManagerErrorCode = BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE;
            }
            int pluginErrorCode = convertBiometricManagerErrorToPluginError(biometricManagerErrorCode);
            ret.put("errorCode", pluginErrorCode);
        }

        ret.put("isAvailable", isAvailable);
        ret.put("authenticationStrength", authenticationStrength);
        return ret;
    }

    @PluginMethod
    public void isAvailable(PluginCall call) {
        boolean useFallback = Boolean.TRUE.equals(call.getBoolean("useFallback", false));
        this.preferMultipleBiometryType = Boolean.TRUE.equals(call.getBoolean("preferMultipleBiometryType", false));
        JSObject result = checkBiometryAvailability(useFallback, this.preferMultipleBiometryType);
        call.resolve(result);
    }

    /**
     * Detect the primary biometry type available on the device.
     * Note: Android doesn't provide a direct API to query specific biometry types,
     * so we check for hardware features. This is informational only - always use
     * isAvailable for logic decisions as hardware presence doesn't guarantee availability.
     */
    private int detectBiometryType(boolean anyBiometricEnrolled, boolean preferMultipleBiometryType) {
        PackageManager pm = getContext().getPackageManager();

        boolean hasFingerprint = pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT);
        boolean hasFace = pm.hasSystemFeature(PackageManager.FEATURE_FACE);
        boolean hasIris = pm.hasSystemFeature(PackageManager.FEATURE_IRIS);

        boolean fingerprintEnrolled = hasFingerprint && isFingerprintEnrolled();
        boolean otherBiometricEnrolled;
        if (fingerprintEnrolled) {
            otherBiometricEnrolled = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && isWeakBiometricEnrolledBesidesFingerprint();
        } else {
            // BiometricManager reports that some biometric is enrolled, but not which one. With no
            // fingerprint enrolled on a device advertising a face or iris sensor, the enrolled
            // biometric can only be the face or iris one.
            otherBiometricEnrolled = anyBiometricEnrolled && (hasFace || hasIris);
        }

        return resolveBiometryType(
            hasFingerprint,
            hasFace,
            hasIris,
            fingerprintEnrolled,
            otherBiometricEnrolled,
            this.deviceHasCredentials(),
            preferMultipleBiometryType
        );
    }

    /**
     * Whether a Class 2 (Weak) biometric — in practice face unlock — is enrolled next to the
     * fingerprint. Android exposes no per-modality enrollment API, but since API 31 the labels
     * {@code BiometricManager.getStrings()} produces are built from the sensors that are actually
     * enrolled and strong enough for the requested class: one enrolled modality yields its own
     * label, several yield a generic one.
     * <p>
     * Asking for both classes therefore answers the question without parsing anything: an enrolled
     * fingerprint is Class 3, so the Class 3 and Class 2 labels can only differ when a weaker
     * modality is enrolled on top of it. Comparing the two labels to each other rather than to a
     * hardcoded string keeps this locale-independent.
     * <p>
     * The label is documented as free to name the user's preferred modality when several qualify,
     * which AOSP does not do but a vendor build may. That can only hide a second modality, never
     * invent one, so the failure mode is reporting FINGERPRINT as before rather than a wrong
     * MULTIPLE, and {@code preferMultipleBiometryType} remains the way out.
     * <p>
     * Only meaningful when a fingerprint is enrolled; the caller guarantees that.
     */
    @RequiresApi(Build.VERSION_CODES.S)
    private boolean isWeakBiometricEnrolledBesidesFingerprint() {
        try {
            android.hardware.biometrics.BiometricManager manager = getContext().getSystemService(
                android.hardware.biometrics.BiometricManager.class
            );
            if (manager == null) {
                return false;
            }
            CharSequence strongLabel = manager
                .getStrings(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .getButtonLabel();
            CharSequence weakLabel = manager
                .getStrings(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK)
                .getButtonLabel();
            return strongLabel != null && weakLabel != null && !TextUtils.equals(strongLabel, weakLabel);
        } catch (Exception ignored) {
            return false;
        }
    }

    /**
     * Maps hardware features plus the enrollment state we can observe to a biometry type.
     * <p>
     * Advertised hardware is not enrollment: many devices report {@code FEATURE_FACE} even when the
     * user never enrolled a face, so counting hardware alone reported MULTIPLE to fingerprint-only
     * users (issue #49), while returning FINGERPRINT for every fingerprint hid the second modality
     * from users who enrolled both (issue #110). Deciding on enrolled modalities settles both: one
     * enrolled modality reports itself, two report MULTIPLE.
     * <p>
     * {@code otherBiometricEnrolled} is best-effort. Where it cannot be established — Android 11 and
     * older, or a Class 3 face sensor, which is indistinguishable from a lone fingerprint — the
     * device falls back to the #49 reading, and {@code preferMultipleBiometryType} lets an app that
     * covers several biometrics ask for MULTIPLE instead.
     */
    static int resolveBiometryType(
        boolean hasFingerprint,
        boolean hasFace,
        boolean hasIris,
        boolean fingerprintEnrolled,
        boolean otherBiometricEnrolled,
        boolean deviceHasCredentials,
        boolean preferMultipleBiometryType
    ) {
        // Fingerprint plus a face or iris enrolled next to it.
        if (fingerprintEnrolled && otherBiometricEnrolled) {
            return MULTIPLE;
        }

        // Only the face or iris sensor is enrolled, whatever else the device advertises. A device
        // advertising both cannot tell us which of the two it is, so it stays MULTIPLE.
        if (otherBiometricEnrolled && !(hasFace && hasIris)) {
            if (hasFace) {
                return FACE_AUTHENTICATION;
            } else if (hasIris) {
                return IRIS_AUTHENTICATION;
            }
        }

        // Prefer FINGERPRINT when enrolled, even on devices advertising other biometric sensors,
        // unless the app asked for the undetectable case to be reported as MULTIPLE.
        if (fingerprintEnrolled && !preferMultipleBiometryType) {
            return FINGERPRINT;
        }

        int typeCount = 0;
        if (hasFingerprint) typeCount++;
        if (hasFace) typeCount++;
        if (hasIris) typeCount++;

        if (typeCount > 1) {
            return MULTIPLE; // Multiple biometry types available
        } else if (hasFingerprint) {
            return FINGERPRINT;
        } else if (hasFace) {
            return FACE_AUTHENTICATION;
        } else if (hasIris) {
            return IRIS_AUTHENTICATION;
        }

        // If no biometric sensors are available but device has credentials (PIN/pattern/password)
        // return DEVICE_CREDENTIAL type
        if (deviceHasCredentials) {
            return DEVICE_CREDENTIAL;
        }

        return NONE;
    }

    private boolean isFingerprintEnrolled() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return false;
        }
        return hasEnrolledFingerprintsReflectively(getContext());
    }

    /**
     * Fingerprint enrollment is not exposed through {@link BiometricManager} per modality. On
     * compileSdk 37+ {@code android.hardware.fingerprint.FingerprintManager} is hidden from the
     * public SDK, so access it reflectively when the class is still present at runtime.
     */
    static boolean hasEnrolledFingerprintsReflectively(Context context) {
        if (context == null) {
            return false;
        }
        try {
            Class<?> fingerprintManagerClass = Class.forName("android.hardware.fingerprint.FingerprintManager");
            Object fingerprintManager = context.getSystemService(fingerprintManagerClass);
            if (fingerprintManager == null) {
                return false;
            }
            Object enrolled = fingerprintManagerClass.getMethod("hasEnrolledFingerprints").invoke(fingerprintManager);
            return Boolean.TRUE.equals(enrolled);
        } catch (ReflectiveOperationException | SecurityException | LinkageError ignored) {
            return false;
        }
    }

    @PluginMethod
    public void verifyIdentity(final PluginCall call) throws JSONException {
        Intent intent = new Intent(getContext(), AuthActivity.class);

        intent.putExtra("title", call.getString("title", "Authenticate"));

        String subtitle = call.getString("subtitle");
        if (subtitle != null) {
            intent.putExtra("subtitle", subtitle);
        }

        String description = call.getString("description");
        if (description != null) {
            intent.putExtra("description", description);
        }

        String negativeButtonText = call.getString("negativeButtonText");
        if (negativeButtonText != null) {
            intent.putExtra("negativeButtonText", negativeButtonText);
        }

        MaxAttemptsIntentExtra.putFromPluginCall(call, intent);

        // Pass allowed biometry types
        JSArray allowedTypes = call.getArray("allowedBiometryTypes");
        if (allowedTypes != null) {
            int[] types = new int[allowedTypes.length()];
            for (int i = 0; i < allowedTypes.length(); i++) {
                types[i] = (int) allowedTypes.toList().get(i);
            }
            intent.putExtra("allowedBiometryTypes", types);
        }

        // Note: useFallback parameter is ignored on Android (iOS-only feature)
        // Android's BiometricPrompt doesn't support fallback to device credentials when a negative button is present.
        // The API constraint: setNegativeButtonText() and DEVICE_CREDENTIAL authenticator are mutually exclusive.
        // Since we need the negative button for user cancellation, fallback cannot be supported on Android.

        startActivityForResult(call, intent, "verifyResult");
    }

    @PluginMethod
    public void setCredentials(final PluginCall call) {
        String username = call.getString("username", null);
        String password = call.getString("password", null);
        String KEY_ALIAS = call.getString("server", null);
        Integer accessControl = call.getInt("accessControl", 0);
        Integer authValidityDuration = call.getInt("authValidityDuration", 0);

        if (username == null || password == null || KEY_ALIAS == null) {
            call.reject("Missing properties");
            return;
        }

        if (accessControl != null && accessControl > 0) {
            Intent intent = new Intent(getContext(), AuthActivity.class);
            intent.putExtra("mode", "setSecureCredentials");
            intent.putExtra("server", KEY_ALIAS);
            intent.putExtra("username", username);
            intent.putExtra("password", password);
            intent.putExtra("accessControl", accessControl);
            intent.putExtra("authValidityDuration", authValidityDuration != null ? authValidityDuration : 0);

            String title = call.getString("title", "Protect Credentials");
            if (title == null || title.trim().isEmpty()) {
                title = "Protect Credentials";
            }
            intent.putExtra("title", title);

            String negativeButtonText = call.getString("negativeButtonText", "Cancel");
            if (negativeButtonText == null || negativeButtonText.trim().isEmpty()) {
                negativeButtonText = "Cancel";
            }
            intent.putExtra("negativeButtonText", negativeButtonText);
            MaxAttemptsIntentExtra.putFromPluginCall(call, intent);

            startActivityForResult(call, intent, "setSecureCredentialsResult");
        } else {
            try {
                SharedPreferences prefs = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
                final String serverAlias = KEY_ALIAS;
                LegacyItemCleanup.commitPlainWriteReplacingProtected(
                    getContext(),
                    prefs,
                    serverAlias,
                    LegacyItemCleanup.OWNER_CREDENTIALS,
                    (ignoredPrefs, editor) -> {
                        String encryptedUsername = encryptString(username, KEY_ALIAS);
                        String encryptedPassword = encryptString(password, KEY_ALIAS);
                        editor.putString(serverAlias + "-username", encryptedUsername);
                        LegacyItemCleanup.invalidateDisplacedOwner(editor, serverAlias + "-username");
                        editor.putString(serverAlias + "-password", encryptedPassword);
                        LegacyItemCleanup.invalidateDisplacedOwner(editor, serverAlias + "-password");
                    }
                );
                call.resolve();
            } catch (GeneralSecurityException | IOException e) {
                call.reject("Failed to save credentials", e);
            }
        }
    }

    @PluginMethod
    public void getSecureCredentials(final PluginCall call) {
        String server = call.getString("server", null);
        if (server == null) {
            call.reject("No server name was provided");
            return;
        }

        SharedPreferences sharedPreferences = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
        String encryptedData = LegacyItemCleanup.readSecurePayloadStringOrNull(sharedPreferences, server);
        if (encryptedData == null) {
            call.reject("No protected credentials found", "21");
            return;
        }

        Intent intent = new Intent(getContext(), AuthActivity.class);
        intent.putExtra("mode", "getSecureCredentials");
        intent.putExtra("server", server);
        intent.putExtra("title", call.getString("title", "Authenticate"));

        String subtitle = call.getString("subtitle");
        if (subtitle != null) intent.putExtra("subtitle", subtitle);
        String description = call.getString("description");
        if (description != null) intent.putExtra("description", description);
        String negativeText = call.getString("negativeButtonText");
        if (negativeText != null) intent.putExtra("negativeButtonText", negativeText);
        MaxAttemptsIntentExtra.putFromPluginCall(call, intent);

        startActivityForResult(call, intent, "getSecureCredentialsResult");
    }

    @PluginMethod
    public void getCredentials(final PluginCall call) {
        String KEY_ALIAS = call.getString("server", null);

        SharedPreferences sharedPreferences = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
        if (KEY_ALIAS != null && LegacyItemCleanup.dropCredentialsIfProtected(sharedPreferences, KEY_ALIAS)) {
            call.reject("No credentials found");
            return;
        }
        String username = sharedPreferences.getString(KEY_ALIAS + "-username", null);
        String password = sharedPreferences.getString(KEY_ALIAS + "-password", null);
        if (KEY_ALIAS != null) {
            if (username != null && password != null) {
                try {
                    JSObject jsObject = new JSObject();
                    jsObject.put("username", decryptString(username, KEY_ALIAS));
                    jsObject.put("password", decryptString(password, KEY_ALIAS));
                    call.resolve(jsObject);
                } catch (GeneralSecurityException | IOException e) {
                    // Can get here if not authenticated.
                    String errorMessage = "Failed to get credentials";
                    call.reject(errorMessage);
                }
            } else {
                call.reject("No credentials found");
            }
        } else {
            call.reject("No server name was provided");
        }
    }

    @ActivityCallback
    private void verifyResult(PluginCall call, ActivityResult result) {
        if (result.getResultCode() == Activity.RESULT_OK) {
            Intent data = result.getData();
            if (data != null && data.hasExtra("result")) {
                switch (Objects.requireNonNull(data.getStringExtra("result"))) {
                    case "success":
                        call.resolve();
                        break;
                    case "failed":
                    case "error":
                        call.reject(data.getStringExtra("errorDetails"), data.getStringExtra("errorCode"));
                        break;
                    default:
                        // Should not get to here unless AuthActivity starts returning different Activity Results.
                        call.reject("Something went wrong.");
                        break;
                }
            }
        } else {
            call.reject("Something went wrong.");
        }
    }

    @ActivityCallback
    private void setSecureCredentialsResult(PluginCall call, ActivityResult result) {
        if (result.getResultCode() == Activity.RESULT_OK) {
            Intent data = result.getData();
            if (data != null && "success".equals(data.getStringExtra("result"))) {
                call.resolve();
            } else {
                String errorCode = data != null ? data.getStringExtra("errorCode") : "0";
                String errorDetails = data != null ? data.getStringExtra("errorDetails") : "Failed to store credentials";
                call.reject(errorDetails, errorCode);
            }
        } else {
            call.reject("Failed to store credentials");
        }
    }

    @ActivityCallback
    private void getSecureCredentialsResult(PluginCall call, ActivityResult result) {
        if (result.getResultCode() == Activity.RESULT_OK) {
            Intent data = result.getData();
            if (data != null && "success".equals(data.getStringExtra("result"))) {
                JSObject jsObject = new JSObject();
                jsObject.put("username", data.getStringExtra("username"));
                jsObject.put("password", data.getStringExtra("password"));
                call.resolve(jsObject);
            } else {
                String errorCode = data != null ? data.getStringExtra("errorCode") : "0";
                String errorDetails = data != null ? data.getStringExtra("errorDetails") : "Authentication failed";
                call.reject(errorDetails, errorCode);
            }
        } else {
            call.reject("Authentication failed");
        }
    }

    @PluginMethod
    public void deleteCredentials(final PluginCall call) {
        String KEY_ALIAS = call.getString("server", null);

        if (KEY_ALIAS != null) {
            try {
                SharedPreferences prefs = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
                java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
                java.util.Set<String> keystoreAliasesToDelete = CredentialKeyRegeneration.aliasesAssociatedWithProtectedServerFromSnapshot(
                    before,
                    KEY_ALIAS
                );
                LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
                editor.remove(KEY_ALIAS + "-username");
                editor.remove(KEY_ALIAS + "-password");
                editor.remove("secure_" + KEY_ALIAS);
                editor.remove("secure_" + KEY_ALIAS + "_validity");
                editor.remove("secure_" + KEY_ALIAS + "_auth_scheme");
                editor.remove("secure_" + KEY_ALIAS + "_access_control");
                LegacyItemCleanup.removeOwner(editor, KEY_ALIAS);
                LegacyItemCleanup.commitOrRestore(prefs, editor, before);

                if (!LegacyItemCleanup.isProtectedWritePending(KEY_ALIAS)) {
                    try {
                        deleteCapturedCredentialKeystoreAliases(getKeyStore(), prefs, KEY_ALIAS, keystoreAliasesToDelete);
                        deletePlainCredentialKeystoreAliasIfUnused(prefs, KEY_ALIAS);
                    } catch (GeneralSecurityException e) {
                        call.reject("Preferences were removed but the Keystore key could not be deleted");
                        return;
                    }
                }

                call.resolve();
            } catch (IOException e) {
                call.reject("Failed to delete", e);
            }
        } else {
            call.reject("No server name was provided");
        }
    }

    @PluginMethod
    public void isCredentialsSaved(final PluginCall call) {
        String KEY_ALIAS = call.getString("server", null);

        if (KEY_ALIAS != null) {
            SharedPreferences sharedPreferences = getContext().getSharedPreferences(
                NATIVE_BIOMETRIC_SHARED_PREFERENCES,
                Context.MODE_PRIVATE
            );
            String username = sharedPreferences.getString(KEY_ALIAS + "-username", null);
            String password = sharedPreferences.getString(KEY_ALIAS + "-password", null);

            boolean hasUnprotected = username != null && password != null;
            boolean hasProtected = LegacyItemCleanup.readSecurePayloadStringOrNull(sharedPreferences, KEY_ALIAS) != null;

            JSObject ret = new JSObject();
            ret.put("isSaved", hasUnprotected || hasProtected);
            call.resolve(ret);
        } else {
            call.reject("No server name was provided");
        }
    }

    private String dataStorageKey(String key) {
        return DATA_KEY_PREFIX + key;
    }

    private String dataKeyAlias(String key) {
        return DATA_KEYSTORE_PREFIX + key;
    }

    @PluginMethod
    public void setData(final PluginCall call) {
        String key = call.getString("key", null);
        String value = call.getString("value", null);
        Integer accessControl = call.getInt("accessControl", 0);
        Integer authValidityDuration = call.getInt("authValidityDuration", 0);

        if (key == null || value == null) {
            call.reject("Missing properties");
            return;
        }

        String storageKey = dataStorageKey(key);

        if (accessControl != null && accessControl > 0) {
            int validity = authValidityDuration != null ? authValidityDuration : 0;
            if (validity > 0) {
                Intent intent = new Intent(getContext(), AuthActivity.class);
                intent.putExtra("mode", "setSecureData");
                intent.putExtra("server", storageKey);
                intent.putExtra("value", value);
                intent.putExtra("accessControl", accessControl);
                intent.putExtra("authValidityDuration", validity);

                String title = call.getString("title", "Protect Data");
                if (title == null || title.trim().isEmpty()) {
                    title = "Protect Data";
                }
                intent.putExtra("title", title);

                String negativeButtonText = call.getString("negativeButtonText", "Cancel");
                if (negativeButtonText == null || negativeButtonText.trim().isEmpty()) {
                    negativeButtonText = "Cancel";
                }
                intent.putExtra("negativeButtonText", negativeButtonText);
                MaxAttemptsIntentExtra.putFromPluginCall(call, intent);

                startActivityForResult(call, intent, "setSecureDataResult");
            } else {
                AsymmetricSecureDataHelper.EncryptResult encrypted = null;
                try {
                    SharedPreferences prefs = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
                    synchronized (LegacyItemCleanup.writeMonitor(prefs)) {
                        AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithOccupiedPayloadSlot(prefs, storageKey);
                        AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithCredentialFormatSlot(prefs, storageKey);
                        java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
                        encrypted = AsymmetricSecureDataHelper.encryptAndEncode(
                            getContext(),
                            storageKey,
                            value.getBytes(StandardCharsets.UTF_8),
                            accessControl
                        );
                        String encoded = encrypted.encoded;
                        boolean keyReplaced = LegacyItemCleanup.asymmetricWriteInvalidatesPredecessor(
                            before,
                            storageKey,
                            encrypted.keyReplaced
                        );
                        LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
                        editor.putString("secure_" + storageKey, encoded);
                        LegacyItemCleanup.markOwner(editor, storageKey, LegacyItemCleanup.OWNER_DATA);
                        AsymmetricSecureDataHelper.refuseStorageKeyCollidingWithCredentialFormatSlot(prefs, storageKey);
                        editor.putInt(AsymmetricSecureDataHelper.secureFormatKey(storageKey), AsymmetricSecureDataHelper.FORMAT_ASYMMETRIC);
                        editor.putInt("secure_" + storageKey + "_access_control", accessControl);
                        editor.putInt("secure_" + storageKey + "_validity", 0);
                        // Success is reported, and the old Keystore key deleted, only once the write is on disk.
                        LegacyItemCleanup.commitProtectedMigrationWithPlainRemoval(
                            prefs,
                            editor,
                            before,
                            keyReplaced,
                            (prefsArg, plainEditor) -> LegacyItemCleanup.removeData(prefsArg, plainEditor, storageKey),
                            storageKey
                        );
                        AsymmetricSecureDataHelper.finishPendingAsymmetricRotation(getContext(), storageKey, encrypted);
                        encrypted = null;
                        if (
                            !LegacyItemCleanup.isAliasUsedByPlainCredentials(
                                prefs,
                                AsymmetricSecureDataHelper.symmetricLegacyAlias(storageKey)
                            )
                        ) {
                            AsymmetricSecureDataHelper.deleteSymmetricLegacyKey(getContext(), storageKey);
                        }
                    }
                    call.resolve();
                } catch (GeneralSecurityException | IOException e) {
                    AsymmetricSecureDataHelper.abortPendingAsymmetricRotation(getContext(), storageKey, encrypted);
                    call.reject("Failed to save data", e);
                }
            }
        } else {
            try {
                SharedPreferences prefs = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
                final String plainStorageKey = storageKey;
                final String dataAlias = dataKeyAlias(key);
                LegacyItemCleanup.commitPlainWriteReplacingProtected(
                    getContext(),
                    prefs,
                    plainStorageKey,
                    LegacyItemCleanup.OWNER_DATA,
                    (ignoredPrefs, editor) -> editor.putString(plainStorageKey, encryptString(value, dataAlias))
                );
                call.resolve();
            } catch (GeneralSecurityException | IOException e) {
                call.reject("Failed to save data", e);
            }
        }
    }

    @PluginMethod
    public void getData(final PluginCall call) {
        String key = call.getString("key", null);
        if (key == null) {
            call.reject("No key was provided");
            return;
        }

        String storageKey = dataStorageKey(key);
        SharedPreferences sharedPreferences = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
        if (LegacyItemCleanup.dropDataIfProtected(sharedPreferences, storageKey)) {
            call.reject("No data found");
            return;
        }
        String encryptedValue = sharedPreferences.getString(storageKey, null);

        if (encryptedValue == null) {
            call.reject("No data found");
            return;
        }

        try {
            JSObject jsObject = new JSObject();
            jsObject.put("value", decryptString(encryptedValue, dataKeyAlias(key)));
            call.resolve(jsObject);
        } catch (GeneralSecurityException | IOException e) {
            call.reject("Failed to get data");
        }
    }

    @PluginMethod
    public void getSecureData(final PluginCall call) {
        String key = call.getString("key", null);
        if (key == null) {
            call.reject("No key was provided");
            return;
        }

        String storageKey = dataStorageKey(key);
        SharedPreferences sharedPreferences = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
        String encryptedData = LegacyItemCleanup.readSecurePayloadStringOrNull(sharedPreferences, storageKey);
        if (encryptedData == null) {
            call.reject("No protected data found", "21");
            return;
        }

        Intent intent = new Intent(getContext(), AuthActivity.class);
        intent.putExtra("mode", "getSecureData");
        intent.putExtra("server", storageKey);
        intent.putExtra("title", call.getString("title", "Authenticate"));

        String subtitle = call.getString("subtitle");
        if (subtitle != null) intent.putExtra("subtitle", subtitle);
        String description = call.getString("description");
        if (description != null) intent.putExtra("description", description);
        String negativeText = call.getString("negativeButtonText");
        if (negativeText != null) intent.putExtra("negativeButtonText", negativeText);
        MaxAttemptsIntentExtra.putFromPluginCall(call, intent);

        startActivityForResult(call, intent, "getSecureDataResult");
    }

    @PluginMethod
    public void deleteData(final PluginCall call) {
        String key = call.getString("key", null);
        if (key == null) {
            call.reject("No key was provided");
            return;
        }

        String storageKey = dataStorageKey(key);
        String keyAlias = dataKeyAlias(key);

        try {
            SharedPreferences prefs = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
            java.util.Map<String, ?> before = LegacyItemCleanup.snapshot(prefs);
            java.util.Set<String> keystoreAliasesToDelete = AsymmetricSecureDataHelper.aliasesAssociatedWithProtectedDataFromSnapshot(
                before,
                storageKey
            );
            LegacyItemCleanup.TrackingEditor editor = LegacyItemCleanup.trackEdit(prefs);
            editor.remove(storageKey);
            editor.remove("secure_" + storageKey);
            editor.remove("secure_" + storageKey + "_validity");
            editor.remove("secure_" + storageKey + "_auth_scheme");
            editor.remove("secure_" + storageKey + "_access_control");
            LegacyItemCleanup.removeOwner(editor, storageKey);
            editor.remove(AsymmetricSecureDataHelper.secureFormatKey(storageKey));
            LegacyItemCleanup.commitOrRestore(prefs, editor, before);

            if (!LegacyItemCleanup.isProtectedWritePending(storageKey)) {
                try {
                    deleteCapturedDataKeystoreAliases(getKeyStore(), prefs, storageKey, keystoreAliasesToDelete);
                    deletePlainDataKeystoreAliasIfUnused(getKeyStore(), prefs, key);
                } catch (GeneralSecurityException e) {
                    call.reject("Preferences were removed but the Keystore key could not be deleted");
                    return;
                }
            }

            call.resolve();
        } catch (IOException e) {
            call.reject("Failed to delete data", e);
        }
    }

    @PluginMethod
    public void isDataSaved(final PluginCall call) {
        String key = call.getString("key", null);
        if (key == null) {
            call.reject("No key was provided");
            return;
        }

        String storageKey = dataStorageKey(key);
        SharedPreferences sharedPreferences = getContext().getSharedPreferences(NATIVE_BIOMETRIC_SHARED_PREFERENCES, Context.MODE_PRIVATE);
        boolean hasUnprotected = sharedPreferences.getString(storageKey, null) != null;
        boolean hasProtected = LegacyItemCleanup.readSecurePayloadStringOrNull(sharedPreferences, storageKey) != null;

        JSObject ret = new JSObject();
        ret.put("isSaved", hasUnprotected || hasProtected);
        call.resolve(ret);
    }

    @ActivityCallback
    private void setSecureDataResult(PluginCall call, ActivityResult result) {
        if (result.getResultCode() == Activity.RESULT_OK) {
            Intent data = result.getData();
            if (data != null && "success".equals(data.getStringExtra("result"))) {
                call.resolve();
            } else {
                String errorCode = data != null ? data.getStringExtra("errorCode") : "0";
                String errorDetails = data != null ? data.getStringExtra("errorDetails") : "Failed to store data";
                call.reject(errorDetails, errorCode);
            }
        } else {
            call.reject("Failed to store data");
        }
    }

    @ActivityCallback
    private void getSecureDataResult(PluginCall call, ActivityResult result) {
        if (result.getResultCode() == Activity.RESULT_OK) {
            Intent data = result.getData();
            if (data != null && "success".equals(data.getStringExtra("result"))) {
                JSObject jsObject = new JSObject();
                jsObject.put("value", data.getStringExtra("value"));
                call.resolve(jsObject);
            } else {
                String errorCode = data != null ? data.getStringExtra("errorCode") : "0";
                String errorDetails = data != null ? data.getStringExtra("errorDetails") : "Authentication failed";
                call.reject(errorDetails, errorCode);
            }
        } else {
            call.reject("Authentication failed");
        }
    }

    private String encryptString(String stringToEncrypt, String KEY_ALIAS) throws GeneralSecurityException, IOException {
        Cipher cipher;
        cipher = Cipher.getInstance(TRANSFORMATION);

        // Let the system generate the IV to comply with hardware-backed keystore requirements
        // Modern Android devices with StrongBox/TEE enforce RandomizedEncryption and reject caller-provided IVs
        cipher.init(Cipher.ENCRYPT_MODE, getKey(KEY_ALIAS));
        byte[] iv = cipher.getIV(); // Retrieve the system-generated IV
        if (iv == null || iv.length != GCM_IV_LENGTH) {
            throw new GeneralSecurityException(
                "Failed to generate valid IV: expected " + GCM_IV_LENGTH + " bytes, got " + (iv == null ? "null" : iv.length + " bytes")
            );
        }
        byte[] encryptedBytes = cipher.doFinal(stringToEncrypt.getBytes(StandardCharsets.UTF_8));

        // Prepend IV to the encrypted data
        byte[] combined = new byte[iv.length + encryptedBytes.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encryptedBytes, 0, combined, iv.length, encryptedBytes.length);

        return Base64.encodeToString(combined, Base64.DEFAULT);
    }

    private String decryptString(String stringToDecrypt, String KEY_ALIAS) throws GeneralSecurityException, IOException {
        byte[] combined = Base64.decode(stringToDecrypt, Base64.DEFAULT);

        // Resolve the key once, outside format detection: a keystore failure is a
        // real error and must not be mistaken for a format mismatch.
        Key key = getKey(KEY_ALIAS);

        GeneralSecurityException newFormatFailure = null;

        // New format is IV + ciphertext + 16-byte GCM tag, so anything shorter than
        // MIN_NEW_FORMAT_LENGTH cannot be new format and must be tried as legacy only.
        // Feeding a short legacy blob into the new-format path leaves fewer than 16
        // bytes after stripping the IV, which Keystore rejects as malformed input.
        if (combined.length >= MIN_NEW_FORMAT_LENGTH) {
            try {
                // Extract IV from the beginning of the data
                byte[] iv = new byte[GCM_IV_LENGTH];
                byte[] encryptedData = new byte[combined.length - GCM_IV_LENGTH];
                System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH);
                System.arraycopy(combined, GCM_IV_LENGTH, encryptedData, 0, encryptedData.length);

                Cipher cipher = Cipher.getInstance(TRANSFORMATION);
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
                byte[] decryptedData = cipher.doFinal(encryptedData);
                return new String(decryptedData, StandardCharsets.UTF_8);
            } catch (GeneralSecurityException e) {
                // A failure here usually just means the blob is legacy format. Keystore
                // implementations disagree on which exception a malformed GCM input maps
                // to (BadPadding on some devices, IllegalBlockSize on others), so the
                // exception type must not gate the legacy fallback.
                newFormatFailure = e;
            }
        }

        // Fallback to legacy format (FIXED_IV - all zeros)
        // This branch handles credentials encrypted with the old vulnerable method
        try {
            byte[] LEGACY_FIXED_IV = new byte[12]; // All zeros by default
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, LEGACY_FIXED_IV));
            byte[] decryptedData = cipher.doFinal(combined);
            return new String(decryptedData, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            if (newFormatFailure != null) {
                e.addSuppressed(newFormatFailure);
            }
            throw e;
        }
    }

    @SuppressLint("NewAPI") // API level is already checked
    private Key generateKey(String KEY_ALIAS) throws GeneralSecurityException, IOException {
        Key key;
        try {
            key = generateKey(KEY_ALIAS, true);
        } catch (StrongBoxUnavailableException e) {
            // Retry without StrongBox if it's unavailable
            key = generateKey(KEY_ALIAS, false);
        } catch (ProviderException e) {
            // ProviderException can be thrown for various device-specific keystore issues
            // Retry without StrongBox as a fallback
            try {
                key = generateKey(KEY_ALIAS, false);
            } catch (StrongBoxUnavailableException ex) {
                // This shouldn't happen when isStrongBoxBacked=false, but handle it anyway
                throw new GeneralSecurityException("Failed to generate key without StrongBox", ex);
            } catch (ProviderException ex) {
                // If it still fails without StrongBox, wrap and rethrow
                throw new GeneralSecurityException("Keystore key generation failed", ex);
            }
        }
        return key;
    }

    private Key generateKey(String KEY_ALIAS, boolean isStrongBoxBacked)
        throws GeneralSecurityException, IOException, StrongBoxUnavailableException {
        CredentialKeyRegeneration.ensureAliasAvailableForPlainCredentialWrite(KEY_ALIAS);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEY_STORE);
        KeyGenParameterSpec.Builder paramBuilder = new KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || Build.VERSION.SDK_INT > 34) {
                // Avoiding setUnlockedDeviceRequired(true) due to known issues on Android 12-14
                paramBuilder.setUnlockedDeviceRequired(true);
            }
            paramBuilder.setIsStrongBoxBacked(isStrongBoxBacked);
        }

        generator.init(paramBuilder.build());
        return generator.generateKey();
    }

    private Key getKey(String KEY_ALIAS) throws GeneralSecurityException, IOException {
        CredentialKeyRegeneration.ensureAliasAvailableForPlainCredentialWrite(KEY_ALIAS);
        KeyStore.SecretKeyEntry secretKeyEntry = (KeyStore.SecretKeyEntry) getKeyStore().getEntry(KEY_ALIAS, null);
        if (secretKeyEntry != null) {
            return secretKeyEntry.getSecretKey();
        }
        return generateKey(KEY_ALIAS);
    }

    private KeyStore getKeyStore() throws KeyStoreException, CertificateException, NoSuchAlgorithmException, IOException {
        if (keyStore == null) {
            keyStore = KeyStore.getInstance(ANDROID_KEY_STORE);
            keyStore.load(null);
        }
        return keyStore;
    }

    private void deleteCapturedCredentialKeystoreAliases(KeyStore ks, SharedPreferences prefs, String server, java.util.Set<String> aliases)
        throws GeneralSecurityException, KeyStoreException {
        java.util.ArrayList<String> failed = new java.util.ArrayList<>();
        for (String alias : aliases) {
            if (!CredentialKeyRegeneration.mayDeleteCredentialKeystoreAlias(prefs, alias, server)) {
                continue;
            }
            try {
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias);
                }
            } catch (KeyStoreException e) {
                failed.add(alias);
            }
        }
        if (!failed.isEmpty()) {
            throw new GeneralSecurityException("Failed to delete credential keystore aliases: " + failed);
        }
    }

    /** Package-visible for unit tests. */
    static boolean mayDeletePlainDataKeystoreAlias(SharedPreferences prefs, String userKey) {
        if (userKey == null) {
            return false;
        }
        String storageKey = DATA_KEY_PREFIX + userKey;
        if (prefs.contains(storageKey)) {
            return false;
        }
        String alias = DATA_KEYSTORE_PREFIX + userKey;
        return !LegacyItemCleanup.isAliasUsedByPlainCredentials(prefs, alias);
    }

    private void deletePlainDataKeystoreAliasIfUnused(KeyStore ks, SharedPreferences prefs, String userKey)
        throws GeneralSecurityException, KeyStoreException {
        if (!mayDeletePlainDataKeystoreAlias(prefs, userKey)) {
            return;
        }
        String alias = dataKeyAlias(userKey);
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias);
        }
    }

    private void deletePlainCredentialKeystoreAliasIfUnused(SharedPreferences prefs, String server)
        throws GeneralSecurityException, IOException {
        if (!CredentialKeyRegeneration.mayDeletePlainServerNameKeystoreAlias(prefs, server)) {
            return;
        }
        KeyStore ks = getKeyStore();
        if (ks.containsAlias(server)) {
            ks.deleteEntry(server);
        }
    }

    private void deleteCapturedDataKeystoreAliases(KeyStore ks, SharedPreferences prefs, String storageKey, java.util.Set<String> aliases)
        throws GeneralSecurityException, KeyStoreException {
        java.util.ArrayList<String> failed = new java.util.ArrayList<>();
        for (String alias : aliases) {
            if (alias.equals(AsymmetricSecureDataHelper.symmetricLegacyAlias(storageKey))) {
                if (!LegacyItemCleanup.shouldDeleteKeystoreAlias(prefs, true, storageKey, alias)) {
                    continue;
                }
                try {
                    if (ks.containsAlias(alias)) {
                        ks.deleteEntry(alias);
                    }
                } catch (KeyStoreException e) {
                    failed.add(alias);
                }
                continue;
            }
            if (!AsymmetricSecureDataHelper.mayDeleteAsymmetricKeystoreAlias(prefs, alias, storageKey)) {
                continue;
            }
            try {
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias);
                }
            } catch (KeyStoreException e) {
                failed.add(alias);
            }
        }
        if (!failed.isEmpty()) {
            throw new GeneralSecurityException("Failed to delete data keystore aliases: " + failed);
        }
    }

    private boolean deleteKeystoreAliasesIfPresent(String... aliases) {
        boolean removedAll = true;
        for (String alias : aliases) {
            if (alias == null) {
                continue;
            }
            try {
                getKeyStore().deleteEntry(alias);
            } catch (KeyStoreException | CertificateException | NoSuchAlgorithmException | IOException e) {
                removedAll = false;
            }
        }
        return removedAll;
    }

    private Key getAESKey(String KEY_ALIAS)
        throws CertificateException, NoSuchPaddingException, InvalidKeyException, NoSuchAlgorithmException, KeyStoreException, NoSuchProviderException, UnrecoverableEntryException, IOException, InvalidAlgorithmParameterException {
        SharedPreferences sharedPreferences = getContext().getSharedPreferences("", Context.MODE_PRIVATE);
        String encryptedKeyB64 = sharedPreferences.getString(ENCRYPTED_KEY, null);
        if (encryptedKeyB64 == null) {
            byte[] key = new byte[16];
            SecureRandom secureRandom = new SecureRandom();
            secureRandom.nextBytes(key);
            byte[] encryptedKey = rsaEncrypt(key, KEY_ALIAS);
            encryptedKeyB64 = Base64.encodeToString(encryptedKey, Base64.DEFAULT);
            SharedPreferences.Editor edit = sharedPreferences.edit();
            edit.putString(ENCRYPTED_KEY, encryptedKeyB64);
            edit.apply();
            return new SecretKeySpec(key, "AES");
        } else {
            byte[] encryptedKey = Base64.decode(encryptedKeyB64, Base64.DEFAULT);
            byte[] key = rsaDecrypt(encryptedKey, KEY_ALIAS);
            return new SecretKeySpec(key, "AES");
        }
    }

    private KeyStore.PrivateKeyEntry getPrivateKeyEntry(String KEY_ALIAS)
        throws NoSuchProviderException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, CertificateException, KeyStoreException, IOException, UnrecoverableEntryException {
        KeyStore.PrivateKeyEntry privateKeyEntry = (KeyStore.PrivateKeyEntry) getKeyStore().getEntry(KEY_ALIAS, null);

        if (privateKeyEntry == null) {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEY_STORE);
            keyPairGenerator.initialize(
                new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1)
                    .setUserAuthenticationRequired(true)
                    // Set authentication validity duration to 0 to require authentication for every use
                    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    .build()
            );
            keyPairGenerator.generateKeyPair();
            // Get the newly generated key entry
            privateKeyEntry = (KeyStore.PrivateKeyEntry) getKeyStore().getEntry(KEY_ALIAS, null);
        }

        return privateKeyEntry;
    }

    private byte[] rsaEncrypt(byte[] secret, String KEY_ALIAS)
        throws CertificateException, NoSuchAlgorithmException, KeyStoreException, IOException, UnrecoverableEntryException, NoSuchProviderException, NoSuchPaddingException, InvalidKeyException, InvalidAlgorithmParameterException {
        KeyStore.PrivateKeyEntry privateKeyEntry = getPrivateKeyEntry(KEY_ALIAS);
        // Encrypt the text
        Cipher inputCipher = Cipher.getInstance(RSA_MODE, "AndroidOpenSSL");
        inputCipher.init(Cipher.ENCRYPT_MODE, privateKeyEntry.getCertificate().getPublicKey());

        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        CipherOutputStream cipherOutputStream = new CipherOutputStream(outputStream, inputCipher);
        cipherOutputStream.write(secret);
        cipherOutputStream.close();

        return outputStream.toByteArray();
    }

    private byte[] rsaDecrypt(byte[] encrypted, String KEY_ALIAS)
        throws UnrecoverableEntryException, NoSuchAlgorithmException, KeyStoreException, NoSuchProviderException, NoSuchPaddingException, InvalidKeyException, IOException, CertificateException, InvalidAlgorithmParameterException {
        KeyStore.PrivateKeyEntry privateKeyEntry = getPrivateKeyEntry(KEY_ALIAS);
        Cipher output = Cipher.getInstance(RSA_MODE, "AndroidOpenSSL");
        output.init(Cipher.DECRYPT_MODE, privateKeyEntry.getPrivateKey());
        CipherInputStream cipherInputStream = new CipherInputStream(new ByteArrayInputStream(encrypted), output);
        ArrayList<Byte> values = new ArrayList<>();
        int nextByte;
        while ((nextByte = cipherInputStream.read()) != -1) {
            values.add((byte) nextByte);
        }

        byte[] bytes = new byte[values.size()];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = values.get(i);
        }
        return bytes;
    }

    private boolean deviceHasCredentials() {
        KeyguardManager keyguardManager = (KeyguardManager) getActivity().getSystemService(Context.KEYGUARD_SERVICE);
        // Can only use fallback if the device has a pin/pattern/password lockscreen.
        return keyguardManager.isDeviceSecure();
    }

    /**
     * Convert BiometricManager error codes to plugin error codes
     * BiometricManager constants have different values than BiometricPrompt constants
     */
    private int convertBiometricManagerErrorToPluginError(int errorCode) {
        switch (errorCode) {
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
            case BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED:
                return 1; // BIOMETRICS_UNAVAILABLE
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                return 3; // BIOMETRICS_NOT_ENROLLED
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return 1; // BIOMETRICS_UNAVAILABLE (security update required, treat as unavailable)
            default:
                return 0; // UNKNOWN_ERROR
        }
    }

    @PluginMethod
    public void getPluginVersion(final PluginCall call) {
        try {
            final JSObject ret = new JSObject();
            ret.put("version", this.pluginVersion);
            call.resolve(ret);
        } catch (final Exception e) {
            call.reject("Could not get plugin version", e);
        }
    }
}

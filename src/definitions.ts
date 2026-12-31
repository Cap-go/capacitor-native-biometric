import type { PluginListenerHandle } from '@capacitor/core';

export enum BiometryType {
  // Android, iOS
  NONE = 0,
  // iOS
  TOUCH_ID = 1,
  // iOS
  FACE_ID = 2,
  // Android
  FINGERPRINT = 3,
  // Android
  FACE_AUTHENTICATION = 4,
  // Android
  IRIS_AUTHENTICATION = 5,
  // Android
  MULTIPLE = 6,
  // Android - Device credentials (PIN, pattern, or password)
  DEVICE_CREDENTIAL = 7,
}

export enum AuthenticationStrength {
  /**
   * No authentication available, even if PIN is available but useFallback = false
   */
  NONE = 0,
  /**
   * Strong authentication: Face ID on iOS, fingerprints on devices that consider fingerprints strong (Android).
   * Note: PIN/pattern/password is NEVER considered STRONG, even when useFallback = true.
   */
  STRONG = 1,
  /**
   * Weak authentication: Face authentication on Android devices that consider face weak,
   * or PIN/pattern/password if useFallback = true (PIN is always WEAK, never STRONG).
   */
  WEAK = 2,
}

export enum AccessControl {
  /**
   * No biometric protection. Credentials are accessible without authentication.
   * This is the default behavior for backward compatibility.
   */
  NONE = 0,
  /**
   * Biometric authentication required for credential access.
   * Credentials are invalidated if biometrics change (e.g., new fingerprint enrolled).
   * More secure but credentials are lost if user modifies their biometric enrollment.
   *
   * On Android, when `allowBiometricBindingDowngrade` is `false`, a positive
   * `authValidityDuration` is rejected with `BiometricAuthError.BIOMETRIC_BINDING_UNAVAILABLE`
   * even on devices that support enrollment invalidation. Use per-operation authentication
   * (`authValidityDuration` 0) or set `allowBiometricBindingDowngrade: true`.
   */
  BIOMETRY_CURRENT_SET = 1,
  /**
   * Biometric authentication required for credential access.
   * Credentials survive new biometric enrollment (e.g., adding a new fingerprint).
   * More lenient — recommended for most apps.
   */
  BIOMETRY_ANY = 2,
}

export interface Credentials {
  username: string;
  password: string;
}

export interface IsAvailableOptions {
  /**
   * Whether passcode or device credentials should count toward biometric availability
   * when no biometric is enrolled or available.
   *
   * - On iOS, this affects both `isAvailable()` and `verifyIdentity()`.
   * - On Android, `isAvailable()` counts the device credential when the lock screen is secure.
   *   To add a device credential to the default Android verification prompt on Android 11
   *   or newer, set the separate `useFallback` option of BiometricOptions when calling
   *   `verifyIdentity()`.
   */
  useFallback: boolean;
  /**
   * Android only. Report `BiometryType.MULTIPLE` whenever a fingerprint is enrolled and the device
   * also advertises a face or iris sensor, even when that second modality cannot be confirmed as
   * enrolled.
   *
   * You normally do not need this. On Android 12 and newer a face enrolled next to a fingerprint is
   * usually detected and reported as `BiometryType.MULTIPLE` on its own. Detection is best-effort,
   * and is not possible on Android 11 and older, for the rare Class 3 (Strong) face sensor, or on a
   * vendor build whose biometric labels name only the preferred modality. Undetected devices report
   * `BiometryType.FINGERPRINT`, because most devices advertise a face sensor the user never
   * enrolled. Set this to `true` if your UI would rather over-report `MULTIPLE` there.
   *
   * `verifyIdentity()` is unaffected and still offers every enrolled biometric the device supports;
   * this only changes the reported type. The most recent value is reused for `biometryChange`
   * events.
   *
   * @default false
   * @since 8.6.5
   */
  preferMultipleBiometryType?: boolean;
}

/**
 * Result from isAvailable() method indicating biometric authentication availability.
 */
export interface AvailableResult {
  /**
   * Whether authentication is available.
   *
   * On Android, weak-only biometrics (such as some face unlock implementations)
   * are available for `verifyIdentity()` when no `allowedBiometryTypes` filter
   * excludes them. If `useFallback` is true, PIN/pattern/password can also make
   * this value true.
   */
  isAvailable: boolean;
  /**
   * The strength of available authentication method (STRONG, WEAK, or NONE)
   */
  authenticationStrength: AuthenticationStrength;
  /**
   * The primary biometry type available on the device.
   * On Android devices with multiple biometry types, this returns MULTIPLE.
   * Use this for display purposes only - always use isAvailable for logic decisions.
   */
  biometryType: BiometryType;
  /**
   * Whether the device has a secure lock screen (PIN, pattern, or password).
   * This is independent of biometric enrollment.
   */
  deviceIsSecure: boolean;
  /**
   * Whether strong biometry (Face ID, Touch ID, or fingerprint on devices that consider it strong)
   * is specifically available, separate from weak biometry or device credentials.
   */
  strongBiometryIsAvailable: boolean;
  /**
   * Error code from BiometricAuthError enum. Only present when isAvailable is false.
   * Indicates why biometric authentication is not available.
   * @see BiometricAuthError
   */
  errorCode?: BiometricAuthError;
}

export interface BiometricOptions {
  reason?: string;
  title?: string;
  subtitle?: string;
  description?: string;
  negativeButtonText?: string;
  /**
   * Allows the device passcode as an alternative in `verifyIdentity()`.
   * On Android 11 or newer with a secure lock screen, the default fallback prompt allows
   * strong biometrics and PIN, pattern, or password. Weak biometrics are excluded from
   * this prompt. Omitting `allowedBiometryTypes`, passing an empty list, or passing only
   * iOS types uses the default prompt. A list with Android types takes priority.
   * Android hides the negative button when the prompt allows the device credential.
   * On Android, this option defaults to `false`.
   */
  useFallback?: boolean;
  /**
   * Only for iOS.
   * Set the text for the fallback button in the authentication dialog.
   * If this property is not specified, the default text is set by the system.
   */
  fallbackTitle?: string;
  /**
   * Only for Android.
   * Limit failed biometric attempts to 1–5. If omitted, Android manages retries when the prompt
   * allows a PIN, pattern, or password. Biometric-only prompts default to one attempt.
   */
  maxAttempts?: number;
  /**
   * Only for Android.
   * Specify which biometry types are allowed for authentication.
   * If the list has no Android types, the prompt allows strong and weak biometrics by default.
   * When `useFallback` enables device credentials, the default prompt allows only strong biometrics
   * alongside PIN, pattern, or password. Face unlock can be classified as weak on Android.
   * Include `BiometryType.FACE_AUTHENTICATION` in an explicit list to allow weak face unlock.
   * Use `BiometryType.DEVICE_CREDENTIAL` for PIN/pattern/password (disables the cancel button).
   * @example [BiometryType.FINGERPRINT, BiometryType.FACE_AUTHENTICATION]
   */
  allowedBiometryTypes?: BiometryType[];
}

export interface GetCredentialOptions {
  server: string;
}

export interface SetCredentialOptions {
  username: string;
  password: string;
  server: string;
  /**
   * Access control level for the stored credentials.
   * When set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY, the credentials are
   * hardware-protected and require biometric authentication to access.
   *
   * On iOS, this adds SecAccessControl to the Keychain item.
   * On Android, this creates a biometric-protected Keystore key and requires
   * BiometricPrompt authentication for both storing and retrieving credentials.
   * Reported `keySecurityLevel` may be software-backed even when protection is enabled.
   *
   * @default AccessControl.NONE
   * @since 8.4.0
   */
  accessControl?: AccessControl;
  /**
   * Only for Android. Ignored on iOS and web.
   * Only meaningful together with `accessControl` set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY.
   *
   * Number of seconds a successful biometric authentication remains valid for
   * Keystore key use. When `0` or omitted (the default), the Keystore key requires
   * a fresh authentication for every operation — each `getSecureCredentials()` call
   * shows a `BiometricPrompt` cryptographically bound to that specific read via a
   * `CryptoObject`. This is the strongest mode: it guarantees no code path can use
   * the key without a live biometric check.
   *
   * When set to a value greater than `0`, one successful biometric authentication
   * authorizes Keystore key use for that many seconds. Subsequent
   * `getSecureCredentials()` calls within the window succeed without showing a
   * prompt. This trades security for convenience: any in-app code that can reach
   * the decryption call — not just the code path that triggered the prompt — can
   * silently read the credentials for the remainder of the window.
   *
   * With `accessControl` `BIOMETRY_CURRENT_SET` and `allowBiometricBindingDowngrade` `false`,
   * Android rejects any value greater than `0` with `BIOMETRIC_BINDING_UNAVAILABLE`.
   *
   * @default 0
   * @since 8.5.0
   */
  authValidityDuration?: number;
  /**
   * Title for the biometric prompt shown while protecting credentials.
   * Only for Android.
   *
   * @default "Protect Credentials"
   * @since 8.4.14
   */
  title?: string;
  /**
   * Text for the negative/cancel button in the biometric prompt.
   * Only for Android.
   *
   * @default "Cancel"
   * @since 8.4.14
   */
  negativeButtonText?: string;
  /**
   * Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5.
   * Only for Android.
   * @default 1
   */
  maxAttempts?: number;
  /**
   * Android only. Ignored on iOS and web.
   *
   * Applies when `accessControl` is `BIOMETRY_CURRENT_SET` and either (1) Keymaster rejects
   * enrollment invalidation (`setInvalidatedByBiometricEnrollment(true)`), or (2) you use a
   * positive `authValidityDuration` (strict binding is required before the key is generated).
   *
   * When `false` (default), `setCredentials` rejects with `BiometricAuthError.BIOMETRIC_BINDING_UNAVAILABLE`.
   * When `true`, the plugin generates a key without enrollment invalidation (legacy behavior).
   *
   * @default false
   * @since 8.10.0
   */
  allowBiometricBindingDowngrade?: boolean;
}

export enum KeySecurityLevel {
  /**
   * Android: software-backed Keystore key. The web implementation keeps values in memory and does
   * not return a `keySecurityLevel`.
   */
  SOFTWARE = 0,
  /**
   * Android: TEE or other trusted execution environment (`KeyInfo.isInsideSecureHardware()` /
   * `KeyInfo.SECURITY_LEVEL_TRUSTED_ENVIRONMENT`).
   */
  TRUSTED_ENVIRONMENT = 1,
  /**
   * Android: StrongBox secure element.
   */
  STRONG_BOX = 2,
  /**
   * Security level could not be determined.
   */
  UNKNOWN = 3,
  /**
   * iOS: protected Keychain item. The plugin does not expose Secure Enclave vs software backing
   * for biometric-protected generic-password entries.
   */
  KEYCHAIN = 4,
}

export interface SetCredentialsResult {
  /**
   * Present on Android and iOS when `accessControl` is `BIOMETRY_CURRENT_SET` or `BIOMETRY_ANY`.
   */
  keySecurityLevel?: KeySecurityLevel;
}

export interface GetSecureCredentialsOptions {
  server: string;
  /**
   * Explanation text shown as the subtitle of the Touch ID prompt. Face ID does not display it.
   * Only for iOS.
   */
  reason?: string;
  /**
   * Title for the biometric prompt.
   * Only for Android.
   */
  title?: string;
  /**
   * Subtitle for the biometric prompt.
   * Only for Android.
   */
  subtitle?: string;
  /**
   * Description for the biometric prompt.
   * Only for Android.
   */
  description?: string;
  /**
   * Text for the negative/cancel button.
   * Only for Android.
   */
  negativeButtonText?: string;
  /**
   * Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5.
   * Only for Android.
   * @default 1
   */
  maxAttempts?: number;
}

export interface DeleteCredentialOptions {
  server: string;
}

export interface IsCredentialsSavedOptions {
  server: string;
}

export interface IsCredentialsSavedResult {
  isSaved: boolean;
}
export interface SetDataOptions {
  /**
   * Unique identifier for the stored value.
   * Use a stable app-specific namespace (e.g. `pin`, `session.token`).
   */
  key: string;
  /**
   * Arbitrary string payload. Serialize objects with `JSON.stringify()` before storing.
   *
   * Platform limits apply: Android Keystore-backed encryption works best with payloads
   * under ~8 KB; iOS Keychain practical limits are higher but very large values are discouraged.
   */
  value: string;
  /**
   * Access control level for the stored value.
   * When set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY, the value requires biometric
   * authentication to access via `getSecureData()`. Android may use software-backed keys;
   * reported `keySecurityLevel` reflects the backing that was obtained.
   *
   * @default AccessControl.NONE
   * @since 8.6.0
   */
  accessControl?: AccessControl;
  /**
   * Only for Android. Ignored on iOS and web.
   * Only meaningful together with `accessControl` set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY.
   *
   * @default 0
   * @since 8.6.0
   */
  authValidityDuration?: number;
  /**
   * Title for the biometric prompt shown while protecting data.
   * Only for Android.
   *
   * @default "Protect Data"
   * @since 8.6.0
   */
  title?: string;
  /**
   * Text for the negative/cancel button in the biometric prompt.
   * Only for Android.
   *
   * @default "Cancel"
   * @since 8.6.0
   */
  negativeButtonText?: string;
  /**
   * Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5.
   * Only for Android.
   * @default 1
   */
  maxAttempts?: number;
  /**
   * Android only. Same semantics as {@link SetCredentialOptions.allowBiometricBindingDowngrade}
   * for asymmetric `setData` writes with `BIOMETRY_CURRENT_SET`.
   *
   * @default false
   * @see SetCredentialOptions.allowBiometricBindingDowngrade
   * @since 8.10.0
   */
  allowBiometricBindingDowngrade?: boolean;
}

export interface SetDataResult {
  /**
   * Present on Android and iOS when `accessControl` is `BIOMETRY_CURRENT_SET` or `BIOMETRY_ANY`.
   */
  keySecurityLevel?: KeySecurityLevel;
}

export interface GetDataOptions {
  key: string;
}

export interface GetSecureDataOptions {
  key: string;
  /**
   * Explanation text shown as the subtitle of the Touch ID prompt. Face ID does not display it.
   * Only for iOS.
   */
  reason?: string;
  /**
   * Title for the biometric prompt.
   * Only for Android.
   */
  title?: string;
  /**
   * Subtitle for the biometric prompt.
   * Only for Android.
   */
  subtitle?: string;
  /**
   * Description for the biometric prompt.
   * Only for Android.
   */
  description?: string;
  /**
   * Text for the negative/cancel button.
   * Only for Android.
   */
  negativeButtonText?: string;
  /**
   * Set the text for the fallback button in the authentication dialog.
   * If this property is not specified, the default text is set by the system.
   * Set it to an empty string to hide the button.
   * Only for iOS.
   */
  fallbackTitle?: string;
  /**
   * Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5.
   * Only for Android.
   * @default 1
   */
  maxAttempts?: number;
}

export interface StoredData {
  value: string;
}

export interface DeleteDataOptions {
  key: string;
}

export interface IsDataSavedOptions {
  key: string;
}

export interface IsDataSavedResult {
  isSaved: boolean;
}

/**
 * Biometric authentication error codes.
 * These error codes are used in `isAvailable()`, `verifyIdentity()`, `getSecureCredentials()`,
 * and `getSecureData()` rejection payloads.
 *
 * Keep this in sync with BiometricAuthError in README.md
 * Update whenever `convertToPluginErrorCode` functions are modified
 */
export enum BiometricAuthError {
  /**
   * Unknown error occurred
   */
  UNKNOWN_ERROR = 0,
  /**
   * Biometrics are unavailable (no hardware or hardware error)
   * Platform: Android, iOS
   */
  BIOMETRICS_UNAVAILABLE = 1,
  /**
   * User has been locked out due to too many failed attempts
   * Platform: Android, iOS
   */
  USER_LOCKOUT = 2,
  /**
   * No biometrics are enrolled on the device
   * Platform: Android, iOS
   */
  BIOMETRICS_NOT_ENROLLED = 3,
  /**
   * User is temporarily locked out (Android: 30 second lockout)
   * Platform: Android
   */
  USER_TEMPORARY_LOCKOUT = 4,
  /**
   * Authentication failed (user did not authenticate successfully)
   * Platform: Android, iOS
   */
  AUTHENTICATION_FAILED = 10,
  /**
   * App canceled the authentication (iOS only)
   * Platform: iOS
   */
  APP_CANCEL = 11,
  /**
   * Invalid context (iOS only)
   * Platform: iOS
   */
  INVALID_CONTEXT = 12,
  /**
   * Authentication was not interactive (iOS only)
   * Platform: iOS
   */
  NOT_INTERACTIVE = 13,
  /**
   * Passcode/PIN is not set on the device
   * Platform: Android, iOS
   */
  PASSCODE_NOT_SET = 14,
  /**
   * System canceled the authentication (e.g., due to screen lock)
   * Platform: Android, iOS
   */
  SYSTEM_CANCEL = 15,
  /**
   * User canceled the authentication
   * Platform: Android, iOS
   */
  USER_CANCEL = 16,
  /**
   * User chose to use fallback authentication method
   * Platform: Android, iOS
   */
  USER_FALLBACK = 17,
  /**
   * No biometric-protected credentials or data exist for the requested server or key.
   * Platform: Android, iOS (`getSecureCredentials()`, `getSecureData()`).
   *
   * Thrown when `getSecureCredentials()` or `getSecureData()` is called but nothing was stored
   * with `accessControl` BIOMETRY_CURRENT_SET or BIOMETRY_ANY — for example after deletion,
   * a fresh install, or items removed from the secure enclave after biometric enrollment changes.
   *
   * Rejection message differs by platform and method:
   * - `getSecureCredentials()`: Android `No protected credentials found`, iOS
   *   `No protected credentials found for server`
   * - `getSecureData()`: Android `No protected data found`, iOS
   *   `No protected data found for key`
   *
   * @since 8.4.0
   */
  NO_PROTECTED_CREDENTIALS_FOUND = 21,
  /**
   * Android only (`setCredentials`, `setData` with biometric access control).
   * `BIOMETRY_CURRENT_SET` was requested but the device cannot create a key that is invalidated
   * on biometric enrollment changes.
   *
   * @since 8.10.0
   */
  BIOMETRIC_BINDING_UNAVAILABLE = 22,
}

/**
 * Callback type for biometry change listener
 */
export type BiometryChangeListener = (result: AvailableResult) => void;

export interface NativeBiometricPlugin {
  /**
   * Checks if biometric authentication hardware is available.
   * @param {IsAvailableOptions} [options]
   * @returns {Promise<AvailableResult>}
   * @memberof NativeBiometricPlugin
   * @since 1.0.0
   */
  isAvailable(options?: IsAvailableOptions): Promise<AvailableResult>;

  /**
   * Adds a listener that is called when the app resumes from background.
   * This is useful to detect if biometry availability has changed while
   * the app was in the background (e.g., user enrolled/unenrolled biometrics).
   *
   * @param eventName - Must be 'biometryChange'
   * @param {BiometryChangeListener} listener - Callback function that receives the updated AvailableResult
   * @returns {Promise<PluginListenerHandle>} Handle to remove the listener
   * @since 7.6.0
   *
   * @example
   * ```typescript
   * const handle = await NativeBiometric.addListener('biometryChange', (result) => {
   *   console.log('Biometry availability changed:', result.isAvailable);
   * });
   *
   * // To remove the listener:
   * await handle.remove();
   * ```
   */
  addListener(eventName: 'biometryChange', listener: BiometryChangeListener): Promise<PluginListenerHandle>;
  /**
   * Prompts the user to authenticate with biometrics.
   * @param {BiometricOptions} [options]
   * @returns {Promise<any>}
   * @memberof NativeBiometricPlugin
   * @since 1.0.0
   */
  verifyIdentity(options?: BiometricOptions): Promise<void>;
  /**
   * Gets the stored credentials for a given server.
   * @param {GetCredentialOptions} options
   * @returns {Promise<Credentials>}
   * @memberof NativeBiometricPlugin
   * @since 1.0.0
   */
  getCredentials(options: GetCredentialOptions): Promise<Credentials>;
  /**
   * Stores the given credentials for a given server.
   *
   * With biometric `accessControl`, the resolved value includes `keySecurityLevel`
   * ({@link SetCredentialsResult}) on Android (the level of the Keystore key) and on iOS (always
   * `KeySecurityLevel.KEYCHAIN`). The web implementation does not return it. Callers that only
   * `await` the write without using the result stay source-compatible.
   *
   * @param {SetCredentialOptions} options
   * @returns {Promise<void>}
   * @memberof NativeBiometricPlugin
   * @since 1.0.0
   */
  setCredentials(options: SetCredentialOptions): Promise<void>;
  /**
   * Deletes the stored credentials for a given server.
   * @param {DeleteCredentialOptions} options
   * @returns {Promise<any>}
   * @memberof NativeBiometricPlugin
   * @since 1.0.0
   */
  deleteCredentials(options: DeleteCredentialOptions): Promise<void>;
  /**
   * Gets the stored credentials for a given server, requiring biometric authentication.
   * Credentials must have been stored with accessControl set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY.
   *
   * On iOS, the system automatically shows the biometric prompt when accessing the protected Keychain item.
   * On Android, BiometricPrompt is shown with a CryptoObject bound to the credential decryption key.
   *
   * If no protected credentials exist for the server, the promise rejects with code `21`
   * (`BiometricAuthError.NO_PROTECTED_CREDENTIALS_FOUND`). This is stable, expected
   * behavior — for example when credentials were never saved with biometric protection,
   * were deleted, or were invalidated after biometric enrollment changes.
   * `isCredentialsSaved()` returns true when any credentials (protected or unprotected) exist,
   * so it does not guarantee a biometric-protected entry is present — handle code `21` in
   * your catch block or only call after storing with `accessControl` BIOMETRY_CURRENT_SET
   * or BIOMETRY_ANY.
   * Platform messages: Android `No protected credentials found`, iOS
   * `No protected credentials found for server`.
   *
   * @see BiometricAuthError.NO_PROTECTED_CREDENTIALS_FOUND
   *
   * @param {GetSecureCredentialsOptions} options
   * @returns {Promise<Credentials>}
   * @memberof NativeBiometricPlugin
   * @since 8.4.0
   */
  getSecureCredentials(options: GetSecureCredentialsOptions): Promise<Credentials>;
  /**
   * Checks if credentials are already saved for a given server.
   * @param {IsCredentialsSavedOptions} options
   * @returns {Promise<IsCredentialsSavedResult>}
   * @memberof NativeBiometricPlugin
   * @since 7.3.0
   */
  isCredentialsSaved(options: IsCredentialsSavedOptions): Promise<IsCredentialsSavedResult>;

  /**
   * Stores an arbitrary string value under the given key.
   * Values are encrypted at rest using the platform secure storage backend
   * (Android Keystore + SharedPreferences, iOS Keychain).
   *
   * For biometric-protected storage, set `accessControl` and retrieve the value
   * with `getSecureData()`. Credential helpers remain available for username/password flows.
   *
   * With biometric `accessControl`, the resolved value includes `keySecurityLevel`
   * ({@link SetDataResult}) on Android (the level of the Keystore key) and on iOS (always
   * `KeySecurityLevel.KEYCHAIN`). The web implementation does not return it. Callers that only
   * `await` the write without using the result stay source-compatible.
   *
   * @param {SetDataOptions} options
   * @returns {Promise<void>}
   * @memberof NativeBiometricPlugin
   * @since 8.6.0
   */
  setData(options: SetDataOptions): Promise<void>;

  /**
   * Gets a previously stored value for the given key.
   * Only returns values stored without biometric `accessControl`.
   *
   * @param {GetDataOptions} options
   * @returns {Promise<StoredData>}
   * @memberof NativeBiometricPlugin
   * @since 8.6.0
   */
  getData(options: GetDataOptions): Promise<StoredData>;

  /**
   * Gets a biometric-protected value for the given key.
   * The value must have been stored with `accessControl` set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY.
   *
   * @param {GetSecureDataOptions} options
   * @returns {Promise<StoredData>}
   * @memberof NativeBiometricPlugin
   * @since 8.6.0
   */
  getSecureData(options: GetSecureDataOptions): Promise<StoredData>;

  /**
   * Deletes the stored value for the given key (protected and unprotected).
   *
   * @param {DeleteDataOptions} options
   * @returns {Promise<void>}
   * @memberof NativeBiometricPlugin
   * @since 8.6.0
   */
  deleteData(options: DeleteDataOptions): Promise<void>;

  /**
   * Checks whether a value is already saved for the given key.
   *
   * @param {IsDataSavedOptions} options
   * @returns {Promise<IsDataSavedResult>}
   * @memberof NativeBiometricPlugin
   * @since 8.6.0
   */
  isDataSaved(options: IsDataSavedOptions): Promise<IsDataSavedResult>;

  /**
   * Get the native Capacitor plugin version.
   *
   * @returns Promise that resolves with the plugin version
   * @since 1.0.0
   */
  getPluginVersion(): Promise<{ version: string }>;
}

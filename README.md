# Capacitor Native Biometric 

Add Face ID, Touch ID and fingerprint login to your Capacitor app, and keep credentials safe in the iOS Keychain and Android Keystore.

<a href="https://capgo.app/?ref=plugin_native_biometric"><img src="https://capgo.app/readme-banner.svg?repo=Cap-go/capacitor-native-biometric" alt="Capgo - Instant updates for Capacitor" /></a>

<div align="center">
  <p><b>Capgo</b>: push fixes to your Capacitor users in minutes, build signed iOS and Android apps without a Mac, and roll back in one click.</p>
  <h2><a href="https://capgo.app/register/?ref=plugin_native_biometric">➡️ Get started for free</a></h2>
  <p>14-day free trial</p>
</div>

<p align="center">
  <img src="https://raw.githubusercontent.com/Cap-go/capacitor-native-biometric/main/assets/github-social-preview.png" alt="@capgo/capacitor-native-biometric for Capacitor apps" width="300" />
</p>

## Built and maintained with AI

We build, improve and fix our plugins with heavy use of AI, so issues usually get fixed in under a day and pull requests get feedback the same day. A human still reviews and merges 50+ pull requests daily.

- Most plugin issues get a fix pull request the same day, often within a couple of hours, and are usually resolved in one to two days.
- Every pull request goes through our AI review system, usually within minutes.
- Our AI pre-checks tests, code review, conventions and security, then a human validates and merges.
- A human, Martin, reviews and merges 50+ pull requests every day.
- In the last 90 days, 95% of plugin issues were resolved.

[Learn more about how we build with AI](https://capgo.app/docs/plugins/ai-engineering/)

## Key features

- **Biometric check**: `isAvailable()` returns the biometry type, with optional device credential fallback.
- **Authenticate**: `verifyIdentity()` shows the native biometric prompt.
- **Credentials**: `setCredentials()`, `getCredentials()`, `getSecureCredentials()` and `deleteCredentials()` per server.
- **Secure data**: `setData()`, `getData()` and `getSecureData()` store any string value.
- **One-step face unlock (Android)**: `confirmationRequired: false` is a hint that can let face unlock finish without the extra confirm tap on supported devices.
- **Change events**: the `biometryChange` listener runs when the app resumes, so you can detect enrollment changes made while it was in the background.
- **Platforms**: iOS, Android and Web. Web provides mocks for development.

## Why Native Biometric?

A **free**, **comprehensive** biometric authentication plugin with secure credential storage:

- **All biometric types** - Face ID, Touch ID, Fingerprint, Face Authentication, Iris, and Device Credentials (PIN, pattern, password)
- **Secure credential storage** - Keychain (iOS) and Keystore (Android) integration
- **Flexible fallback** - Optional passcode fallback when biometrics unavailable
- **Customizable UI** - Full control over prompts, titles, descriptions, button text
- **Detailed error codes** - Unified error handling across iOS and Android
- **Resume listener** - Detect biometry availability changes when app returns from background
- **Modern package management** - Supports both Swift Package Manager (SPM) and CocoaPods (SPM-ready for Capacitor 9)

Perfect for banking apps, password managers, authentication flows, and any app requiring secure user verification.

## Documentation

The most complete doc is available here: https://capgo.app/docs/plugins/native-biometric/

## ⚠️ Security Considerations

### Important: verifyIdentity() Can Be Bypassed on Rooted/Jailbroken Devices

The `verifyIdentity()` method **should not be used as the sole authentication mechanism** for sensitive operations. On rooted Android devices or jailbroken iOS devices, attackers can use tools like Frida, Xposed, or similar frameworks to:

- Hook the JavaScript bridge and force `verifyIdentity()` to return success
- Intercept native method calls and bypass biometric authentication
- Modify the app's runtime behavior to skip authentication checks

### Recommended Security Practices

1. **Use Root/Jailbreak Detection**: Protect your app by detecting compromised devices. We recommend using the **[@capgo/capacitor-is-root](https://github.com/Cap-go/capacitor-is-root)** plugin to detect rooted/jailbroken devices:

```typescript
import { IsRoot } from '@capgo/capacitor-is-root';

async function checkDeviceSecurity() {
  const { result } = await IsRoot.isRooted();
  
  if (result) {
    // Handle rooted device - show warning, restrict features, or block access
    console.warn('Device security compromised');
    return false;
  }
  return true;
}
```

2. **Never Store Sensitive Data Client-Side**: Don't rely on locally stored credentials for critical authentication. Use `verifyIdentity()` as a convenience feature, not a security boundary.

3. **Server-Side Verification**: Always validate authentication on your backend server. Biometric authentication should be used for user convenience, with the real authentication happening server-side.

4. **Implement Additional Security Layers**:
   - Use certificate pinning for API calls
   - Implement server-side session management
   - Use short-lived tokens that expire after biometric auth
   - Add anti-tampering checks

### Secure Usage Pattern

```typescript
import { NativeBiometric } from "@capgo/capacitor-native-biometric";
import { IsRoot } from '@capgo/capacitor-is-root';

async function secureAuthentication() {
  // 1. Check device security first
  const { result } = await IsRoot.isRooted();
  if (result) {
    // Handle rooted device appropriately
    // Example: showSecurityWarning() could display an alert to the user
    showSecurityWarning();
    // Optionally: disable biometric login, require re-authentication, etc.
  }

  // 2. Perform biometric authentication
  try {
    await NativeBiometric.verifyIdentity({
      reason: "Authenticate to access your account",
      title: "Biometric Login",
    });
  } catch (error) {
    console.error("Biometric authentication failed");
    return false;
  }

  // 3. Get stored credentials (if needed for convenience)
  const credentials = await NativeBiometric.getCredentials({
    server: "www.example.com",
  });

  // 4. CRITICAL: Validate credentials with your backend server
  // Example: validateWithServer() should send credentials to your API
  // and verify them server-side before granting access
  const isValid = await validateWithServer(credentials.username, credentials.password);
  
  return isValid;
}
```

### What This Plugin Provides

This plugin provides:
- ✅ Convenient local biometric authentication UI
- ✅ Secure credential storage using Keychain (iOS) and Keystore (Android)
- ✅ Protection against casual unauthorized access

This plugin does NOT provide:
- ❌ Protection against determined attackers on compromised devices
- ❌ Server-side authentication or validation
- ❌ Root/jailbreak detection (use [@capgo/capacitor-is-root](https://github.com/Cap-go/capacitor-is-root))

### Recent Security Improvements (v8.2.0+)

**Android Encryption Enhancement**: The Android implementation now uses properly randomized Initialization Vectors (IVs) for AES-GCM encryption of stored credentials. Previous versions used a fixed IV, which is a cryptographic vulnerability. 

**Automatic Migration**: The plugin automatically handles credentials encrypted with the older method:
- When reading credentials, it first attempts the new secure format, then falls back to the legacy format if needed
- When saving credentials, they are always encrypted using the new secure format
- No action required from users - migration happens transparently on first credential save after update

**Recommendation**: After updating to v8.2.0+, users should re-save their credentials to ensure they're encrypted with the improved format. This happens automatically when users authenticate and save credentials again.

## Compatibility

| Plugin version | Capacitor compatibility | Maintained |
| -------------- | ----------------------- | ---------- |
| v9.\*.\* | v9.\*.\* | ✅ |
| v8.\*.\* | v8.\*.\* | On demand |
| v7.\*.\*       | v7.\*.\*                | On demand   |
| v6.\*.\*       | v6.\*.\*                | ❌          |
| v5.\*.\*       | v5.\*.\*                | ❌          |

> **Note:** The major version of this plugin follows the major version of Capacitor. Use the version that matches your Capacitor installation (e.g., plugin v9 for Capacitor 9). Only the latest major version is actively maintained.

## Migrating from v8 to v9

v9 of `@capgo/capacitor-native-biometric` targets Capacitor 9. Update Capacitor and this plugin together, then sync the native projects:

```bash
npm install @capacitor/core@^9.0.0 @capacitor/cli@^9.0.0 @capacitor/ios@^9.0.0 @capacitor/android@^9.0.0 @capgo/capacitor-native-biometric@^9.0.0
npx cap sync
```

Capacitor 9 needs Node.js 24+, iOS 16+ (Xcode 27) and Android minSdk 26 / compileSdk 37. Follow the official [Capacitor 9 update guide](https://capacitorjs.com/docs/updating/9-0) for the app side changes.

No plugin API was removed: the JavaScript API of v9 is the same as v8.

## Upgrade notes: protected writes on iOS

Plain reads and the protected copy (iOS and Android): when a protected entry exists for the same server or key, `getCredentials` / `getData` reject with the usual "not found" error but never delete the plain entry. A protected entry can stay listed after a biometric enrollment change while it can no longer be decrypted, so it is not proof that the value moved. The plain entry left over from an earlier release is removed only after `getSecureCredentials` / `getSecureData` has successfully read the protected value. Note that a protected write invalidated by an enrollment change cannot be recovered; write the value again after the user re-authenticates.

On iOS, a protected write (`setCredentials` or `setData` with `accessControl` > 0) has two paths. When the canonical account is free, the new protected item is added there directly. When that account is already occupied by an earlier protected item of the same key, the new value is stored first as a staged copy (same service, account using internal `U+001F` `capgo-staged` `U+001F` delimiters around the original account name). Then earlier protected items are retired, the occupied canonical row is removed, the plain copy is removed, and the value moves to the canonical account; the staged copy is deleted on success. If the final move fails, the call still resolves and the staged copy remains readable until the next write. Earlier releases used a suffix staged account (`account` plus `U+001F` `capgo-staged`); those copies are still read and cleaned up. Callers always see the original account name, never the staging account. Android does not use staged Keychain copies.

On Android, protected asymmetric data (`setData` with access control and no validity window) can rotate the active RSA Keystore alias when access control changes. Values that still store bare Base64 ciphertext under the canonical alias remain readable on older plugin versions. After a rewrite that embeds a non-canonical alias in the stored payload (`nb_rsa_alias:<alias>:<base64>`), older versions cannot decrypt that record because they read only the canonical alias and expect bare Base64. Reinstalling this plugin version restores access when the stored record and Keystore keys are still present.

Order on the direct path: add the new protected item, retire earlier protected items, then remove the plain copy. Order on the occupied-slot path: add the staged copy, retire earlier protected items, remove the occupied canonical row, then remove the plain copy, then move the value to the canonical account. A failure before the plain copy is removed rolls back the new protected item or the staged copy when possible; once an earlier protected item is gone, the newest protected copy stays and the call rejects so a retry can finish cleanup. A failed final move to the canonical account leaves the staged copy readable and the call succeeds. A plain write (`accessControl` 0) that cannot remove the protected copy puts its own change back; if protected cleanup already removed some protected items, the plain write is kept and the call rejects with a "repeat the write" error. While only a staged protected copy remains after such a partial cleanup, plain reads keep the newest plain value until a retry completes protected cleanup.

Reserved names: staging uses internal account delimiters so staging accounts are distinct from canonical names in normal use. A canonical account that equals another key's staging account, or an unrelated item already at the staging account, still makes the protected write fail with a duplicate error before anything is removed.

A staged copy is recognized by its owner tag in the keychain item, not by its account name alone. A key or username that happens to end with the suffix is stored, read and deleted as a regular item.

Downgrading: an older plugin version does not know staged copies, and rewriting a value there does not remove one. After re-upgrading, a leftover staged copy could take precedence over the value written during the downgrade. Before downgrading, with this version still installed:

1. If the app still needs a stored value, read it and keep it (in memory, or ask the user to enter it again later). When plain credentials for the same server can exist in more than one access group, read and record every copy the app may need, not only the one `getCredentials` returns first.
2. On iOS, call `deleteCredentials` with `stagedProtectedCopiesOnly: true` for each credential server. That removes staged protected copies and pending replacement markers without deleting ordinary credentials across access groups. When a full wipe of protected and ordinary copies for one server is intended, call `deleteCredentials` without that flag. Call `deleteData` for each data key that must be cleared. If the server is `CapgoNativeBiometricSecureData`, a full `deleteCredentials` also removes untagged protected items of other keys, so retain those values in step 1 too. `deleteData` for a key can also remove an untagged legacy protected credential stored on that service when its username equals the data key, so retain that credential too before deleting the data key.
3. After installing the older version, write the value again with it.

## Installation (Only supports Capacitor 7)

You can use our AI-Assisted Setup to install the plugin. Add the Capgo skills to your AI tool using the following command:

```bash
npx skills add https://github.com/cap-go/capacitor-skills --skill capacitor-plugins
```

Then use the following prompt:

```text
Use the `capacitor-plugins` skill from `cap-go/capacitor-skills` to install the `@capgo/capacitor-native-biometric` plugin in my project.
```

If you prefer Manual Setup, install the plugin by running the following commands and follow the platform-specific instructions below:

- `npm i @capgo/capacitor-native-biometric`

## Usage

⚠️ **Important**: Before implementing biometric authentication, review the [Security Considerations](#️-security-considerations) section to understand limitations and best practices for secure implementation.

```ts
import { NativeBiometric, BiometryType } from "@capgo/capacitor-native-biometric";

async performBiometricVerification(){
  const result = await NativeBiometric.isAvailable();

  if(!result.isAvailable) return;

  // Check the biometry type for display purposes
  // IMPORTANT: Always use isAvailable for logic decisions, not biometryType
  const isFaceID = result.biometryType == BiometryType.FACE_ID;

  // Check if device has PIN/pattern/password set
  console.log('Device is secure:', result.deviceIsSecure);

  // Check if strong biometry (Face ID, Touch ID, fingerprint) is available
  console.log('Strong biometry available:', result.strongBiometryIsAvailable);

  const verified = await NativeBiometric.verifyIdentity({
    reason: "For easy log in",
    title: "Log in",
    subtitle: "Maybe add subtitle here?",
    description: "Maybe a description too?",
  })
    .then(() => true)
    .catch(() => false);

  if(!verified) return;

  const credentials = await NativeBiometric.getCredentials({
    server: "www.example.com",
  });
  
  // IMPORTANT: Always validate credentials with your backend server
  // Do not trust client-side verification alone
}

// Save user's credentials
NativeBiometric.setCredentials({
  username: "username",
  password: "password",
  server: "www.example.com",
}).then();

// Check if credentials are already saved
const isSaved = await NativeBiometric.isCredentialsSaved({
  server: "www.example.com",
});
console.log('Credentials saved:', isSaved.isSaved);

// Delete user's credentials
NativeBiometric.deleteCredentials({
  server: "www.example.com",
}).then();

// Listen for biometry availability changes when app resumes from background
const handle = await NativeBiometric.addListener('biometryChange', (result) => {
  console.log('Biometry availability changed:', result.isAvailable);
  console.log('Biometry type:', result.biometryType);
});

// To remove the listener when no longer needed:
// await handle.remove();
```

### Complete Login Flow Example

This example shows how to use `isCredentialsSaved()` to check if credentials are already saved before showing a "save credentials" popup:

```ts
// After successful login
async handleLoginSuccess(username: string, password: string) {
  // Check if biometric authentication is available
  const result = await NativeBiometric.isAvailable({ useFallback: true });
  
  if (!result.isAvailable) {
    // Biometrics not available - go to home page directly
    this.navigateToHome();
    return;
  }
  
  // Check if credentials are already saved
  const checkCredentials = await NativeBiometric.isCredentialsSaved({
    server: "www.example.com"
  });
  
  if (checkCredentials.isSaved) {
    // Credentials already saved - go to home page
    this.navigateToHome();
  } else {
    // No credentials saved - show save credentials popup
    this.showSaveCredentialsPopup(username, password);
  }
}

// Save credentials when user confirms
async saveCredentials(username: string, password: string) {
  await NativeBiometric.setCredentials({
    username: username,
    password: password,
    server: "www.example.com",
  });
  this.navigateToHome();
}
```

### Skip the Face Unlock Confirm Tap (Android)

On Android, face unlock usually asks the user to tap a confirm button after their face is recognized. Pass `confirmationRequired: false` to hint that the prompt can finish as soon as the face matches, with no extra tap. Fingerprint and device credential flows are unaffected.

```ts
import { NativeBiometric } from "@capgo/capacitor-native-biometric";

await NativeBiometric.verifyIdentity({
  title: "Log in",
  confirmationRequired: false,
});

// Also accepted by setCredentials(), getSecureCredentials(), setData() and getSecureData()
const credentials = await NativeBiometric.getSecureCredentials({
  server: "www.example.com",
  confirmationRequired: false,
});
```

- **Default:** `true`, so the confirm step stays unless you opt out.
- **Only a hint:** the system may ignore it.
- **Android only:** ignored on iOS, where Face ID has no separate confirm tap.

### Biometric Auth Errors

This is a plugin specific list of error codes that can be thrown on `verifyIdentity()` failure, set as part of `isAvailable()`, or returned from `getSecureCredentials()` and `getSecureData()` when no biometric-protected item exists for the requested server or key. It consolidates Android and iOS specific authentication error codes into one combined error list.

| Code | Description                      | Platform                     |
| ---- | -------------------------------- | ---------------------------- |
| 0    | Unknown Error                    | Android, iOS                 |
| 1    | Biometrics Unavailable           | Android, iOS                 |
| 2    | User Lockout                     | Android, iOS                 |
| 3    | Biometrics Not Enrolled          | Android, iOS                 |
| 4    | User Temporary Lockout           | Android (Lockout for 30sec)  |
| 10   | Authentication Failed            | Android, iOS                 |
| 11   | App Cancel                       | iOS                          |
| 12   | Invalid Context                  | iOS                          |
| 13   | Not Interactive                  | iOS                          |
| 14   | Passcode Not Set                 | Android, iOS                 |
| 15   | System Cancel                    | Android, iOS                 |
| 16   | User Cancel                      | Android, iOS                 |
| 17   | User Fallback                    | Android, iOS                 |
| 21   | No Protected Credentials/Data Found | Android, iOS                 |

**Code 21 (`getSecureCredentials`, `getSecureData`)**, Stable, expected rejection when no biometric-protected credentials or data exist (for example after deletion, a fresh install, or items invalidated by biometric enrollment changes). Platform messages differ slightly:

- **`getSecureCredentials()`**
  - **Android:** `No protected credentials found`
  - **iOS:** `No protected credentials found for server`
- **`getSecureData()`**
  - **Android:** `No protected data found`
  - **iOS:** `No protected data found for key`

`isCredentialsSaved()` and `isDataSaved()` return true when any credentials or data exist for the server or key (protected or unprotected), so they do not guarantee that `getSecureCredentials()` or `getSecureData()` will succeed. Handle code `21` in your catch block, or only call after storing with `accessControl` BIOMETRY_CURRENT_SET or BIOMETRY_ANY. See [`getSecureCredentials()`](#getsecurecredentials) and [`getSecureData()`](#getsecuredata) for details.

<!-- capgo-related-plugins:start -->
## Related Capgo Plugins

### Looking for a smaller, single-purpose plugin?

If you only need one isolated capability from this plugin without the full feature set:

- [`@capgo/capacitor-secure-storage`](https://github.com/Cap-go/capacitor-secure-storage) ([docs](https://capgo.app/docs/plugins/secure-storage/)) — Focused alternative if you only need Encrypted key-value storage backed by iOS Keychain and Android Keystore. Clean dedicated encrypted KV API (`set`, `get`, `remove`, `clear`, `keys`, `setKeyPrefix`) without biometric prompt code or Face ID `NSFaceIDUsageDescription` permission.
- [`@capgo/capacitor-persistent-account`](https://github.com/Cap-go/capacitor-persistent-account) ([docs](https://capgo.app/docs/plugins/persistent-account/)) — Focused alternative if you only need Storing user account data securely in native Keychain / persistent storage so it survives app reinstalls. Ultra-minimal two-method API (`saveAccount` / `readAccount`) specifically designed to persist one account blob across reinstalls.

### Complementary Capgo plugins

- [`@capgo/capacitor-icloud-kv`](https://github.com/Cap-go/capacitor-icloud-kv) — Small key-value app state persistence that syncs across devices and survives a new phone via iCloud KVS (iOS) and Android Backup. Use instead of local-only `capacitor-secure-storage` for non-secret settings/progress/streaks that should follow the user to a new phone.
- [`@capgo/capacitor-persistent-uuid`](https://github.com/Cap-go/capacitor-persistent-uuid) ([docs](https://capgo.app/docs/plugins/persistent-uuid/)) — Single app-scoped UUID persisted natively across reinstalls (`getId` / `resetId`). Narrow single-purpose alternative if you only need a stable reinstall-surviving device/app identifier.
- [`@capgo/capacitor-autofill-save-password`](https://github.com/Cap-go/capacitor-autofill-save-password) ([docs](https://capgo.app/docs/plugins/autofill-save-password/)) — Native OS password-manager autofill save/read dialog (`promptDialog` / `readPassword`). Integrates with OS AutoFill password managers rather than app-private Keychain KV storage.

<!-- capgo-related-plugins:end -->

<docgen-index>

* [`isAvailable(...)`](#isavailable)
* [`addListener('biometryChange', ...)`](#addlistenerbiometrychange-)
* [`verifyIdentity(...)`](#verifyidentity)
* [`getCredentials(...)`](#getcredentials)
* [`setCredentials(...)`](#setcredentials)
* [`deleteCredentials(...)`](#deletecredentials)
* [`getSecureCredentials(...)`](#getsecurecredentials)
* [`isCredentialsSaved(...)`](#iscredentialssaved)
* [`setData(...)`](#setdata)
* [`getData(...)`](#getdata)
* [`getSecureData(...)`](#getsecuredata)
* [`deleteData(...)`](#deletedata)
* [`isDataSaved(...)`](#isdatasaved)
* [`getPluginVersion()`](#getpluginversion)
* [Interfaces](#interfaces)
* [Type Aliases](#type-aliases)
* [Enums](#enums)

</docgen-index>

<docgen-api>
<!--Update the source file JSDoc comments and rerun docgen to update the docs below-->

### isAvailable(...)

```typescript
isAvailable(options?: IsAvailableOptions | undefined) => Promise<AvailableResult>
```

Checks if biometric authentication hardware is available.

| Param         | Type                                                              |
| ------------- | ----------------------------------------------------------------- |
| **`options`** | <code><a href="#isavailableoptions">IsAvailableOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#availableresult">AvailableResult</a>&gt;</code>

**Since:** 1.0.0

--------------------


### addListener('biometryChange', ...)

```typescript
addListener(eventName: 'biometryChange', listener: BiometryChangeListener) => Promise<PluginListenerHandle>
```

Adds a listener that is called when the app resumes from background.
This is useful to detect if biometry availability has changed while
the app was in the background (e.g., user enrolled/unenrolled biometrics).

| Param           | Type                                                                      | Description                                                                                  |
| --------------- | ------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| **`eventName`** | <code>'biometryChange'</code>                                             | - Must be 'biometryChange'                                                                   |
| **`listener`**  | <code><a href="#biometrychangelistener">BiometryChangeListener</a></code> | - Callback function that receives the updated <a href="#availableresult">AvailableResult</a> |

**Returns:** <code>Promise&lt;<a href="#pluginlistenerhandle">PluginListenerHandle</a>&gt;</code>

**Since:** 7.6.0

--------------------


### verifyIdentity(...)

```typescript
verifyIdentity(options?: BiometricOptions | undefined) => Promise<void>
```

Prompts the user to authenticate with biometrics.

| Param         | Type                                                          |
| ------------- | ------------------------------------------------------------- |
| **`options`** | <code><a href="#biometricoptions">BiometricOptions</a></code> |

**Since:** 1.0.0

--------------------


### getCredentials(...)

```typescript
getCredentials(options: GetCredentialOptions) => Promise<Credentials>
```

Gets the stored credentials for a given server.

| Param         | Type                                                                  |
| ------------- | --------------------------------------------------------------------- |
| **`options`** | <code><a href="#getcredentialoptions">GetCredentialOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#credentials">Credentials</a>&gt;</code>

**Since:** 1.0.0

--------------------


### setCredentials(...)

```typescript
setCredentials(options: SetCredentialOptions) => Promise<void>
```

Stores the given credentials for a given server.

| Param         | Type                                                                  |
| ------------- | --------------------------------------------------------------------- |
| **`options`** | <code><a href="#setcredentialoptions">SetCredentialOptions</a></code> |

**Since:** 1.0.0

--------------------


### deleteCredentials(...)

```typescript
deleteCredentials(options: DeleteCredentialOptions) => Promise<void>
```

Deletes the stored credentials for a given server.

| Param         | Type                                                                        |
| ------------- | --------------------------------------------------------------------------- |
| **`options`** | <code><a href="#deletecredentialoptions">DeleteCredentialOptions</a></code> |

**Since:** 1.0.0

--------------------


### getSecureCredentials(...)

```typescript
getSecureCredentials(options: GetSecureCredentialsOptions) => Promise<Credentials>
```

Gets the stored credentials for a given server, requiring biometric authentication.
Credentials must have been stored with accessControl set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY.

On iOS, the system automatically shows the biometric prompt when accessing the protected Keychain item.
On Android, BiometricPrompt is shown with a CryptoObject bound to the credential decryption key.

If no protected credentials exist for the server, the promise rejects with code `21`
(<a href="#biometricautherror">`BiometricAuthError.NO_PROTECTED_CREDENTIALS_FOUND`</a>). This is stable, expected
behavior — for example when credentials were never saved with biometric protection,
were deleted, or were invalidated after biometric enrollment changes.
`isCredentialsSaved()` returns true when any credentials (protected or unprotected) exist,
so it does not guarantee a biometric-protected entry is present — handle code `21` in
your catch block or only call after storing with `accessControl` BIOMETRY_CURRENT_SET
or BIOMETRY_ANY.
Platform messages: Android `No protected credentials found`, iOS
`No protected credentials found for server`.

| Param         | Type                                                                                |
| ------------- | ----------------------------------------------------------------------------------- |
| **`options`** | <code><a href="#getsecurecredentialsoptions">GetSecureCredentialsOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#credentials">Credentials</a>&gt;</code>

**Since:** 8.4.0

--------------------


### isCredentialsSaved(...)

```typescript
isCredentialsSaved(options: IsCredentialsSavedOptions) => Promise<IsCredentialsSavedResult>
```

Checks if credentials are already saved for a given server.

| Param         | Type                                                                            |
| ------------- | ------------------------------------------------------------------------------- |
| **`options`** | <code><a href="#iscredentialssavedoptions">IsCredentialsSavedOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#iscredentialssavedresult">IsCredentialsSavedResult</a>&gt;</code>

**Since:** 7.3.0

--------------------


### setData(...)

```typescript
setData(options: SetDataOptions) => Promise<void>
```

Stores an arbitrary string value under the given key.
Values are encrypted at rest using the platform secure storage backend
(Android Keystore + SharedPreferences, iOS Keychain).

For biometric-protected storage, set `accessControl` and retrieve the value
with `getSecureData()`. Credential helpers remain available for username/password flows.

| Param         | Type                                                      |
| ------------- | --------------------------------------------------------- |
| **`options`** | <code><a href="#setdataoptions">SetDataOptions</a></code> |

**Since:** 8.6.0

--------------------


### getData(...)

```typescript
getData(options: GetDataOptions) => Promise<StoredData>
```

Gets a previously stored value for the given key.
Only returns values stored without biometric `accessControl`.

| Param         | Type                                                      |
| ------------- | --------------------------------------------------------- |
| **`options`** | <code><a href="#getdataoptions">GetDataOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#storeddata">StoredData</a>&gt;</code>

**Since:** 8.6.0

--------------------


### getSecureData(...)

```typescript
getSecureData(options: GetSecureDataOptions) => Promise<StoredData>
```

Gets a biometric-protected value for the given key.
The value must have been stored with `accessControl` set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY.

| Param         | Type                                                                  |
| ------------- | --------------------------------------------------------------------- |
| **`options`** | <code><a href="#getsecuredataoptions">GetSecureDataOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#storeddata">StoredData</a>&gt;</code>

**Since:** 8.6.0

--------------------


### deleteData(...)

```typescript
deleteData(options: DeleteDataOptions) => Promise<void>
```

Deletes the stored value for the given key (protected and unprotected).

| Param         | Type                                                            |
| ------------- | --------------------------------------------------------------- |
| **`options`** | <code><a href="#deletedataoptions">DeleteDataOptions</a></code> |

**Since:** 8.6.0

--------------------


### isDataSaved(...)

```typescript
isDataSaved(options: IsDataSavedOptions) => Promise<IsDataSavedResult>
```

Checks whether a value is already saved for the given key.

| Param         | Type                                                              |
| ------------- | ----------------------------------------------------------------- |
| **`options`** | <code><a href="#isdatasavedoptions">IsDataSavedOptions</a></code> |

**Returns:** <code>Promise&lt;<a href="#isdatasavedresult">IsDataSavedResult</a>&gt;</code>

**Since:** 8.6.0

--------------------


### getPluginVersion()

```typescript
getPluginVersion() => Promise<{ version: string; }>
```

Get the native Capacitor plugin version.

**Returns:** <code>Promise&lt;{ version: string; }&gt;</code>

**Since:** 1.0.0

--------------------


### Interfaces


#### AvailableResult

Result from isAvailable() method indicating biometric authentication availability.

| Prop                            | Type                                                                      | Description                                                                                                                                                                                                                                                                              |
| ------------------------------- | ------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`isAvailable`**               | <code>boolean</code>                                                      | Whether authentication is available. On Android, weak-only biometrics (such as some face unlock implementations) are available for `verifyIdentity()` when no `allowedBiometryTypes` filter excludes them. If `useFallback` is true, PIN/pattern/password can also make this value true. |
| **`authenticationStrength`**    | <code><a href="#authenticationstrength">AuthenticationStrength</a></code> | The strength of available authentication method (STRONG, WEAK, or NONE)                                                                                                                                                                                                                  |
| **`biometryType`**              | <code><a href="#biometrytype">BiometryType</a></code>                     | The primary biometry type available on the device. On Android devices with multiple biometry types, this returns MULTIPLE. Use this for display purposes only - always use isAvailable for logic decisions.                                                                              |
| **`deviceIsSecure`**            | <code>boolean</code>                                                      | Whether the device has a secure lock screen (PIN, pattern, or password). This is independent of biometric enrollment.                                                                                                                                                                    |
| **`strongBiometryIsAvailable`** | <code>boolean</code>                                                      | Whether strong biometry (Face ID, Touch ID, or fingerprint on devices that consider it strong) is specifically available, separate from weak biometry or device credentials.                                                                                                             |
| **`errorCode`**                 | <code><a href="#biometricautherror">BiometricAuthError</a></code>         | Error code from <a href="#biometricautherror">BiometricAuthError</a> enum. Only present when isAvailable is false. Indicates why biometric authentication is not available.                                                                                                              |


#### IsAvailableOptions

| Prop                             | Type                 | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Default            | Since |
| -------------------------------- | -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------ | ----- |
| **`useFallback`**                | <code>boolean</code> | Whether passcode or device credentials should count toward biometric availability when no biometric is enrolled or available. - On iOS, this affects both `isAvailable()` and `verifyIdentity()`. - On Android, `isAvailable()` counts the device credential when the lock screen is secure. To add a device credential to the default Android verification prompt on Android 11 or newer, set the separate `useFallback` option of <a href="#biometricoptions">BiometricOptions</a> when calling `verifyIdentity()`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |                    |       |
| **`preferMultipleBiometryType`** | <code>boolean</code> | Android only. Report <a href="#biometrytype">`BiometryType.MULTIPLE`</a> whenever a fingerprint is enrolled and the device also advertises a face or iris sensor, even when that second modality cannot be confirmed as enrolled. You normally do not need this. On Android 12 and newer a face enrolled next to a fingerprint is usually detected and reported as <a href="#biometrytype">`BiometryType.MULTIPLE`</a> on its own. Detection is best-effort, and is not possible on Android 11 and older, for the rare Class 3 (Strong) face sensor, or on a vendor build whose biometric labels name only the preferred modality. Undetected devices report `BiometryType.FINGERPRINT`, because most devices advertise a face sensor the user never enrolled. Set this to `true` if your UI would rather over-report `MULTIPLE` there. `verifyIdentity()` is unaffected and still offers every enrolled biometric the device supports; this only changes the reported type. The most recent value is reused for `biometryChange` events. | <code>false</code> | 8.6.5 |


#### PluginListenerHandle

| Prop         | Type                                      |
| ------------ | ----------------------------------------- |
| **`remove`** | <code>() =&gt; Promise&lt;void&gt;</code> |


#### BiometricOptions

| Prop                       | Type                        | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Default           |
| -------------------------- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- |
| **`reason`**               | <code>string</code>         |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |                   |
| **`title`**                | <code>string</code>         |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |                   |
| **`subtitle`**             | <code>string</code>         |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |                   |
| **`description`**          | <code>string</code>         |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |                   |
| **`negativeButtonText`**   | <code>string</code>         |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |                   |
| **`useFallback`**          | <code>boolean</code>        | Allows the device passcode as an alternative in `verifyIdentity()`. On Android 11 or newer with a secure lock screen, the default fallback prompt allows strong biometrics and PIN, pattern, or password. Weak biometrics are excluded from this prompt. Omitting `allowedBiometryTypes`, passing an empty list, or passing only iOS types uses the default prompt. A list with Android types takes priority. Android hides the negative button when the prompt allows the device credential. On Android, this option defaults to `false`.                                                                     |                   |
| **`fallbackTitle`**        | <code>string</code>         | Only for iOS. Set the text for the fallback button in the authentication dialog. If this property is not specified, the default text is set by the system.                                                                                                                                                                                                                                                                                                                                                                                                                                                     |                   |
| **`maxAttempts`**          | <code>number</code>         | Only for Android. Limit failed biometric attempts to 1–5. If omitted, Android manages retries when the prompt allows a PIN, pattern, or password. Biometric-only prompts default to one attempt.                                                                                                                                                                                                                                                                                                                                                                                                               |                   |
| **`allowedBiometryTypes`** | <code>BiometryType[]</code> | Only for Android. Specify which biometry types are allowed for authentication. If the list has no Android types, the prompt allows strong and weak biometrics by default. When `useFallback` enables device credentials, the default prompt allows only strong biometrics alongside PIN, pattern, or password. Face unlock can be classified as weak on Android. Include <a href="#biometrytype">`BiometryType.FACE_AUTHENTICATION`</a> in an explicit list to allow weak face unlock. Use <a href="#biometrytype">`BiometryType.DEVICE_CREDENTIAL`</a> for PIN/pattern/password (disables the cancel button). |                   |
| **`confirmationRequired`** | <code>boolean</code>        | Only for Android. When `false`, successful biometric authentication may complete without an extra confirmation step (for example tapping "Done" on face unlock). Fingerprint and device credential flows are unaffected. The system may ignore this hint. Ignored on iOS (Face ID has no separate confirm tap).                                                                                                                                                                                                                                                                                                | <code>true</code> |


#### Credentials

| Prop           | Type                |
| -------------- | ------------------- |
| **`username`** | <code>string</code> |
| **`password`** | <code>string</code> |


#### GetCredentialOptions

| Prop         | Type                |
| ------------ | ------------------- |
| **`server`** | <code>string</code> |


#### SetCredentialOptions

| Prop                       | Type                                                    | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Default                            | Since  |
| -------------------------- | ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- | ------ |
| **`username`**             | <code>string</code>                                     |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |                                    |        |
| **`password`**             | <code>string</code>                                     |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |                                    |        |
| **`server`**               | <code>string</code>                                     |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |                                    |        |
| **`accessControl`**        | <code><a href="#accesscontrol">AccessControl</a></code> | Access control level for the stored credentials. When set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY, the credentials are hardware-protected and require biometric authentication to access. On iOS, this adds SecAccessControl to the Keychain item. On Android, this creates a biometric-protected Keystore key and requires BiometricPrompt authentication for both storing and retrieving credentials.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | <code>AccessControl.NONE</code>    | 8.4.0  |
| **`authValidityDuration`** | <code>number</code>                                     | Only for Android. Ignored on iOS and web. Only meaningful together with `accessControl` set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY. Number of seconds a successful biometric authentication remains valid for Keystore key use. When `0` or omitted (the default), the Keystore key requires a fresh authentication for every operation — each `getSecureCredentials()` call shows a `BiometricPrompt` cryptographically bound to that specific read via a `CryptoObject`. This is the strongest mode: it guarantees no code path can use the key without a live biometric check. When set to a value greater than `0`, one successful biometric authentication authorizes Keystore key use for that many seconds. Subsequent `getSecureCredentials()` calls within the window succeed without showing a prompt. This trades security for convenience: any in-app code that can reach the decryption call — not just the code path that triggered the prompt — can silently read the credentials for the remainder of the window. | <code>0</code>                     | 8.5.0  |
| **`title`**                | <code>string</code>                                     | Title for the biometric prompt shown while protecting credentials. Only for Android.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | <code>"Protect Credentials"</code> | 8.4.14 |
| **`negativeButtonText`**   | <code>string</code>                                     | Text for the negative/cancel button in the biometric prompt. Only for Android.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | <code>"Cancel"</code>              | 8.4.14 |
| **`maxAttempts`**          | <code>number</code>                                     | Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5. Only for Android.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | <code>1</code>                     |        |
| **`confirmationRequired`** | <code>boolean</code>                                    | Only for Android. Passed to BiometricPrompt when protecting credentials. See <a href="#biometricoptions">`BiometricOptions.confirmationRequired`</a>.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | <code>true</code>                  |        |


#### DeleteCredentialOptions

| Prop                            | Type                 | Description                                                                                                                                                                                                                                                                                                                                                               | Since |
| ------------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- |
| **`server`**                    | <code>string</code>  |                                                                                                                                                                                                                                                                                                                                                                           |       |
| **`stagedProtectedCopiesOnly`** | <code>boolean</code> | iOS only. When true, removes staged protected credential copies and pending replacement markers for the server without enumerating or deleting ordinary credentials across access groups. Use this before downgrading to an older plugin version when plain credentials may remain in other access groups. A full delete still requires this flag to be omitted or false. | 9.1.0 |


#### GetSecureCredentialsOptions

| Prop                       | Type                 | Description                                                                                                           | Default           |
| -------------------------- | -------------------- | --------------------------------------------------------------------------------------------------------------------- | ----------------- |
| **`server`**               | <code>string</code>  |                                                                                                                       |                   |
| **`reason`**               | <code>string</code>  | Explanation text shown as the subtitle of the Touch ID prompt. Face ID does not display it. Only for iOS.             |                   |
| **`title`**                | <code>string</code>  | Title for the biometric prompt. Only for Android.                                                                     |                   |
| **`subtitle`**             | <code>string</code>  | Subtitle for the biometric prompt. Only for Android.                                                                  |                   |
| **`description`**          | <code>string</code>  | Description for the biometric prompt. Only for Android.                                                               |                   |
| **`negativeButtonText`**   | <code>string</code>  | Text for the negative/cancel button. Only for Android.                                                                |                   |
| **`maxAttempts`**          | <code>number</code>  | Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5. Only for Android. | <code>1</code>    |
| **`confirmationRequired`** | <code>boolean</code> | Only for Android. See <a href="#biometricoptions">`BiometricOptions.confirmationRequired`</a>.                        | <code>true</code> |


#### IsCredentialsSavedResult

| Prop          | Type                 |
| ------------- | -------------------- |
| **`isSaved`** | <code>boolean</code> |


#### IsCredentialsSavedOptions

| Prop         | Type                |
| ------------ | ------------------- |
| **`server`** | <code>string</code> |


#### SetDataOptions

| Prop                       | Type                                                    | Description                                                                                                                                                                                                                                                         | Default                         | Since |
| -------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------- | ----- |
| **`key`**                  | <code>string</code>                                     | Unique identifier for the stored value. Use a stable app-specific namespace (e.g. `pin`, `session.token`).                                                                                                                                                          |                                 |       |
| **`value`**                | <code>string</code>                                     | Arbitrary string payload. Serialize objects with `JSON.stringify()` before storing. Platform limits apply: Android Keystore-backed encryption works best with payloads under ~8 KB; iOS Keychain practical limits are higher but very large values are discouraged. |                                 |       |
| **`accessControl`**        | <code><a href="#accesscontrol">AccessControl</a></code> | Access control level for the stored value. When set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY, the value is hardware-protected and requires biometric authentication to access via `getSecureData()`.                                                                 | <code>AccessControl.NONE</code> | 8.6.0 |
| **`authValidityDuration`** | <code>number</code>                                     | Only for Android. Ignored on iOS and web. Only meaningful together with `accessControl` set to BIOMETRY_CURRENT_SET or BIOMETRY_ANY.                                                                                                                                | <code>0</code>                  | 8.6.0 |
| **`title`**                | <code>string</code>                                     | Title for the biometric prompt shown while protecting data. Only for Android.                                                                                                                                                                                       | <code>"Protect Data"</code>     | 8.6.0 |
| **`negativeButtonText`**   | <code>string</code>                                     | Text for the negative/cancel button in the biometric prompt. Only for Android.                                                                                                                                                                                      | <code>"Cancel"</code>           | 8.6.0 |
| **`maxAttempts`**          | <code>number</code>                                     | Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5. Only for Android.                                                                                                                                               | <code>1</code>                  |       |
| **`confirmationRequired`** | <code>boolean</code>                                    | Only for Android. Passed to BiometricPrompt when protecting data. See <a href="#biometricoptions">`BiometricOptions.confirmationRequired`</a>.                                                                                                                      | <code>true</code>               |       |


#### StoredData

| Prop        | Type                |
| ----------- | ------------------- |
| **`value`** | <code>string</code> |


#### GetDataOptions

| Prop      | Type                |
| --------- | ------------------- |
| **`key`** | <code>string</code> |


#### GetSecureDataOptions

| Prop                       | Type                 | Description                                                                                                                                                                                              | Default           |
| -------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- |
| **`key`**                  | <code>string</code>  |                                                                                                                                                                                                          |                   |
| **`reason`**               | <code>string</code>  | Explanation text shown as the subtitle of the Touch ID prompt. Face ID does not display it. Only for iOS.                                                                                                |                   |
| **`title`**                | <code>string</code>  | Title for the biometric prompt. Only for Android.                                                                                                                                                        |                   |
| **`subtitle`**             | <code>string</code>  | Subtitle for the biometric prompt. Only for Android.                                                                                                                                                     |                   |
| **`description`**          | <code>string</code>  | Description for the biometric prompt. Only for Android.                                                                                                                                                  |                   |
| **`negativeButtonText`**   | <code>string</code>  | Text for the negative/cancel button. Only for Android.                                                                                                                                                   |                   |
| **`fallbackTitle`**        | <code>string</code>  | Set the text for the fallback button in the authentication dialog. If this property is not specified, the default text is set by the system. Set it to an empty string to hide the button. Only for iOS. |                   |
| **`maxAttempts`**          | <code>number</code>  | Set a maximum number of attempts for biometric authentication. The maximum allowed by Android is 5. Only for Android.                                                                                    | <code>1</code>    |
| **`confirmationRequired`** | <code>boolean</code> | Only for Android. See <a href="#biometricoptions">`BiometricOptions.confirmationRequired`</a>.                                                                                                           | <code>true</code> |


#### DeleteDataOptions

| Prop      | Type                |
| --------- | ------------------- |
| **`key`** | <code>string</code> |


#### IsDataSavedResult

| Prop          | Type                 |
| ------------- | -------------------- |
| **`isSaved`** | <code>boolean</code> |


#### IsDataSavedOptions

| Prop      | Type                |
| --------- | ------------------- |
| **`key`** | <code>string</code> |


### Type Aliases


#### BiometryChangeListener

Callback type for biometry change listener

<code>(result: <a href="#availableresult">AvailableResult</a>): void</code>


### Enums


#### AuthenticationStrength

| Members      | Value          | Description                                                                                                                                                                                      |
| ------------ | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **`NONE`**   | <code>0</code> | No authentication available, even if PIN is available but useFallback = false                                                                                                                    |
| **`STRONG`** | <code>1</code> | Strong authentication: Face ID on iOS, fingerprints on devices that consider fingerprints strong (Android). Note: PIN/pattern/password is NEVER considered STRONG, even when useFallback = true. |
| **`WEAK`**   | <code>2</code> | Weak authentication: Face authentication on Android devices that consider face weak, or PIN/pattern/password if useFallback = true (PIN is always WEAK, never STRONG).                           |


#### BiometryType

| Members                   | Value          |
| ------------------------- | -------------- |
| **`NONE`**                | <code>0</code> |
| **`TOUCH_ID`**            | <code>1</code> |
| **`FACE_ID`**             | <code>2</code> |
| **`FINGERPRINT`**         | <code>3</code> |
| **`FACE_AUTHENTICATION`** | <code>4</code> |
| **`IRIS_AUTHENTICATION`** | <code>5</code> |
| **`MULTIPLE`**            | <code>6</code> |
| **`DEVICE_CREDENTIAL`**   | <code>7</code> |


#### BiometricAuthError

| Members                              | Value           | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Since |
| ------------------------------------ | --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- |
| **`UNKNOWN_ERROR`**                  | <code>0</code>  | Unknown error occurred                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |       |
| **`BIOMETRICS_UNAVAILABLE`**         | <code>1</code>  | Biometrics are unavailable (no hardware or hardware error) Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |       |
| **`USER_LOCKOUT`**                   | <code>2</code>  | User has been locked out due to too many failed attempts Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |       |
| **`BIOMETRICS_NOT_ENROLLED`**        | <code>3</code>  | No biometrics are enrolled on the device Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |       |
| **`USER_TEMPORARY_LOCKOUT`**         | <code>4</code>  | User is temporarily locked out (Android: 30 second lockout) Platform: Android                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |       |
| **`AUTHENTICATION_FAILED`**          | <code>10</code> | Authentication failed (user did not authenticate successfully) Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |       |
| **`APP_CANCEL`**                     | <code>11</code> | App canceled the authentication (iOS only) Platform: iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |       |
| **`INVALID_CONTEXT`**                | <code>12</code> | Invalid context (iOS only) Platform: iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |       |
| **`NOT_INTERACTIVE`**                | <code>13</code> | Authentication was not interactive (iOS only) Platform: iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |       |
| **`PASSCODE_NOT_SET`**               | <code>14</code> | Passcode/PIN is not set on the device Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |       |
| **`SYSTEM_CANCEL`**                  | <code>15</code> | System canceled the authentication (e.g., due to screen lock) Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |       |
| **`USER_CANCEL`**                    | <code>16</code> | User canceled the authentication Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |       |
| **`USER_FALLBACK`**                  | <code>17</code> | User chose to use fallback authentication method Platform: Android, iOS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |       |
| **`NO_PROTECTED_CREDENTIALS_FOUND`** | <code>21</code> | No biometric-protected credentials or data exist for the requested server or key. Platform: Android, iOS (`getSecureCredentials()`, `getSecureData()`). Thrown when `getSecureCredentials()` or `getSecureData()` is called but nothing was stored with `accessControl` BIOMETRY_CURRENT_SET or BIOMETRY_ANY — for example after deletion, a fresh install, or items removed from the secure enclave after biometric enrollment changes. Rejection message differs by platform and method: - `getSecureCredentials()`: Android `No protected credentials found`, iOS `No protected credentials found for server` - `getSecureData()`: Android `No protected data found`, iOS `No protected data found for key` | 8.4.0 |


#### AccessControl

| Members                    | Value          | Description                                                                                                                                                                                                                   |
| -------------------------- | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`NONE`**                 | <code>0</code> | No biometric protection. <a href="#credentials">Credentials</a> are accessible without authentication. This is the default behavior for backward compatibility.                                                               |
| **`BIOMETRY_CURRENT_SET`** | <code>1</code> | Biometric authentication required for credential access. Credentials are invalidated if biometrics change (e.g., new fingerprint enrolled). More secure but credentials are lost if user modifies their biometric enrollment. |
| **`BIOMETRY_ANY`**         | <code>2</code> | Biometric authentication required for credential access. Credentials survive new biometric enrollment (e.g., adding a new fingerprint). More lenient — recommended for most apps.                                             |

</docgen-api>
## Face ID (iOS)

To use FaceID Make sure to provide a value for NSFaceIDUsageDescription, otherwise your app may crash on iOS devices with FaceID.

This value is just the reason for using FaceID. You can add something like the following example to App/info.plist:

```xml
<key>NSFaceIDUsageDescription</key>
<string>For an easier and faster log in.</string>
```

## Biometric (Android)

To use android's BiometricPrompt api you must add the following permission to your AndroidManifest.xml:

```xml
<uses-permission android:name="android.permission.USE_BIOMETRIC">
```

### Important Note About biometryType on Android

The `biometryType` field indicates what biometric hardware is present, but **hardware presence does not guarantee availability**. Some Android devices report face authentication hardware but don't make it available to apps.

**Always use `isAvailable` for logic decisions**, not `biometryType`. The `biometryType` field should only be used for display purposes (e.g., showing "Use Face ID" vs "Use Fingerprint" in your UI).

## Web Platform

This plugin provides a dummy implementation for in-browser development and testing. On web:
- `isAvailable()` returns `{ isAvailable: true, ... }` simulating biometric availability
- `addListener()` returns a no-op handle
- `verifyIdentity()` always succeeds (no actual authentication)
- Credential methods use in-memory storage (credentials stored in a Map, cleared on page refresh)

This allows you to develop and test your app in the browser without errors. Note that real biometric authentication is only available on iOS and Android platforms.

## Contributors

[Jonthia](https://github.com/jonthia)
[QliQ.dev](https://github.com/qliqdev)
[Brian Weasner](https://github.com/brian-weasner)
[Mohamed Diarra](https://github.com/mohdiarra)
### Want to Contribute?

Learn about contributing [HERE](./CONTRIBUTING.md)

## Notes

Hasn't been tested on Android API level 22 or lower.

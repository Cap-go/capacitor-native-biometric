import { WebPlugin } from '@capacitor/core';
import type { PluginListenerHandle } from '@capacitor/core';

import type {
  NativeBiometricPlugin,
  AvailableResult,
  BiometricOptions,
  GetCredentialOptions,
  GetSecureCredentialsOptions,
  SetCredentialOptions,
  SetCredentialsResult,
  SetDataResult,
  DeleteCredentialOptions,
  IsCredentialsSavedOptions,
  IsCredentialsSavedResult,
  SetDataOptions,
  GetDataOptions,
  GetSecureDataOptions,
  DeleteDataOptions,
  IsDataSavedOptions,
  IsDataSavedResult,
  StoredData,
  Credentials,
  BiometryChangeListener,
} from './definitions';
import { BiometryType, AuthenticationStrength, KeySecurityLevel } from './definitions';

export class NativeBiometricWeb extends WebPlugin implements NativeBiometricPlugin {
  /**
   * In-memory credential storage for browser development/testing.
   * Credentials are stored temporarily and cleared on page refresh.
   * This is NOT secure storage and should only be used for development purposes.
   */
  private credentialStore: Map<string, Credentials> = new Map();
  private dataStore: Map<string, string> = new Map();

  constructor() {
    super();
  }

  isAvailable(): Promise<AvailableResult> {
    // Web platform: return a dummy implementation for development/testing
    // Using TOUCH_ID as a generic placeholder for simulated biometric authentication
    return Promise.resolve({
      isAvailable: true,
      authenticationStrength: AuthenticationStrength.STRONG,
      biometryType: BiometryType.TOUCH_ID,
      deviceIsSecure: true,
      strongBiometryIsAvailable: true,
    });
  }

  async addListener(_eventName: 'biometryChange', _listener: BiometryChangeListener): Promise<PluginListenerHandle> {
    // Web platform: no-op, but return a valid handle
    return {
      remove: async () => {
        // Nothing to remove on web
      },
    };
  }

  verifyIdentity(_options?: BiometricOptions): Promise<void> {
    console.log('verifyIdentity (dummy implementation)');
    // Dummy implementation: always succeeds for browser testing
    return Promise.resolve();
  }

  getCredentials(_options: GetCredentialOptions): Promise<Credentials> {
    console.log('getCredentials (dummy implementation)', { server: _options.server });
    const credentials = this.credentialStore.get(_options.server);
    if (!credentials) {
      throw new Error('No credentials found for the specified server');
    }
    return Promise.resolve(credentials);
  }

  getSecureCredentials(_options: GetSecureCredentialsOptions): Promise<Credentials> {
    console.log('getSecureCredentials (dummy implementation)', { server: _options.server });
    const credentials = this.credentialStore.get(_options.server);
    if (!credentials) {
      throw new Error('No credentials found for the specified server');
    }
    return Promise.resolve(credentials);
  }

  setCredentials(_options: SetCredentialOptions): Promise<SetCredentialsResult> {
    console.log('setCredentials (dummy implementation)', { server: _options.server });
    // Dummy implementation: store in memory
    this.credentialStore.set(_options.server, {
      username: _options.username,
      password: _options.password,
    });
    const accessControl = _options.accessControl ?? 0;
    if (accessControl > 0) {
      return Promise.resolve({ keySecurityLevel: KeySecurityLevel.SOFTWARE });
    }
    return Promise.resolve({});
  }

  deleteCredentials(_options: DeleteCredentialOptions): Promise<void> {
    console.log('deleteCredentials (dummy implementation)', { server: _options.server });
    // Dummy implementation: remove from in-memory store
    this.credentialStore.delete(_options.server);
    return Promise.resolve();
  }

  isCredentialsSaved(_options: IsCredentialsSavedOptions): Promise<IsCredentialsSavedResult> {
    console.log('isCredentialsSaved (dummy implementation)', { server: _options.server });
    // Dummy implementation: check in-memory store
    return Promise.resolve({ isSaved: this.credentialStore.has(_options.server) });
  }

  setData(_options: SetDataOptions): Promise<SetDataResult> {
    console.log('setData (dummy implementation)', { key: _options.key });
    this.dataStore.set(_options.key, _options.value);
    const accessControl = _options.accessControl ?? 0;
    if (accessControl > 0) {
      return Promise.resolve({ keySecurityLevel: KeySecurityLevel.SOFTWARE });
    }
    return Promise.resolve({});
  }

  getData(_options: GetDataOptions): Promise<StoredData> {
    console.log('getData (dummy implementation)', { key: _options.key });
    const value = this.dataStore.get(_options.key);
    if (value === undefined) {
      throw new Error('No data found for the specified key');
    }
    return Promise.resolve({ value });
  }

  getSecureData(_options: GetSecureDataOptions): Promise<StoredData> {
    console.log('getSecureData (dummy implementation)', { key: _options.key });
    const value = this.dataStore.get(_options.key);
    if (value === undefined) {
      throw new Error('No protected data found for the specified key');
    }
    return Promise.resolve({ value });
  }

  deleteData(_options: DeleteDataOptions): Promise<void> {
    console.log('deleteData (dummy implementation)', { key: _options.key });
    this.dataStore.delete(_options.key);
    return Promise.resolve();
  }

  isDataSaved(_options: IsDataSavedOptions): Promise<IsDataSavedResult> {
    console.log('isDataSaved (dummy implementation)', { key: _options.key });
    return Promise.resolve({ isSaved: this.dataStore.has(_options.key) });
  }

  async getPluginVersion(): Promise<{ version: string }> {
    return { version: 'web' };
  }
}

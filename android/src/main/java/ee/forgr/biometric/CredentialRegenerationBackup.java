package ee.forgr.biometric;

import android.content.SharedPreferences;
import java.security.GeneralSecurityException;

/**
 * Snapshot of a protected credential entry before its Keystore key is replaced for a new access-control model.
 * Restores ciphertext and key-configuration preferences so a failed replacement can leave the earlier value readable.
 */
final class CredentialRegenerationBackup {

    final String ciphertext;
    final int accessControl;
    final int validityDuration;
    final int authScheme;
    final boolean authSchemePresent;

    CredentialRegenerationBackup(String ciphertext, int accessControl, int validityDuration, int authScheme, boolean authSchemePresent) {
        this.ciphertext = ciphertext;
        this.accessControl = accessControl;
        this.validityDuration = validityDuration;
        this.authScheme = authScheme;
        this.authSchemePresent = authSchemePresent;
    }

    static CredentialRegenerationBackup capture(SharedPreferences prefs, String server) throws GeneralSecurityException {
        String authSchemeKey = SecureCredentialPreferences.authSchemeKey(server);
        return new CredentialRegenerationBackup(
            ProtectedCredentialPreferences.readStoredPayload(prefs, server),
            ProtectedCredentialPreferences.readMetadataInt(prefs, SecureCredentialPreferences.accessControlKey(server), 0),
            ProtectedCredentialPreferences.readMetadataInt(prefs, SecureCredentialPreferences.validityKey(server), 0),
            ProtectedCredentialPreferences.readMetadataInt(prefs, authSchemeKey, 0),
            prefs.contains(authSchemeKey)
        );
    }

    void restorePreferences(SharedPreferences prefs, String server) {
        SharedPreferences.Editor editor = prefs.edit();
        if (ciphertext != null) {
            editor.putString("secure_" + server, ciphertext);
        } else {
            editor.remove("secure_" + server);
        }
        editor.putInt(SecureCredentialPreferences.accessControlKey(server), accessControl);
        editor.putInt(SecureCredentialPreferences.validityKey(server), validityDuration);
        if (authSchemePresent) {
            editor.putInt(SecureCredentialPreferences.authSchemeKey(server), authScheme);
        } else {
            editor.remove(SecureCredentialPreferences.authSchemeKey(server));
        }
        editor.apply();
    }

    boolean hasRecoverableCiphertext() {
        return ciphertext != null;
    }

    /**
     * False when another write (such as a plain save) changed preferences after this backup was taken, so restoring
     * protected ciphertext and key metadata would overwrite the live value.
     */
    boolean canRestorePreferences(SharedPreferences prefs, String server) {
        if (
            prefs.contains(LegacyItemCleanup.credentialUsernameKey(server)) &&
            prefs.contains(LegacyItemCleanup.credentialPasswordKey(server))
        ) {
            return false;
        }
        String currentStoredPayload;
        try {
            currentStoredPayload = ProtectedCredentialPreferences.readStoredPayload(prefs, server);
        } catch (GeneralSecurityException e) {
            return false;
        }
        if (!java.util.Objects.equals(currentStoredPayload, ciphertext)) {
            if (ciphertext != null || currentStoredPayload != null) {
                return false;
            }
        }
        return metadataSnapshotMatches(prefs, server);
    }

    private boolean metadataSnapshotMatches(SharedPreferences prefs, String server) {
        try {
            if (
                ProtectedCredentialPreferences.readMetadataInt(prefs, SecureCredentialPreferences.accessControlKey(server), 0) !=
                accessControl
            ) {
                return false;
            }
            if (
                ProtectedCredentialPreferences.readMetadataInt(prefs, SecureCredentialPreferences.validityKey(server), 0) !=
                validityDuration
            ) {
                return false;
            }
            boolean authSchemeKeyPresent = prefs.contains(SecureCredentialPreferences.authSchemeKey(server));
            if (authSchemePresent != authSchemeKeyPresent) {
                return false;
            }
            if (
                authSchemePresent &&
                ProtectedCredentialPreferences.readMetadataInt(prefs, SecureCredentialPreferences.authSchemeKey(server), 0) != authScheme
            ) {
                return false;
            }
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }
}

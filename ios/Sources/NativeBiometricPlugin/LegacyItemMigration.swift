import Foundation

/// Keeps a single copy of each stored secret when it moves to a biometric-protected item.
enum LegacyItemMigration {
    /// Writes the protected item, then removes the plain item.
    /// If the plain item cannot be removed, the protected item is rolled back so that exactly one copy remains.
    static func replaceLegacy(
        storeProtected: () throws -> Void,
        deleteProtected: () throws -> Void,
        deleteLegacy: () throws -> Void
    ) throws {
        try storeProtected()
        do {
            try deleteLegacy()
        } catch {
            try? deleteProtected()
            throw error
        }
    }

    /// Read path: when a protected copy exists, removes the plain copy.
    /// Returns true when a protected copy exists, so the plain read must fail even if the removal did not succeed.
    static func removeLegacyIfProtected(
        protectedExists: () -> Bool,
        deleteLegacy: () throws -> Void
    ) -> Bool {
        guard protectedExists() else { return false }
        try? deleteLegacy()
        return true
    }
}

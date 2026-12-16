import Foundation

/// Keeps a single copy of each stored secret when it moves to a biometric-protected item.
enum LegacyItemMigration {
    /// Result of the first protected write attempt, which never removes anything.
    enum ProtectedAdd {
        /// The new item was added next to the existing items.
        case added
        /// An earlier item already sits at the same slot, so the new value could not be added yet.
        case slotOccupied
    }

    /// Writes a protected item, then removes the plain item and the protected items it supersedes.
    /// Protected values cannot be read back without a biometric prompt, so they cannot be copied and restored.
    /// Every step that cannot be undone therefore runs before an earlier protected item is replaced:
    /// - added: the new item sits next to the earlier ones. If removing the plain item or a superseded item fails,
    ///   only the new item is removed again and the earlier protected items stay.
    /// - slotOccupied: the earlier item at the same slot stays until the plain item and the superseded items are
    ///   gone, and it is replaced last. A failure before that leaves it in place and stores nothing new.
    static func replaceLegacy(
        addProtected: () throws -> ProtectedAdd,
        removeAddedProtected: () throws -> Void,
        deleteLegacy: () throws -> Void,
        deleteSupersededProtected: () throws -> Void,
        replaceOccupiedSlot: () throws -> Void
    ) throws {
        switch try addProtected() {
        case .added:
            do {
                try deleteLegacy()
                try deleteSupersededProtected()
            } catch {
                try? removeAddedProtected()
                throw error
            }
        case .slotOccupied:
            try deleteLegacy()
            try deleteSupersededProtected()
            try replaceOccupiedSlot()
        }
    }

    /// Read path: when a protected copy exists, removes the plain copy.
    /// Returns true when a protected copy exists, so the plain read must fail even if the removal did not succeed.
    /// When the existence check itself fails, its error is rethrown and the plain copy is not touched.
    static func removeLegacyIfProtected(
        protectedExists: () throws -> Bool,
        deleteLegacy: () throws -> Void
    ) rethrows -> Bool {
        guard try protectedExists() else { return false }
        try? deleteLegacy()
        return true
    }
}

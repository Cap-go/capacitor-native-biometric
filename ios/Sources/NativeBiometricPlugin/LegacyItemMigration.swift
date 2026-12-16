import Foundation

/// Keeps a single copy of each stored secret when it moves to a biometric-protected item.
enum LegacyItemMigration {
    /// Result of the first protected write attempt, which never removes anything.
    enum ProtectedAdd {
        /// The new item was added next to the existing items.
        case added
        /// An earlier item already sits at the same slot, so the new value could not be added there yet.
        case slotOccupied
    }

    /// Writes a protected item, then removes the plain item and the protected items it supersedes.
    /// Protected values cannot be read back without a biometric prompt, so they cannot be copied and restored.
    /// The invariant is that the new value is stored before anything is removed, so a protected copy exists at every
    /// step, and that the call only succeeds once the plain copy is gone:
    /// - added: the new item sits next to the earlier ones. If removing the plain item or a superseded item fails,
    ///   only the new item is removed again and the earlier protected items stay.
    /// - slotOccupied: the new value is first stored as a staged copy next to the earlier item. Then the plain item,
    ///   the superseded items and the earlier item are removed; a failure there removes only the staged copy. Last,
    ///   the value moves from the staged copy to the slot. If that add fails, the staged copy stays as the stored
    ///   value, reads find it, and the next write replaces it.
    static func replaceLegacy(
        addProtected: () throws -> ProtectedAdd,
        removeAddedProtected: () throws -> Void,
        deleteLegacy: () throws -> Void,
        deleteSupersededProtected: (_ stagedInUse: Bool) throws -> Void,
        addStaged: () throws -> Void,
        removeStaged: () throws -> Void,
        deleteOccupiedSlot: () throws -> Void,
        addToSlot: () throws -> Void
    ) throws {
        switch try addProtected() {
        case .added:
            do {
                try deleteLegacy()
                try deleteSupersededProtected(false)
            } catch {
                try? removeAddedProtected()
                throw error
            }
        case .slotOccupied:
            try addStaged()
            do {
                try deleteLegacy()
                try deleteSupersededProtected(true)
                try deleteOccupiedSlot()
            } catch {
                try? removeStaged()
                throw error
            }
            if (try? addToSlot()) != nil {
                try? removeStaged()
            }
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

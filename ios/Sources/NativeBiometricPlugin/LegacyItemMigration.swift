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
    /// step, that the call only succeeds once the plain copy is gone, and that the new value is only removed again
    /// while another copy is known to remain:
    /// - added: the new item sits next to the earlier ones. The superseded items are listed before anything is
    ///   removed. If listing or removing the plain item fails, only the new item is removed and nothing else changed.
    ///   If removing a listed item fails, that item is still stored (an earlier protected copy, which already took
    ///   precedence over the plain copy), so removing the new item never removes the only copy. When nothing was
    ///   listed, no step can fail after the plain item is removed, so a value that only had a plain copy is never lost.
    /// - slotOccupied: the new value is first stored as a staged copy next to the earlier item. Then the superseded
    ///   items are listed and the plain item, the superseded items and the earlier item are removed; a failure there
    ///   removes only the staged copy, and the earlier item at the slot is still stored. Last, the value moves from
    ///   the staged copy to the slot. If that add fails, the staged copy stays as the stored value, reads find it, and
    ///   the next write replaces it.
    static func replaceLegacy(
        addProtected: () throws -> ProtectedAdd,
        removeAddedProtected: () throws -> Void,
        deleteLegacy: () throws -> Void,
        supersededProtected: (_ stagedInUse: Bool) throws -> [String],
        deleteSuperseded: (String) throws -> Void,
        addStaged: () throws -> Void,
        removeStaged: () throws -> Void,
        deleteOccupiedSlot: () throws -> Void,
        addToSlot: () throws -> Void
    ) throws {
        switch try addProtected() {
        case .added:
            do {
                let superseded = try supersededProtected(false)
                try deleteLegacy()
                for item in superseded { try deleteSuperseded(item) }
            } catch {
                try? removeAddedProtected()
                throw error
            }
        case .slotOccupied:
            try addStaged()
            do {
                let superseded = try supersededProtected(true)
                try deleteLegacy()
                for item in superseded { try deleteSuperseded(item) }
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

    /// Plain write path: writes the plain value, then removes the protected copy so the latest write is the one read.
    /// The previous plain value is read first (plain items need no prompt) and a failed read fails the call before
    /// anything changes. If removing the protected copy fails, the previous plain value is put back (or the new one
    /// removed when there was none) and the error is rethrown, so a rejected call leaves the stored values as they
    /// were. The protected copy is never removed before the plain write has succeeded.
    static func writePlainReplacingProtected<Value>(
        previousPlain: () throws -> Value?,
        writePlain: () throws -> Void,
        deleteProtected: () throws -> Void,
        restorePlain: (Value?) throws -> Void
    ) throws {
        let previous = try previousPlain()
        try writePlain()
        do {
            try deleteProtected()
        } catch {
            try? restorePlain(previous)
            throw error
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

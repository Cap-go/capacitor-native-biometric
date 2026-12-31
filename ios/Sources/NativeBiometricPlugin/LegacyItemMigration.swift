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

    /// Writes a protected item, then removes the protected items it supersedes and the plain item.
    /// Protected values cannot be read back without a biometric prompt, so they cannot be copied and restored.
    /// Rollback is attempted before any irreversible removal. Once a superseded protected item or occupied slot is
    /// retired, a later failure (such as deleting the plain row) leaves the new protected credential in place.
    /// The invariant is that the new value is stored before anything is removed, so a protected copy exists at every
    /// step, that the call only succeeds once the plain copy is gone, and that the new value is only removed again
    /// while nothing that cannot be restored has been removed. The plain item is removed last, so a failure while
    /// retiring protected items never costs the independently readable plain copy:
    /// - added: the new item sits next to the earlier ones. The superseded items are listed, then removed one by one,
    ///   then the plain item is removed. If the listing, the first removal or (with nothing retired) the plain removal
    ///   fails, only the new item is removed and nothing else changed. Once a superseded item is gone, the new item is
    ///   the newest protected copy and stays: the call rejects, the write is recoverable by repeating it, and the
    ///   remaining items are retired by that retry.
    /// - slotOccupied: the new value is first stored as a staged copy next to the earlier item. Then the superseded
    ///   items, the occupied canonical row and the plain item are removed in that order. A failure there removes only
    ///   the staged copy when nothing irrecoverable was removed yet; once the occupied slot or a superseded item is
    ///   gone, the staged copy stays as the newest readable protected value. Last, the value moves from the staged copy
    ///   to the slot. If that add fails, the staged copy stays as the stored value, reads find it, and the next write
    ///   replaces it.
    // swiftlint:disable:next function_parameter_count
    static func replaceLegacy(
        addProtected: () throws -> ProtectedAdd,
        removeAddedProtected: () throws -> Void,
        deleteLegacy: (inout Bool) throws -> Void,
        supersededProtected: (_ stagedInUse: Bool) throws -> [String],
        deleteSuperseded: (String) throws -> Bool,
        addStaged: () throws -> Void,
        removeStaged: (_ isRollback: Bool) throws -> Void,
        deleteOccupiedSlot: () throws -> Bool,
        addToSlot: () throws -> Void
    ) throws {
        switch try addProtected() {
        case .added:
            var retired = 0
            var legacyRemoved = false
            do {
                let superseded = try supersededProtected(false)
                for item in superseded {
                    if try deleteSuperseded(item) {
                        retired += 1
                    }
                }
                try deleteLegacy(&legacyRemoved)
            } catch {
                if retired == 0 {
                    if legacyRemoved {
                        throw PartialCleanup(underlying: error)
                    }
                    do {
                        try removeAddedProtected()
                    } catch let rollbackError {
                        throw ProtectedWriteRollbackFailed(cleanupError: error, rollbackError: rollbackError)
                    }
                }
                throw error
            }
        case .slotOccupied:
            try addStaged()
            var retired = 0
            var legacyRemoved = false
            do {
                let superseded = try supersededProtected(true)
                for item in superseded {
                    if try deleteSuperseded(item) {
                        retired += 1
                    }
                }
                if try deleteOccupiedSlot() {
                    retired += 1
                }
                try deleteLegacy(&legacyRemoved)
            } catch {
                if retired == 0 {
                    if legacyRemoved {
                        throw PartialCleanup(underlying: error)
                    }
                    do {
                        try removeStaged(true)
                    } catch let rollbackError {
                        throw ProtectedWriteRollbackFailed(cleanupError: error, rollbackError: rollbackError)
                    }
                }
                throw error
            }
            do {
                try addToSlot()
                try removeStaged(false)
            } catch {
                // The staged copy stays readable when the final move to the canonical slot fails, so the write still
                // succeeds. Logged so a leftover staged copy can be diagnosed; the next write replaces it.
                NSLog("NativeBiometric: final move of the staged protected copy failed, staged copy kept: %@", error.localizedDescription)
            }
        }
    }

    /// Raised when protected cleanup removed at least one protected item and then failed. The removed items cannot be
    /// restored, so the plain write is not undone: it is the newest value, and repeating the write finishes the cleanup.
    struct PartialCleanup: LocalizedError {
        let underlying: Error
        var errorDescription: String? {
            return "Removing the earlier protected copies stopped part way (\(underlying.localizedDescription)). Repeat the write to finish."
        }
    }

    /// Raised when a protected write could not be rolled back after an earlier step failed.
    struct ProtectedWriteRollbackFailed: LocalizedError {
        let cleanupError: Error
        let rollbackError: Error
        var errorDescription: String? {
            return "The protected write failed (\(cleanupError.localizedDescription)) and the new protected copy could not be removed (\(rollbackError.localizedDescription))"
        }
    }

    /// Raised when protected cleanup failed and the plain write could not be undone either, so storage changed.
    struct RollbackFailed: LocalizedError {
        let cleanupError: Error
        let rollbackError: Error
        var errorDescription: String? {
            return "Removing the protected copy failed (\(cleanupError.localizedDescription)) and the plain write could not be undone (\(rollbackError.localizedDescription))"
        }
    }

    /// Plain write path: writes the plain value, then removes the protected copy so the latest write is the one read.
    /// writePlain returns the exact undo of what it changed (restoring the one row it updated, or removing the one row
    /// it added), so an undo never touches other rows. The write itself fails before anything changes when the earlier
    /// plain state cannot be read. If removing the protected copy fails before anything was removed, the undo runs and
    /// the error is rethrown, so a rejected call leaves the stored values as they were. A failing undo is reported as
    /// RollbackFailed, never silently. If the cleanup already removed protected items (PartialCleanup), undoing the
    /// plain write would not restore the earlier state, so it is kept and the partial cleanup is reported as such.
    /// The protected copy is never removed before the plain write has succeeded.
    static func writePlainReplacingProtected(
        writePlain: () throws -> (() throws -> Void),
        deleteProtected: () throws -> Void
    ) throws {
        let undo = try writePlain()
        do {
            try deleteProtected()
        } catch let partial as PartialCleanup {
            throw partial
        } catch {
            do {
                try undo()
            } catch let rollbackError {
                throw RollbackFailed(cleanupError: error, rollbackError: rollbackError)
            }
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

import LocalAuthentication
import Security
import XCTest
@testable import NativeBiometricPlugin

// Keychain scenario suites are kept together per subject; their size is not a code smell here.
// swiftlint:disable type_body_length file_length

final class LegacyItemMigrationTests: XCTestCase {

    private struct StepError: Error {}

    private func runReplace(
        add: LegacyItemMigration.ProtectedAdd,
        superseded: [String] = ["old"],
        failAt failing: String? = nil
    ) -> (steps: [String], threw: Bool) {
        var steps: [String] = []
        func step(_ name: String) throws {
            steps.append(name)
            if name == failing { throw StepError() }
        }
        do {
            try LegacyItemMigration.replaceLegacy(
                addProtected: { try step("add"); return add },
                removeAddedProtected: { try step("removeAdded") },
                deleteLegacy: { _ in try step("deleteLegacy") },
                supersededProtected: { stagedInUse in
                    try step(stagedInUse ? "listSupersededKeepStaged" : "listSuperseded")
                    return superseded
                },
                deleteSuperseded: { item in try step("delete:" + item); return true },
                addStaged: { try step("addStaged") },
                removeStaged: { _ in try step("removeStaged") },
                deleteOccupiedSlot: { try step("deleteSlot"); return true },
                addToSlot: { try step("addToSlot") }
            )
            return (steps, false)
        } catch {
            return (steps, true)
        }
    }

    func testPlainItemIsRemovedLastAfterProtectedWrite() {
        let result = runReplace(add: .added)
        XCTAssertFalse(result.threw)
        XCTAssertEqual(result.steps, ["add", "listSuperseded", "delete:old", "deleteLegacy"])
    }

    func testFailedProtectedWriteKeepsPlainItemUntouched() {
        let result = runReplace(add: .added, failAt: "add")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add"])
    }

    func testFailedPlainRemovalWithNothingRetiredRemovesOnlyTheAddedItem() {
        let result = runReplace(add: .added, superseded: [], failAt: "deleteLegacy")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "listSuperseded", "deleteLegacy", "removeAdded"])
    }

    func testFailedPlainRemovalAfterRetiringKeepsTheNewItem() {
        // The earlier protected item is gone, so the new item is the newest protected copy and stays.
        let result = runReplace(add: .added, failAt: "deleteLegacy")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "listSuperseded", "delete:old", "deleteLegacy"])
    }

    func testFailedSupersededLookupRemovesTheAddedItemBeforeAnythingIsRemoved() {
        let result = runReplace(add: .added, superseded: [], failAt: "listSuperseded")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "listSuperseded", "removeAdded"])
    }

    func testValueWithOnlyAPlainCopyKeepsTheNewItemOnceThePlainItemIsRemoved() {
        let result = runReplace(add: .added, superseded: [])
        XCTAssertFalse(result.threw)
        XCTAssertEqual(result.steps, ["add", "listSuperseded", "deleteLegacy"])
    }

    func testResolveProtectedCredentialWriteAccessGroupPrefersPlainGroup() {
        let groupA = "TEAMAPP.group-a"
        let groupB = "TEAMAPP.group-b"
        let canonicalB: [String: Any] = [kSecAttrAccessGroup as String: groupB]
        let resolved = NativeBiometricPlugin.resolveProtectedCredentialWriteAccessGroup(
            plainCredentialAccessGroup: groupA,
            intendedWriteGroup: groupA,
            canonicalSlot: (errSecSuccess, canonicalB),
            stagedSlot: (errSecItemNotFound, nil),
            defaultAccessGroup: groupA
        )
        XCTAssertEqual(resolved, groupA)
    }

    func testResolveProtectedCredentialWriteAccessGroupIgnoresCanonicalOutsideIntendedGroup() {
        let groupA = "TEAMAPP.group-a"
        let groupB = "TEAMAPP.group-b"
        let canonicalB: [String: Any] = [kSecAttrAccessGroup as String: groupB]
        let resolved = NativeBiometricPlugin.resolveProtectedCredentialWriteAccessGroup(
            plainCredentialAccessGroup: nil,
            intendedWriteGroup: groupA,
            canonicalSlot: (errSecSuccess, canonicalB),
            stagedSlot: (errSecItemNotFound, nil),
            defaultAccessGroup: groupA
        )
        XCTAssertEqual(resolved, groupA)
    }

    func testSlotLookupScopedToProtectedWriteGroupTreatsForeignGroupAsAbsent() {
        let groupA = "TEAMAPP.group-a"
        let groupB = "TEAMAPP.group-b"
        let canonicalB: [String: Any] = [kSecAttrAccessGroup as String: groupB]
        let scoped = NativeBiometricPlugin.slotLookupScopedToProtectedWriteGroup(
            (errSecSuccess, canonicalB),
            writeGroup: groupA,
            defaultAccessGroup: groupA
        )
        XCTAssertEqual(scoped.status, errSecItemNotFound)
        XCTAssertNil(scoped.attributes)
    }

    func testPlainDataLegacyForeignProtectedScopePolicy() {
        let defaultGroup = NativeBiometricPlugin.resolveDefaultProtectedCredentialAccessGroup()
            ?? "TEAMAPP.legacy-plain-data-scope"
        let foreignGroup = "\(defaultGroup).foreign"
        XCTAssertFalse(
            NativeBiometricPlugin.plainDataProtectedAffectsPlainRead(
                plainRowAccessGroup: nil,
                plainRowPresent: true,
                protectedCanonicalAccessGroup: foreignGroup,
                protectedExists: true,
                defaultAccessGroup: defaultGroup
            )
        )
        XCTAssertTrue(
            NativeBiometricPlugin.plainDataProtectedAffectsPlainRead(
                plainRowAccessGroup: nil,
                plainRowPresent: false,
                protectedCanonicalAccessGroup: nil,
                protectedExists: true,
                defaultAccessGroup: defaultGroup
            )
        )
    }

    func testProtectedCredentialWriteScopedSlotLookupLeavesOtherAccessGroupRowUntouched() {
        let groupA = "TEAMAPP.group-a"
        let groupB = "TEAMAPP.group-b"
        let defaultCanonical: [String: Any] = [kSecAttrAccessGroup as String: groupA, kSecAttrAccount as String: "bob"]
        let foreignCanonical: [String: Any] = [kSecAttrAccessGroup as String: groupB, kSecAttrAccount as String: "bob"]
        let stagedForeign: [String: Any] = [
            kSecAttrAccessGroup as String: groupB,
            kSecAttrAccount as String: KeychainItemOwner.stagedAccount("bob"),
            kSecAttrGeneric as String: KeychainItemOwner.stagedCredentialsTag
        ]
        let scopedDefault = NativeBiometricPlugin.slotLookupScopedToProtectedWriteGroup(
            (errSecSuccess, defaultCanonical),
            writeGroup: groupA,
            defaultAccessGroup: groupA
        )
        let scopedForeign = NativeBiometricPlugin.slotLookupScopedToProtectedWriteGroup(
            (errSecSuccess, foreignCanonical),
            writeGroup: groupA,
            defaultAccessGroup: groupA
        )
        let scopedStagedForeign = NativeBiometricPlugin.slotLookupScopedToProtectedWriteGroup(
            (errSecSuccess, stagedForeign),
            writeGroup: groupA,
            defaultAccessGroup: groupA
        )
        XCTAssertEqual(scopedDefault.status, errSecSuccess)
        XCTAssertEqual(scopedForeign.status, errSecItemNotFound)
        XCTAssertEqual(scopedStagedForeign.status, errSecItemNotFound)
    }

    func testFailedFirstSupersededRemovalLeavesThePlainItemAndRemovesTheAddedItem() {
        // The plain item is only touched after the protected items are retired, so it is never lost to this failure.
        let result = runReplace(add: .added, superseded: ["a", "b"], failAt: "delete:a")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "listSuperseded", "delete:a", "removeAdded"])
    }

    func testFailedLaterSupersededRemovalKeepsTheNewItemAndThePlainItem() {
        let result = runReplace(add: .added, superseded: ["a", "b"], failAt: "delete:b")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "listSuperseded", "delete:a", "delete:b"])
    }

    // Occupied slot: the new value is stored as a staged copy before anything is removed.

    private let occupiedSuccess = [
        "add", "addStaged", "listSupersededKeepStaged", "delete:old", "deleteSlot", "deleteLegacy", "addToSlot", "removeStaged"
    ]

    func testOccupiedSlotIsReplacedOnlyAfterTheNewValueIsStaged() {
        let result = runReplace(add: .slotOccupied)
        XCTAssertFalse(result.threw)
        XCTAssertEqual(result.steps, occupiedSuccess)
    }

    func testFailedStagedWriteRemovesNothing() {
        let result = runReplace(add: .slotOccupied, failAt: "addStaged")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged"])
    }

    func testOccupiedSlotIsKeptWhenSupersededLookupFails() {
        let result = runReplace(add: .slotOccupied, failAt: "listSupersededKeepStaged")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "listSupersededKeepStaged", "removeStaged"])
    }

    func testOccupiedSlotIsKeptWhenSupersededRemovalFails() {
        let result = runReplace(add: .slotOccupied, failAt: "delete:old")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "listSupersededKeepStaged", "delete:old", "removeStaged"])
    }

    func testOccupiedSlotIsKeptWhenPlainRemovalFails() {
        let result = runReplace(add: .slotOccupied, failAt: "deleteLegacy")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "listSupersededKeepStaged", "delete:old", "deleteSlot", "deleteLegacy"])
    }

    func testOccupiedSlotIsKeptWhenItsRemovalFails() {
        let result = runReplace(add: .slotOccupied, failAt: "deleteSlot")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(
            result.steps,
            ["add", "addStaged", "listSupersededKeepStaged", "delete:old", "deleteSlot"]
        )
    }

    func testOccupiedSlotDeletionFailureKeepsPlainWithoutOtherProtectedRows() {
        let result = runReplace(add: .slotOccupied, superseded: [], failAt: "deleteSlot")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "listSupersededKeepStaged", "deleteSlot", "removeStaged"])
    }

    func testFailedAddedProtectedRollbackIsReported() {
        struct RollbackFail: Error {}
        var removeAddedCalled = false
        do {
            try LegacyItemMigration.replaceLegacy(
                addProtected: { .added },
                removeAddedProtected: {
                    removeAddedCalled = true
                    throw RollbackFail()
                },
                deleteLegacy: { _ in throw StepError() },
                supersededProtected: { _ in [] },
                deleteSuperseded: { _ in false },
                addStaged: {},
                removeStaged: { _ in },
                deleteOccupiedSlot: { false },
                addToSlot: {}
            )
            XCTFail("expected throw")
        } catch let error as LegacyItemMigration.ProtectedWriteRollbackFailed {
            XCTAssertTrue(error.cleanupError is StepError)
            XCTAssertTrue(error.rollbackError is RollbackFail)
            XCTAssertTrue(removeAddedCalled)
        } catch {
            XCTFail("unexpected error \(error)")
        }
    }

    func testPartialCleanupWhenLegacyRemovedBeforeDeleteLegacyFails() {
        do {
            try LegacyItemMigration.replaceLegacy(
                addProtected: { .added },
                removeAddedProtected: { XCTFail("should not roll back protected add") },
                deleteLegacy: { removed in
                    removed = true
                    throw StepError()
                },
                supersededProtected: { _ in [] },
                deleteSuperseded: { _ in false },
                addStaged: {},
                removeStaged: { _ in },
                deleteOccupiedSlot: { false },
                addToSlot: {}
            )
            XCTFail("expected throw")
        } catch let error as LegacyItemMigration.PartialCleanup {
            XCTAssertTrue(error.underlying is StepError)
        } catch {
            XCTFail("unexpected error \(error)")
        }
    }

    func testFailedStagedRollbackIsReportedOnOccupiedSlotPath() {
        struct RollbackFail: Error {}
        do {
            try LegacyItemMigration.replaceLegacy(
                addProtected: { .slotOccupied },
                removeAddedProtected: {},
                deleteLegacy: { _ in throw StepError() },
                supersededProtected: { _ in [] },
                deleteSuperseded: { _ in false },
                addStaged: {},
                removeStaged: { _ in throw RollbackFail() },
                deleteOccupiedSlot: { throw StepError() },
                addToSlot: {}
            )
            XCTFail("expected throw")
        } catch let error as LegacyItemMigration.ProtectedWriteRollbackFailed {
            XCTAssertTrue(error.cleanupError is StepError)
            XCTAssertTrue(error.rollbackError is RollbackFail)
        } catch {
            XCTFail("unexpected error \(error)")
        }
    }

    func testFailedMoveToSlotKeepsTheStagedCopyAsTheStoredValue() {
        let result = runReplace(add: .slotOccupied, failAt: "addToSlot")
        XCTAssertFalse(result.threw)
        XCTAssertEqual(
            result.steps,
            ["add", "addStaged", "listSupersededKeepStaged", "delete:old", "deleteSlot", "deleteLegacy", "addToSlot"]
        )
    }

    // Plain writes: the exact change is undone when protected cleanup fails.

    private func runPlainWrite(
        failAt failing: String? = nil,
        undoFails: Bool = false,
        partial: Bool = false
    ) -> (steps: [String], error: Error?) {
        var steps: [String] = []
        func step(_ name: String) throws {
            steps.append(name)
            if name == failing { throw partial ? LegacyItemMigration.PartialCleanup(underlying: StepError()) : StepError() }
        }
        do {
            try LegacyItemMigration.writePlainReplacingProtected(
                writePlain: {
                    try step("write")
                    return {
                        steps.append("undo")
                        if undoFails { throw StepError() }
                    }
                },
                deleteProtected: { try step("deleteProtected") }
            )
            return (steps, nil)
        } catch {
            return (steps, error)
        }
    }

    func testPlainWriteRemovesTheProtectedCopyAfterWriting() {
        let result = runPlainWrite()
        XCTAssertNil(result.error)
        XCTAssertEqual(result.steps, ["write", "deleteProtected"])
    }

    func testPlainWriteUndoesItsChangeWhenProtectedCleanupFails() {
        let result = runPlainWrite(failAt: "deleteProtected")
        XCTAssertTrue(result.error is StepError)
        XCTAssertEqual(result.steps, ["write", "deleteProtected", "undo"])
    }

    func testPlainWriteChangesNothingAndNeverRemovesTheProtectedCopyWhenTheWriteFails() {
        let result = runPlainWrite(failAt: "write")
        XCTAssertTrue(result.error is StepError)
        XCTAssertEqual(result.steps, ["write"])
    }

    func testPlainWriteIsKeptAndReportedAsPartialWhenCleanupRemovedSomethingFirst() {
        let result = runPlainWrite(failAt: "deleteProtected", partial: true)
        XCTAssertTrue(result.error is LegacyItemMigration.PartialCleanup)
        // No undo: restoring the plain row would not restore the protected items that are already gone.
        XCTAssertEqual(result.steps, ["write", "deleteProtected"])
    }

    func testFailedUndoIsReportedAndNotSilent() {
        let result = runPlainWrite(failAt: "deleteProtected", undoFails: true)
        XCTAssertTrue(result.error is LegacyItemMigration.RollbackFailed)
        XCTAssertEqual(result.steps, ["write", "deleteProtected", "undo"])
    }

    func testReadRemovesPlainItemWhenProtectedItemExists() {
        var deleted = false
        let mustFail = LegacyItemMigration.removeLegacyIfProtected(
            protectedExists: { true },
            deleteLegacy: { deleted = true }
        )
        XCTAssertTrue(mustFail)
        XCTAssertTrue(deleted)
    }

    func testReadKeepsPlainItemWhenNoProtectedItemExists() {
        var deleted = false
        let mustFail = LegacyItemMigration.removeLegacyIfProtected(
            protectedExists: { false },
            deleteLegacy: { deleted = true }
        )
        XCTAssertFalse(mustFail)
        XCTAssertFalse(deleted)
    }

    func testReadStillFailsWhenPlainRemovalFails() throws {
        let mustFail = try LegacyItemMigration.removeLegacyIfProtected(
            protectedExists: { true },
            deleteLegacy: { throw StepError() }
        )
        XCTAssertTrue(mustFail)
    }

    func testStagedAccountUsesAPrefixPublicKeysCannotOccupy() {
        let canonical = "token"
        let otherKey = canonical + KeychainItemOwner.stagedSuffix
        XCTAssertNotEqual(KeychainItemOwner.stagedAccount(canonical), otherKey)
        XCTAssertNotEqual(KeychainItemOwner.stagedAccount(canonical), KeychainItemOwner.legacyStagedAccount(canonical))
    }

    func testDataServiceNamesAreReservedForCredentialCleanup() throws {
        let plugin = NativeBiometricPlugin()
        XCTAssertTrue(plugin.isReservedKeychainService("CapgoNativeBiometricData"))
        XCTAssertTrue(plugin.isReservedKeychainService("CapgoNativeBiometricSecureData"))
        XCTAssertTrue(plugin.isReservedKeychainService(KeychainPendingPlainReplacement.service))
        XCTAssertFalse(plugin.isReservedKeychainService("example.com"))
    }

    func testFailedExistenceCheckKeepsPlainCopyAndRethrows() {
        var deleted = false
        XCTAssertThrowsError(try LegacyItemMigration.removeLegacyIfProtected(
            protectedExists: { throw StepError() },
            deleteLegacy: { deleted = true }
        ))
        XCTAssertFalse(deleted)
    }
}

/// Keychain-backed checks. A plain generic password stands in for the protected item, because the
/// existence check only looks at the item class and service, so no enrolled biometrics are needed.
/// Swift package test bundles have no host app, so these skip where the keychain is unavailable to the
/// test process (errSecMissingEntitlement); the decision logic is covered by LegacyItemMigrationTests.
final class LegacyItemKeychainTests: XCTestCase {

    private let plugin = NativeBiometricPlugin()
    private var server = ""
    private var dataKey = ""
    private var pendingPlainService = ""

    override func setUpWithError() throws {
        let suffix = UUID().uuidString
        server = "legacy-test-\(suffix).example.com"
        dataKey = "legacy-test-key-\(suffix)"
        pendingPlainService = "legacy-test-pending-plain-\(suffix)"
        plugin.dataService = "legacy-test-data-\(suffix)"
        plugin.secureDataService = "legacy-test-secure-\(suffix)"
        KeychainPendingPlainReplacement.service = pendingPlainService
        try requireKeychain()
    }

    override func tearDown() {
        plugin.testPlainCredentialRowDeletionHook = nil
        try? KeychainPendingPlainReplacement.clear(account: dataKey, kind: .data)
        try? KeychainPendingPlainReplacement.clear(account: dataKey, kind: .credentials)
        try? KeychainPendingPlainReplacement.clear(account: server, kind: .credentials)
        KeychainPendingPlainReplacement.service = "CapgoNativeBiometricPendingPlain"
        try? plugin.deleteCredentialsFromKeychain(server)
        try? plugin.deleteProtectedCredentials(server)
        try? plugin.deleteDataFromKeychain(dataKey)
        try? plugin.deleteProtectedData(dataKey)
        removeWholeTestServices()
        super.tearDown()
    }

    private func removeWholeTestServices() {
        for (cls, service) in [
            (kSecClassGenericPassword, plugin.dataService),
            (kSecClassGenericPassword, plugin.secureDataService),
            (kSecClassGenericPassword, pendingPlainService),
            (kSecClassInternetPassword, plugin.dataService)
        ] {
            let attribute = cls == kSecClassInternetPassword ? kSecAttrServer : kSecAttrService
            SecItemDelete([kSecClass as String: cls, attribute as String: service] as CFDictionary)
        }
    }

    private func requireKeychain() throws {
        let probe = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "legacy-test-probe-\(UUID().uuidString)",
            kSecValueData as String: Data("x".utf8)
        ] as [String: Any]
        let status = SecItemAdd(probe as CFDictionary, nil)
        if status == errSecMissingEntitlement {
            throw XCTSkip("Keychain is not available to this test host")
        }
        XCTAssertEqual(status, errSecSuccess)
        SecItemDelete(probe as CFDictionary)
    }

    /// Removes exactly one plain credential item, so a fixture under a shared server name never touches others.
    private func deleteInternetPassword(server: String, account: String) {
        SecItemDelete([
            kSecClass as String: kSecClassInternetPassword,
            kSecAttrServer as String: server,
            kSecAttrAccount as String: account
        ] as CFDictionary)
    }

    @discardableResult
    private func addPlainInternetPasswordCredential(
        server: String,
        account: String,
        password: String,
        accessGroup: String? = nil
    ) -> Bool {
        var item: [String: Any] = [
            kSecClass as String: kSecClassInternetPassword,
            kSecAttrServer as String: server,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(password.utf8)
        ]
        if let accessGroup {
            item[kSecAttrAccessGroup as String] = accessGroup
        }
        let status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecMissingEntitlement || status == errSecNoAccessForItem {
            return false
        }
        XCTAssertEqual(status, errSecSuccess)
        return true
    }

    @discardableResult
    private func setPendingPlainCredentialUsernameIfEntitled(
        logicalServer: String,
        username: String,
        accessGroup: String?
    ) throws -> Bool {
        do {
            try KeychainPendingPlainReplacement.setPendingPlainCredentialUsername(
                logicalServer: logicalServer,
                username: username,
                accessGroup: accessGroup
            )
            return true
        } catch NativeBiometricPlugin.KeychainError.unhandledError(let status)
            where status == errSecMissingEntitlement || status == errSecNoAccessForItem {
            return false
        } catch {
            throw error
        }
    }

    private func pendingPlainCredentialUsernameSnapshotIfAccessible(
        logicalServer: String,
        accessGroup: String?
    ) throws -> KeychainPendingPlainReplacement.PendingUsernameMarkerSnapshot {
        do {
            return try KeychainPendingPlainReplacement.pendingPlainCredentialUsernameSnapshot(
                logicalServer: logicalServer,
                accessGroup: accessGroup
            )
        } catch NativeBiometricPlugin.KeychainError.unhandledError(let status)
            where status == errSecMissingEntitlement || status == errSecNoAccessForItem {
            return .absent
        }
    }

    private func addStandInProtectedItem(
        service: String,
        account: String,
        tag: Data? = nil,
        value: String = "secret",
        accessGroup: String? = nil
    ) {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(value.utf8)
        ]
        if let tag = tag {
            query[kSecAttrGeneric as String] = tag
        }
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        XCTAssertEqual(SecItemAdd(query as CFDictionary, nil), errSecSuccess)
    }

    private func addLegacyUntaggedProtectedCredential(service: String, account: String, value: String = "secret") {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(value.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        ]
        XCTAssertEqual(SecItemAdd(query as CFDictionary, nil), errSecSuccess)
    }

    func testCredentialsReadKeepsPlainItemWhenNoProtectedItemExists() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "pw"), server)

        XCTAssertFalse(try plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testCredentialsReadRemovesPlainItemWhenProtectedItemExists() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "pw"), server)
        addStandInProtectedItem(service: server, account: "user")

        XCTAssertTrue(try plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertFalse(plugin.checkCredentialsExist(server))
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
    }

    // A protected item that can be listed is no proof that it can be read: after a biometry change a
    // .biometryCurrentSet item stays listed while its data is gone. The plain read path must therefore only hide the
    // plain copy, never delete it.
    func testPlainCredentialReadWithProtectedItemRejectsButKeepsPlainItem() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)

        XCTAssertTrue(try plugin.isPlainCredentialsReadBlockedByProtected(server))
        XCTAssertThrowsError(try plugin.getCredentialsFromKeychain(server))
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testPlainDataReadWithProtectedItemRejectsButKeepsPlainItem() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        XCTAssertTrue(try plugin.isPlainDataReadBlockedByProtected(dataKey))
        XCTAssertEqual(try plugin.getDataFromKeychain(dataKey), "plain")
    }

    func testVerifiedProtectedCredentialReadRemovesPlainItem() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)

        let read = plugin.readProtectedCredentials(server, context: LAContext())
        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertNotNil(read.credentials)
        plugin.removeLegacyCredentialsAfterVerifiedProtectedRead(server, verifiedAccessGroup: read.accessGroup)

        XCTAssertFalse(plugin.checkCredentialsExist(server))
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
    }

    func testVerifiedProtectedDataReadRemovesPlainItem() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        let read = plugin.readProtectedData(dataKey, context: LAContext())
        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertNotNil(read.value)
        plugin.removeLegacyDataAfterVerifiedProtectedRead(dataKey, verifiedAccessGroup: read.accessGroup)

        XCTAssertThrowsError(try plugin.getDataFromKeychain(dataKey))
    }

    func testVerifiedCredentialReadInAnotherAccessGroupKeepsPlainItem() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)

        // The read verified a protected copy in a different access group, which says nothing about this group.
        plugin.removeLegacyCredentialsAfterVerifiedProtectedRead(server, verifiedAccessGroup: "other.group.\(UUID().uuidString)")

        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testVerifiedDataReadInAnotherAccessGroupKeepsPlainItem() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        plugin.removeLegacyDataAfterVerifiedProtectedRead(dataKey, verifiedAccessGroup: "other.group.\(UUID().uuidString)")

        XCTAssertEqual(try plugin.getDataFromKeychain(dataKey), "plain")
    }

    func testRetainedPendingStageIsNotUpdatedInPlaceAndSurvivesRollback() throws {
        let pending = KeychainItemOwner.pendingWriteStagedAccount("bob")
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: "bob", tag: KeychainItemOwner.credentialsTag)
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "older-staged")
        addStandInProtectedItem(service: server, account: pending, tag: KeychainItemOwner.stagedCredentialsTag, value: "retained")
        var stateBeforeRetirement: (pendingValue: String?, pendingHasPolicy: Bool, stagedHasPolicy: Bool)?

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "retry"),
            server,
            2,
            deleteOtherAccount: { _ in
                stateBeforeRetirement = (
                    self.storedValue(service: self.server, account: pending),
                    self.itemHasAccessPolicy(service: self.server, account: pending),
                    self.itemHasAccessPolicy(service: self.server, account: staged)
                )
                throw WriteError()
            }
        ))

        // This attempt stored its copy as a new item under the requested access control; the retained pending stage
        // was left as it was.
        XCTAssertEqual(stateBeforeRetirement?.pendingValue, "retained")
        XCTAssertEqual(stateBeforeRetirement?.pendingHasPolicy, false)
        XCTAssertEqual(stateBeforeRetirement?.stagedHasPolicy, true)
        // The rollback removed only this attempt's copy, so the retained pending stage stays the value that is read.
        XCTAssertEqual(storedValue(service: server, account: pending), "retained")
        XCTAssertFalse(protectedItemExists(service: server, account: staged))
        XCTAssertEqual(plugin.preferredProtectedCredentialAccount(server).account, pending)
    }

    func testRetryWithRetainedPendingStageRetiresItOnSuccess() throws {
        let pending = KeychainItemOwner.pendingWriteStagedAccount("bob")
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: "bob", tag: KeychainItemOwner.credentialsTag)
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "older-staged")
        addStandInProtectedItem(service: server, account: pending, tag: KeychainItemOwner.stagedCredentialsTag, value: "retained")

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "retry"),
            server,
            2
        )

        XCTAssertFalse(protectedItemExists(service: server, account: pending))
        XCTAssertFalse(protectedItemExists(service: server, account: staged))
        XCTAssertTrue(itemHasAccessPolicy(service: server, account: "bob"))
        XCTAssertEqual(plugin.preferredProtectedCredentialAccount(server).account, "bob")
    }

    func testStagedOnlyDeleteKeepsOrdinaryCredentialNamedLikeAPendingStage() throws {
        let lookalike = KeychainItemOwner.pendingWriteStagedAccount("bob")
        let staged = KeychainItemOwner.stagedAccount("carol")
        addStandInProtectedItem(service: server, account: lookalike, tag: KeychainItemOwner.credentialsTag, value: "ordinary")
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag)

        try plugin.deleteStagedProtectedCredentialCopies(server)

        XCTAssertEqual(storedValue(service: server, account: lookalike), "ordinary")
        XCTAssertFalse(protectedItemExists(service: server, account: staged))
    }

    func testUncommittedPendingMarkerStillRejectsPlainCredentialRead() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: server, kind: .credentials)

        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: server, kind: .credentials))
        XCTAssertTrue(try plugin.removeLegacyCredentialsIfProtected(server))
    }

    func testUncommittedPendingMarkerStillRejectsPlainDataRead() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: dataKey, kind: .data)

        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: dataKey, kind: .data))
        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(dataKey))
    }

    func testCredentialsReadIgnoresDataItemsWithTheSameServiceName() throws {
        let reserved = plugin.dataService
        let username = "user-\(UUID().uuidString)"
        defer { deleteInternetPassword(server: reserved, account: username) }
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: username, password: "pw"), reserved)
        try plugin.storeDataInKeychain("value", dataKey)

        XCTAssertFalse(try plugin.removeLegacyCredentialsIfProtected(reserved))
        XCTAssertTrue(plugin.checkCredentialsExist(reserved))
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testPlainWriteRemovesProtectedItem() throws {
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        try plugin.deleteProtectedData(dataKey)

        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
    }

    func testDataReadKeepsPlainItemWhenNoProtectedItemExists() throws {
        try plugin.storeDataInKeychain("value", dataKey)

        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testDataReadRemovesPlainItemWhenProtectedItemExists() throws {
        try plugin.storeDataInKeychain("value", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertFalse(plugin.checkDataExist(dataKey))
        XCTAssertTrue(plugin.checkProtectedDataExist(dataKey))
    }

    func testDataReadDoesNotDeletePlainRowWhenPlainValueChangesBeforeScopedCleanup() throws {
        try plugin.storeDataInKeychain("stale", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        plugin.testBeforeScopedPlainDataLegacyDeleteHook = { [self] in
            guard let row = try plugin.plainDataRowForUndo(dataKey) else {
                XCTFail("Expected a plain row before scoped cleanup")
                return
            }
            try plugin.updatePlainDataRow(row, value: "fresh")
        }
        defer { plugin.testBeforeScopedPlainDataLegacyDeleteHook = nil }

        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "fresh")
        XCTAssertEqual(storedValue(service: plugin.secureDataService, account: dataKey), "secret")
        XCTAssertTrue(plugin.checkProtectedDataExist(dataKey))
    }

    // Failed protected writes (stale credential migration). The earlier protected item is a stand-in without access
    // control, so its value can be read back to prove it was kept.

    private struct WriteError: Error {}

    private func storedValue(service: String, account: String, accessGroup: String? = nil) -> String? {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func itemHasAccessPolicy(service: String, account: String) -> Bool {
        let query = KeychainExistenceCheck.protectedItemExistenceQuery(service: service, account: account, returnAttributes: true)
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        // A no-UI lookup of an item with an access policy can be refused instead of returning its attributes.
        if status == errSecInteractionNotAllowed { return true }
        guard status == errSecSuccess, let attributes = item as? [String: Any] else { return false }
        guard let accessControl = attributes[kSecAttrAccessControl as String] else { return false }
        // Plain items report an access control too (protection class only, such as "ak"), so presence proves nothing.
        // A user presence or biometric requirement shows up as a constraint on the decrypt operation, "od(...)".
        return String(describing: accessControl).contains(";od(")
    }

    private func protectedItemExists(service: String, account: String) -> Bool {
        return KeychainExistenceCheck.protectedItemExists(service: service, account: account)
    }

    func testFailedPlainRemovalAfterRotationKeepsTheNewestProtectedCredentials() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "alice", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "alice")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { _ in throw WriteError() }
        ))

        // alice was retired before the plain removal failed, so bob is the only protected copy and stays.
        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertFalse(protectedItemExists(service: server, account: "alice"))
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testFailedPlainRemovalAfterRetiringOccupiedSlotKeepsStagedProtectedItem() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "bob", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "bob")
        let staged = KeychainItemOwner.stagedAccount("bob")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { _ in throw WriteError() }
        ))

        XCTAssertFalse(protectedItemExists(service: server, account: "bob"))
        XCTAssertTrue(
            KeychainExistenceCheck.protectedItemExists(
                service: server,
                account: staged,
                generic: KeychainItemOwner.stagedCredentialsTag
            )
        )
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testFailedRemovalOfOtherAccountDoesNotLeaveNewItemStored() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "alice", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "alice")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { removed in try self.plugin.deleteCredentialsFromKeychain(self.server); removed = true },
            deleteOtherAccount: { _ in throw WriteError() }
        ))

        XCTAssertFalse(protectedItemExists(service: server, account: "bob"))
        XCTAssertEqual(storedValue(service: server, account: "alice"), "secret")
        // The plain copy is removed last, so a failed retirement of an earlier protected account never costs it.
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testFailedRemovalOfOtherAccountKeepsEarlierItemAtSameSlot() throws {
        addStandInProtectedItem(service: server, account: "bob")
        addStandInProtectedItem(service: server, account: "alice")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteOtherAccount: { _ in throw WriteError() }
        ))

        XCTAssertEqual(storedValue(service: server, account: "bob"), "secret")
        XCTAssertEqual(storedValue(service: server, account: "alice"), "secret")
    }

    func testSuccessfulRotationRemovesPlainCopyAndOtherAccounts() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "alice", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "alice")

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { removed in try self.plugin.deleteCredentialsFromKeychain(self.server); removed = true }
        )

        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertFalse(protectedItemExists(service: server, account: "alice"))
        XCTAssertFalse(plugin.checkCredentialsExist(server))
    }

    func testSuccessfulSameUsernameWriteReplacesEarlierItem() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "bob", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "bob")

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { removed in try self.plugin.deleteCredentialsFromKeychain(self.server); removed = true }
        )

        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertNotEqual(storedValue(service: server, account: "bob"), "secret")
        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
        XCTAssertFalse(plugin.checkCredentialsExist(server))
    }

    func testFailedPlainRemovalAfterRetiringOccupiedDataSlotKeepsStagedProtectedData() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        defer { try? plugin.deleteProtectedData(dataKey) }

        XCTAssertThrowsError(try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { _ in throw WriteError() }
        ))

        XCTAssertFalse(protectedItemExists(service: plugin.secureDataService, account: dataKey))
        XCTAssertTrue(
            KeychainExistenceCheck.protectedItemExists(
                service: plugin.secureDataService,
                account: staged,
                generic: KeychainItemOwner.stagedDataTag
            )
        )
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testFailedPlainRemovalDoesNotLeaveNewProtectedDataStored() throws {
        try plugin.storeDataInKeychain("plain", dataKey)

        XCTAssertThrowsError(try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { _ in throw WriteError() }
        ))

        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testPlainDataRowForUndoIgnoresCredentialAtPlainDataServiceSlot() throws {
        addLegacyUntaggedProtectedCredential(service: plugin.dataService, account: dataKey, value: "credential-secret")
        XCTAssertNil(try plugin.plainDataRowForUndo(dataKey))
        try plugin.storeProtectedDataReplacingExisting("protected-value", dataKey, 2)
        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    func testSuccessfulProtectedDataWriteReplacesEarlierItemAndPlainCopy() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { removed in try self.plugin.deleteDataFromKeychain(self.dataKey); removed = true }
        )

        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
        XCTAssertNotEqual(storedValue(service: plugin.secureDataService, account: dataKey), "secret")
        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    // Staged copies: left only when the last move to the slot failed. Reads use them, the next write replaces them.

    func testStagedCredentialCopyIsReadAsTheStoredCredentials() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), tag: KeychainItemOwner.stagedCredentialsTag)

        let selection = plugin.preferredProtectedCredentialAccount(server)

        XCTAssertEqual(selection.status, errSecSuccess)
        XCTAssertEqual(selection.account, KeychainItemOwner.stagedAccount("bob"))
        XCTAssertEqual(plugin.readProtectedCredentials(server, context: LAContext()).credentials?.username, "bob")
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
    }

    func testStagedCredentialCopyIsPreferredOverTheItemItReplaces() {
        addStandInProtectedItem(service: server, account: "bob")
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), tag: KeychainItemOwner.stagedCredentialsTag)

        XCTAssertEqual(plugin.preferredProtectedCredentialAccount(server).account, KeychainItemOwner.stagedAccount("bob"))
    }

    func testLeftoverStagedCopyIsReadBackWithTheOriginalAccountName() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), tag: KeychainItemOwner.stagedCredentialsTag)

        let read = plugin.readProtectedCredentials(server, context: LAContext())

        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertEqual(read.credentials?.username, "bob")
        XCTAssertEqual(read.credentials?.password, "secret")
        XCTAssertFalse(read.credentials?.username.contains(KeychainItemOwner.stagedSuffix) ?? true)
    }

    func testStagedCopyReadBackIsTheNewestValueAndReportsTheOriginalAccountName() throws {
        addStandInProtectedItem(service: server, account: "bob")
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), tag: KeychainItemOwner.stagedCredentialsTag, value: "newest")

        let read = plugin.readProtectedCredentials(server, context: LAContext())

        XCTAssertEqual(read.credentials?.username, "bob")
        XCTAssertEqual(read.credentials?.password, "newest")
    }

    func testLeftoverStagedCopyIsCleanedUpByTheNextWriteAndTheNewValueIsRead() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), tag: KeychainItemOwner.stagedCredentialsTag, value: "stale")

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2
        )

        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
        XCTAssertEqual(plugin.preferredProtectedCredentialAccount(server).account, "bob")
        XCTAssertNotEqual(storedValue(service: server, account: "bob"), "stale")
    }

    func testLeftoverStagedCopyIsCleanedUpWhenTheNextWriteUsesAnotherAccount() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), tag: KeychainItemOwner.stagedCredentialsTag, value: "stale")

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "carol", password: "new"),
            server,
            2
        )

        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
        XCTAssertTrue(protectedItemExists(service: server, account: "carol"))
    }

    func testLeftoverStagedDataCopyIsCleanedUpByTheNextWrite() throws {
        let service = plugin.secureDataService
        addStandInProtectedItem(service: service, account: KeychainItemOwner.stagedAccount(dataKey), tag: KeychainItemOwner.stagedDataTag, value: "stale")
        defer { try? plugin.deleteProtectedData(dataKey) }

        try plugin.storeProtectedDataReplacingExisting("new", dataKey, 2)

        XCTAssertFalse(protectedItemExists(service: service, account: KeychainItemOwner.stagedAccount(dataKey)))
        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
    }

    func testNextCredentialWriteRemovesALeftoverStagedCopy() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), tag: KeychainItemOwner.stagedCredentialsTag)

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2
        )

        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
    }

    func testFailedPlainRemovalAfterRetiringOccupiedSlotLeavesStagedCopyAsStoredValue() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "bob", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "bob")
        let staged = KeychainItemOwner.stagedAccount("bob")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { _ in throw WriteError() }
        ))

        XCTAssertFalse(protectedItemExists(service: server, account: "bob"))
        XCTAssertTrue(
            KeychainExistenceCheck.protectedItemExists(
                service: server,
                account: staged,
                generic: KeychainItemOwner.stagedCredentialsTag
            )
        )
    }

    func testStagedDataCopyCountsAsTheProtectedCopy() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(
            service: plugin.secureDataService,
            account: KeychainItemOwner.stagedAccount(dataKey),
            tag: KeychainItemOwner.stagedDataTag
        )
        defer { try? plugin.deleteProtectedData(dataKey) }

        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    func testDataDeleteRemovesTheStagedCopyToo() throws {
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        addStandInProtectedItem(
            service: plugin.secureDataService,
            account: KeychainItemOwner.stagedAccount(dataKey),
            tag: KeychainItemOwner.stagedDataTag
        )

        try plugin.deleteProtectedData(dataKey, includingUntagged: true)

        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
    }

    func testSuccessfulProtectedDataWriteOverOccupiedSlotLeavesNoStagedCopy() throws {
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        try plugin.storeProtectedDataReplacingExisting("new", dataKey, 2)

        // The new value sits at the key's own account, written as data, before the staged account is checked.
        let canonical = plugin.slotAttributes(service: plugin.secureDataService, account: dataKey)
        XCTAssertEqual(canonical.status, errSecSuccess)
        XCTAssertTrue(KeychainItemOwner.isTagged(attributes: canonical.attributes ?? [:], tag: KeychainItemOwner.dataTag))
        XCTAssertNotEqual(storedValue(service: plugin.secureDataService, account: dataKey), "secret")
        XCTAssertFalse(protectedItemExists(service: plugin.secureDataService, account: KeychainItemOwner.stagedAccount(dataKey)))
    }

    // Staged copies are known by their tag: rows that only share the account name are never read or removed as one.

    private var secureDataService: String { return plugin.secureDataService }

    private func deleteRow(service: String, account: String) {
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ] as CFDictionary)
    }

    func testDataKeyThatEndsLikeAStagedAccountIsNotReadOrDeletedAsAStagedCopy() throws {
        let literal = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: literal, tag: KeychainItemOwner.dataTag, value: "literal")
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag, value: "canonical")
        defer { deleteRow(service: secureDataService, account: literal) }

        XCTAssertEqual(plugin.readProtectedData(dataKey, context: LAContext()).value, "canonical")
        try plugin.deleteProtectedData(dataKey, includingUntagged: true)

        XCTAssertEqual(storedValue(service: secureDataService, account: literal), "literal")
        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
    }

    func testUsernameThatEndsLikeAStagedAccountIsReportedAsStored() {
        let literal = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: literal, value: "pw")

        let read = plugin.readProtectedCredentials(server, context: LAContext())

        XCTAssertEqual(read.credentials?.username, literal)
        XCTAssertEqual(read.credentials?.password, "pw")
    }

    func testStagedCredentialUnderSecureDataServiceIsNotReadAsData() {
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "password")
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag, value: "data")
        defer { deleteRow(service: secureDataService, account: staged) }

        XCTAssertEqual(plugin.readProtectedData(dataKey, context: LAContext()).value, "data")
        XCTAssertFalse(plugin.checkOwnedProtectedDataExist("missing-\(dataKey)"))
    }

    func testStagedDataCopyIsReadFirst() {
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag, value: "canonical")
        addStandInProtectedItem(
            service: secureDataService,
            account: KeychainItemOwner.stagedAccount(dataKey),
            tag: KeychainItemOwner.stagedDataTag,
            value: "staged"
        )

        XCTAssertEqual(plugin.readProtectedData(dataKey, context: LAContext()).value, "staged")
    }

    func testDataReadFallsBackToTheSlotWhenTheStagedCopyDisappears() {
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag, value: "canonical")
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedDataTag, value: "staged")

        // A write moves the value to the slot between choosing the staged copy and reading it.
        let read = plugin.readProtectedData(dataKey, context: LAContext(), afterSelection: {
            self.deleteRow(service: self.secureDataService, account: staged)
        })

        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertEqual(read.value, "canonical")
    }

    func testProtectedDataWriteKeepsACredentialAtTheStagedAccount() throws {
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "password")
        defer { deleteRow(service: secureDataService, account: staged) }

        try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { removed in try self.plugin.deleteDataFromKeychain(self.dataKey); removed = true }
        )

        XCTAssertEqual(storedValue(service: secureDataService, account: staged), "password")
        let canonical = plugin.slotAttributes(service: secureDataService, account: dataKey)
        XCTAssertTrue(KeychainItemOwner.isTagged(attributes: canonical.attributes ?? [:], tag: KeychainItemOwner.dataTag))
        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    func testOccupiedSlotWriteFailsBeforeRemovingAnythingWhenTheStagedAccountIsTaken() {
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        try? plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "password")
        defer { deleteRow(service: secureDataService, account: staged) }

        XCTAssertThrowsError(try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { removed in try self.plugin.deleteDataFromKeychain(self.dataKey); removed = true }
        ))

        XCTAssertEqual(storedValue(service: secureDataService, account: dataKey), "secret")
        XCTAssertEqual(storedValue(service: secureDataService, account: staged), "password")
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testCredentialWriteKeepsDataAtTheStagedAccount() {
        let username = "user-\(UUID().uuidString)"
        let staged = KeychainItemOwner.stagedAccount(username)
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedDataTag, value: "data")
        addStandInProtectedItem(service: secureDataService, account: username, tag: KeychainItemOwner.credentialsTag, value: "old")
        defer {
            deleteRow(service: secureDataService, account: staged)
            deleteRow(service: secureDataService, account: username)
        }

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: username, password: "new"),
            secureDataService,
            2
        ))

        XCTAssertEqual(storedValue(service: secureDataService, account: staged), "data")
        XCTAssertEqual(storedValue(service: secureDataService, account: username), "old")
    }

    // Plain writes put the previous plain value back when protected cleanup fails.

    func testFailedProtectedCleanupRestoresThePreviousPlainData() throws {
        try plugin.storeDataInKeychain("old", dataKey)

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected("new", dataKey, deleteProtected: { throw WriteError() }))

        XCTAssertEqual(try plugin.getDataFromKeychain(dataKey), "old")
    }

    func testFailedProtectedCleanupRemovesTheNewPlainDataWhenThereWasNone() {
        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected("new", dataKey, deleteProtected: { throw WriteError() }))

        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    func testFailedProtectedCleanupRestoresThePreviousPlainCredentials() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "old", password: "old-pw"), server)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "new", password: "new-pw"),
            server,
            deleteProtected: { throw WriteError() }
        ))

        let stored = try plugin.getCredentialsFromKeychain(server)
        XCTAssertEqual(stored.username, "old")
        XCTAssertEqual(stored.password, "old-pw")
    }

    func testFailedProtectedCleanupRemovesTheNewPlainCredentialsWhenThereWereNone() {
        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "new", password: "new-pw"),
            server,
            deleteProtected: { throw WriteError() }
        ))

        XCTAssertFalse(plugin.checkCredentialsExist(server))
    }

    func testPlainDataWriteReplacesTheProtectedCopy() throws {
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        try plugin.storePlainDataReplacingProtected("new", dataKey)

        XCTAssertFalse(plugin.checkOwnedProtectedDataExist(dataKey))
        XCTAssertEqual(try plugin.getDataFromKeychain(dataKey), "new")
    }

    func testPlainDataWriteReplacesUntaggedLegacyProtectedCopy() throws {
        addStandInProtectedItem(service: secureDataService, account: dataKey)

        try plugin.storePlainDataReplacingProtected("new", dataKey)

        XCTAssertFalse(plugin.checkOwnedProtectedDataExist(dataKey))
        XCTAssertEqual(try plugin.getDataFromKeychain(dataKey), "new")
        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(dataKey))
        let canonical = plugin.slotAttributes(service: secureDataService, account: dataKey)
        XCTAssertEqual(canonical.status, errSecItemNotFound)
    }

    func testPlainDataWriteKeepsAmbiguousUntaggedLegacyProtectedCredentialAtDataSlot() throws {
        addLegacyUntaggedProtectedCredential(service: secureDataService, account: dataKey, value: "credential-pw")

        try plugin.storePlainDataReplacingProtected("new-plain", dataKey)

        XCTAssertTrue(KeychainExistenceCheck.protectedItemExists(
            service: secureDataService,
            account: dataKey,
            returnAttributes: true
        ))
        XCTAssertEqual(try plugin.getDataFromKeychain(dataKey), "new-plain")
    }

    // Credential writes: a staged data copy at the username's account is never replaced.

    func testCredentialWriteKeepsAStagedDataCopyAtTheUsernameAccount() {
        let account = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: account, tag: KeychainItemOwner.stagedDataTag, value: "only copy")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: account, password: "new"),
            secureDataService,
            2
        ))

        XCTAssertEqual(storedValue(service: secureDataService, account: account), "only copy")
        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
    }

    // Credential reads select again when the staged account disappears before it is read.

    func testCredentialReadFallsBackToTheCanonicalAccountWhenTheStageDisappears() {
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: "bob", value: "canonical")
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "staged")

        // A rewrite moves the value to the canonical account between choosing the stage and reading it.
        let read = plugin.readProtectedCredentials(server, context: LAContext(), afterSelection: {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: self.server,
                kSecAttrAccount as String: staged
            ] as CFDictionary)
        })

        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertEqual(read.credentials?.username, "bob")
        XCTAssertEqual(read.credentials?.password, "canonical")
    }

    func testCredentialReadStillReportsNotFoundWhenNothingRemains() {
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag)

        let read = plugin.readProtectedCredentials(server, context: LAContext(), afterSelection: {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: self.server,
                kSecAttrAccount as String: staged
            ] as CFDictionary)
        })

        XCTAssertEqual(read.status, errSecItemNotFound)
        XCTAssertNil(read.credentials)
    }

    // Plain credential writes undo only the row they touched.

    private func internetPasswordRows(_ server: String) -> [String: String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassInternetPassword,
            kSecAttrServer as String: server,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let items = result as? [[String: Any]] else {
            return [:]
        }
        var rows: [String: String] = [:]
        for item in items {
            if let account = item[kSecAttrAccount as String] as? String,
               let data = item[kSecValueData as String] as? Data,
               let password = String(data: data, encoding: .utf8) {
                rows[account] = password
            }
        }
        return rows
    }

    func testFailedProtectedCleanupRemovesOnlyTheAddedCredentialRow() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "old", password: "old-pw"), server)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "new", password: "new-pw"),
            server,
            deleteProtected: { throw WriteError() }
        ))

        XCTAssertEqual(internetPasswordRows(server), ["old": "old-pw"])
    }

    func testFailedProtectedCleanupRestoresTheUpdatedCredentialRowOnly() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "old", password: "old-pw"), server)
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "other", password: "other-pw"), server)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "old", password: "new-pw"),
            server,
            deleteProtected: { throw WriteError() }
        ))

        XCTAssertEqual(internetPasswordRows(server), ["old": "old-pw", "other": "other-pw"])
    }

    func testSuccessfulPlainCredentialWriteUpdatesOnlyItsOwnRow() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "old", password: "old-pw"), server)

        try plugin.storePlainCredentialsReplacingProtected(NativeBiometricPlugin.Credentials(username: "old", password: "new-pw"), server)

        XCTAssertEqual(internetPasswordRows(server), ["old": "new-pw"])
    }

    func testPlainCredentialSiblingDeletionRemovesOnlyRowsInWriteAccessGroup() throws {
        let writeGroup = NativeBiometricPlugin.resolveDefaultProtectedCredentialAccessGroup()
            ?? "TEAMAPP.plain-sibling-write-group"
        let foreignGroup = "\(writeGroup).foreign"
        defer {
            for account in ["target", "same-group-sibling", "foreign-group-user"] {
                deleteInternetPassword(server: server, account: account)
            }
        }

        try plugin.storeCredentialsInKeychain(
            NativeBiometricPlugin.Credentials(username: "same-group-sibling", password: "sibling-pw"),
            server
        )
        try plugin.storeCredentialsInKeychain(
            NativeBiometricPlugin.Credentials(username: "target", password: "target-pw"),
            server
        )
        let installedForeignPlain = addPlainInternetPasswordCredential(
            server: server,
            account: "foreign-group-user",
            password: "foreign-pw",
            accessGroup: foreignGroup
        )
        addStandInProtectedItem(service: server, account: "target", tag: KeychainItemOwner.credentialsTag)

        try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "target", password: "updated-pw"),
            server
        )

        XCTAssertEqual(internetPasswordRows(server)["target"], "updated-pw")
        XCTAssertNil(internetPasswordRows(server)["same-group-sibling"])
        if installedForeignPlain {
            XCTAssertEqual(internetPasswordRows(server)["foreign-group-user"], "foreign-pw")
        }
        XCTAssertFalse(
            KeychainItemOwner.protectedCredentialAccessGroupMatches(
                itemGroup: foreignGroup,
                writeGroup: writeGroup,
                defaultAccessGroup: writeGroup
            )
        )
    }

    func testGetCredentialsFromKeychainIgnoresUsernameMarkerInForeignAccessGroup() throws {
        let writeGroup = NativeBiometricPlugin.resolveDefaultProtectedCredentialAccessGroup()
            ?? "TEAMAPP.username-marker-scope"
        let foreignGroup = "\(writeGroup).foreign"
        var foreignGroupMarkerEntitled = false
        defer {
            if foreignGroupMarkerEntitled {
                try? KeychainPendingPlainReplacement.clearPendingPlainCredentialUsername(
                    logicalServer: server,
                    accessGroup: foreignGroup
                )
            }
            try? KeychainPendingPlainReplacement.clearPendingPlainCredentialUsername(
                logicalServer: server,
                accessGroup: writeGroup
            )
            deleteInternetPassword(server: server, account: "local")
        }

        try plugin.storeCredentialsInKeychain(
            NativeBiometricPlugin.Credentials(username: "local", password: "local-pw"),
            server
        )
        let installedForeignMarker = try setPendingPlainCredentialUsernameIfEntitled(
            logicalServer: server,
            username: "foreign-user",
            accessGroup: foreignGroup
        )
        foreignGroupMarkerEntitled = installedForeignMarker

        if installedForeignMarker {
            let creds = try plugin.getCredentialsFromKeychain(server)
            XCTAssertEqual(creds.username, "local")
            XCTAssertEqual(creds.password, "local-pw")
            return
        }

        // Single access-group host apps cannot install a foreign-group marker. Store the decoy
        // username marker in the entitled group and assert foreign-scoped reads stay absent,
        // matching foreign protected stand-in coverage for data reads.
        try KeychainPendingPlainReplacement.setPendingPlainCredentialUsername(
            logicalServer: server,
            username: "foreign-user",
            accessGroup: writeGroup
        )
        switch try pendingPlainCredentialUsernameSnapshotIfAccessible(
            logicalServer: server,
            accessGroup: foreignGroup
        ) {
        case .absent:
            break
        default:
            XCTFail("Foreign-scoped username marker lookup must stay absent on single-group hosts")
        }

        let creds = try plugin.getCredentialsFromKeychain(server)
        XCTAssertEqual(creds.username, "local")
        XCTAssertEqual(creds.password, "local-pw")
    }

    func testProtectedCredentialWriteLegacyPlainCleanupLeavesForeignAccessGroupRows() throws {
        let writeGroup = NativeBiometricPlugin.resolveDefaultProtectedCredentialAccessGroup()
            ?? "TEAMAPP.protected-legacy-plain-scope"
        let foreignGroup = "\(writeGroup).foreign"
        defer {
            for account in ["new-protected", "default-group-plain"] {
                deleteInternetPassword(server: server, account: account)
            }
            deleteInternetPassword(server: server, account: "foreign-group-user")
            try? plugin.deleteProtectedCredentials(server)
        }

        try plugin.storeCredentialsInKeychain(
            NativeBiometricPlugin.Credentials(username: "default-group-plain", password: "default-pw"),
            server
        )
        let installedForeignPlain = addPlainInternetPasswordCredential(
            server: server,
            account: "foreign-group-user",
            password: "foreign-pw",
            accessGroup: foreignGroup
        )

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "new-protected", password: "protected-pw"),
            server,
            2
        )

        XCTAssertNil(internetPasswordRows(server)["default-group-plain"])
        if installedForeignPlain {
            XCTAssertEqual(internetPasswordRows(server)["foreign-group-user"], "foreign-pw")
        }
        XCTAssertFalse(
            KeychainItemOwner.protectedCredentialAccessGroupMatches(
                itemGroup: foreignGroup,
                writeGroup: writeGroup,
                defaultAccessGroup: writeGroup
            )
        )
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
    }

    func testFailedProtectedCleanupRestoresEachPortDistinctCredentialRow() throws {
        let username = "port-user"
        defer {
            for port in [443, 8443] {
                SecItemDelete([
                    kSecClass as String: kSecClassInternetPassword,
                    kSecAttrServer as String: server,
                    kSecAttrAccount as String: username,
                    kSecAttrPort as String: port
                ] as CFDictionary)
            }
        }
        for (port, password) in [(443, "pw-443"), (8443, "pw-8443")] {
            let item: [String: Any] = [
                kSecClass as String: kSecClassInternetPassword,
                kSecAttrServer as String: server,
                kSecAttrAccount as String: username,
                kSecAttrPort as String: port,
                kSecValueData as String: Data(password.utf8)
            ]
            XCTAssertEqual(SecItemAdd(item as CFDictionary, nil), errSecSuccess)
        }
        addStandInProtectedItem(service: server, account: username, tag: KeychainItemOwner.credentialsTag)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: username, password: "attempt"),
            server,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertEqual(internetPasswordPassword(server: server, account: username, port: 443), "pw-443")
        XCTAssertEqual(internetPasswordPassword(server: server, account: username, port: 8443), "pw-8443")
    }

    func testFailedProtectedCleanupRestoresEachPathDistinctCredentialRowOnSamePort() throws {
        let username = "path-user"
        let port = 443
        defer {
            for path in ["/api", "/other"] {
                SecItemDelete([
                    kSecClass as String: kSecClassInternetPassword,
                    kSecAttrServer as String: server,
                    kSecAttrAccount as String: username,
                    kSecAttrPort as String: port,
                    kSecAttrPath as String: path
                ] as CFDictionary)
            }
        }
        for (path, password) in [("/api", "pw-api"), ("/other", "pw-other")] {
            let item: [String: Any] = [
                kSecClass as String: kSecClassInternetPassword,
                kSecAttrServer as String: server,
                kSecAttrAccount as String: username,
                kSecAttrPort as String: port,
                kSecAttrPath as String: path,
                kSecValueData as String: Data(password.utf8)
            ]
            XCTAssertEqual(SecItemAdd(item as CFDictionary, nil), errSecSuccess)
        }
        addStandInProtectedItem(service: server, account: username, tag: KeychainItemOwner.credentialsTag)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: username, password: "attempt"),
            server,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertEqual(internetPasswordPassword(server: server, account: username, port: port, path: "/api"), "pw-api")
        XCTAssertEqual(internetPasswordPassword(server: server, account: username, port: port, path: "/other"), "pw-other")
    }

    func testPlainCredentialWriteUsesScopedRowNotUnscopedFallback() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "scoped", password: "scoped-pw"), server)
        XCTAssertEqual(try plugin.plainCredentialRowForWrite(server, "scoped")?.password, "scoped-pw")
    }

    private func internetPasswordPassword(server: String, account: String, port: Int, path: String? = nil) -> String? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassInternetPassword,
            kSecAttrServer as String: server,
            kSecAttrAccount as String: account,
            kSecAttrPort as String: port,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true
        ]
        if let path {
            query[kSecAttrPath as String] = path
        }
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let password = String(data: data, encoding: .utf8) else {
            return nil
        }
        return password
    }

    // The canonical data read only returns the key's own data.

    func testDataReadForAKeyEqualToAnotherKeysStagedAccountDoesNotReturnThatStagedCopy() {
        let otherKeysStage = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: otherKeysStage, tag: KeychainItemOwner.stagedDataTag, value: "other key")

        let read = plugin.readProtectedData(otherKeysStage, context: LAContext())

        XCTAssertEqual(read.status, errSecItemNotFound)
        XCTAssertNil(read.value)
        // The staged copy still belongs to its own key.
        XCTAssertEqual(plugin.readProtectedData(dataKey, context: LAContext()).value, "other key")
    }

    func testDataReadKeepsUntaggedLegacyDataReadable() {
        addStandInProtectedItem(service: secureDataService, account: dataKey, value: "legacy")

        XCTAssertEqual(plugin.readProtectedData(dataKey, context: LAContext()).value, "legacy")
    }

    func testDataReadDoesNotReturnACredentialAtTheKeysAccount() {
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.credentialsTag, value: "password")

        let read = plugin.readProtectedData(dataKey, context: LAContext())

        XCTAssertEqual(read.status, errSecItemNotFound)
        XCTAssertNil(read.value)
    }

    // The plain item is kept when retiring an earlier protected account fails.

    func testFailedRetirementOfAProtectedAccountKeepsThePlainItem() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "alice", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "alice")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { removed in try self.plugin.deleteCredentialsFromKeychain(self.server); removed = true },
            deleteOtherAccount: { _ in throw WriteError() }
        ))

        XCTAssertTrue(plugin.checkCredentialsExist(server))
        XCTAssertFalse(protectedItemExists(service: server, account: "bob"))
        XCTAssertEqual(storedValue(service: server, account: "alice"), "secret")
    }

    // Credential reads check the row that supplies the password.

    func testCredentialReadDoesNotReturnDataThatReplacedTheSelectedRow() {
        let account = "token-\(dataKey)"
        addStandInProtectedItem(service: secureDataService, account: account, tag: KeychainItemOwner.credentialsTag, value: "password")

        let read = plugin.readProtectedCredentials(secureDataService, context: LAContext(), afterSelection: {
            self.deleteRow(service: self.secureDataService, account: account)
            self.addStandInProtectedItem(service: self.secureDataService, account: account, tag: KeychainItemOwner.dataTag, value: "data")
        })

        XCTAssertEqual(read.status, errSecItemNotFound)
        XCTAssertNil(read.credentials)
    }

    func testCredentialReadSelectsAnotherCredentialWhenTheSelectedRowTurnsIntoData() {
        let account = "a-\(dataKey)"
        let other = "b-\(dataKey)"
        addStandInProtectedItem(service: secureDataService, account: account, tag: KeychainItemOwner.credentialsTag, value: "first")
        addStandInProtectedItem(service: secureDataService, account: other, tag: KeychainItemOwner.credentialsTag, value: "second")

        var changed = false
        let read = plugin.readProtectedCredentials(secureDataService, context: LAContext(), afterSelection: {
            guard !changed else { return }
            changed = true
            // Whichever row was selected is replaced by data.
            guard let selected = self.plugin.preferredProtectedCredentialAccount(self.secureDataService).account else { return }
            self.deleteRow(service: self.secureDataService, account: selected)
            self.addStandInProtectedItem(service: self.secureDataService, account: selected, tag: KeychainItemOwner.dataTag, value: "data")
        })

        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertNotEqual(read.credentials?.password, "data")
    }

    func testUntaggedLegacyCredentialStaysReadableUnderADataServiceName() {
        // Untagged rows only qualify when stored like protected items of older versions (checked from attributes).
        let plainLooking = KeychainItemOwner.isEligibleCredentialItem(attributes: [
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked as String
        ])
        let legacy = KeychainItemOwner.isEligibleCredentialItem(attributes: [
            kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String
        ])
        XCTAssertFalse(plainLooking)
        XCTAssertTrue(legacy)
    }

    // Canonical data reads select again when the value moved during the read.

    func testDataReadFindsTheStageWhenTheSlotIsRemovedAfterSelection() {
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag, value: "old")

        // A rewrite stores the stage, then removes the slot, between the selection and the canonical read.
        let read = plugin.readProtectedData(dataKey, context: LAContext(), afterSelection: {
            self.addStandInProtectedItem(service: self.secureDataService, account: staged, tag: KeychainItemOwner.stagedDataTag, value: "new")
            self.deleteRow(service: self.secureDataService, account: self.dataKey)
        })

        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertEqual(read.value, "new")
    }

    func testDataReadStillReportsNotFoundWhenNothingExists() {
        let read = plugin.readProtectedData(dataKey, context: LAContext())
        XCTAssertEqual(read.status, errSecItemNotFound)
    }

    // isDataSaved applies the same ownership rule as the read.

    func testDataSavedIgnoresAnotherKeysStagedCopyAtTheLiteralKey() {
        let literal = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: literal, tag: KeychainItemOwner.stagedDataTag, value: "other key")

        XCTAssertFalse(plugin.checkProtectedDataExist(literal))
        XCTAssertTrue(plugin.checkProtectedDataExist(dataKey))
    }

    func testDataSavedCountsUntaggedLegacyDataAndOwnData() {
        addStandInProtectedItem(service: secureDataService, account: dataKey, value: "legacy")
        XCTAssertTrue(plugin.checkProtectedDataExist(dataKey))
        deleteRow(service: secureDataService, account: dataKey)
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        XCTAssertTrue(plugin.checkProtectedDataExist(dataKey))
    }

    func testDataSavedIgnoresACredentialAtTheKeysAccount() {
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.credentialsTag, value: "password")
        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
    }

    // A credential write never replaces plain data of an older version at the same service and account.

    func testCredentialWriteKeepsUntaggedPlainDataUnderTheDataServiceName() {
        addStandInProtectedItem(service: plugin.dataService, account: dataKey, value: "legacy plain data")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: dataKey, password: "new"),
            plugin.dataService,
            2
        ))

        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "legacy plain data")
        XCTAssertFalse(protectedItemExists(service: plugin.dataService, account: KeychainItemOwner.stagedAccount(dataKey)))
    }

    // A write over a leftover staged copy and an occupied slot replaces the slot, keeping the stage until then.

    func testDataWriteOverLeftoverStageAndOccupiedSlotEndsWithTheNewValueAtTheSlot() throws {
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag, value: "interrupted")
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedDataTag, value: "last stored")
        // While both exist, reads return the staged copy.
        XCTAssertEqual(plugin.readProtectedData(dataKey, context: LAContext()).value, "last stored")

        try plugin.storeProtectedDataReplacingExisting("new", dataKey, 2)

        let canonical = plugin.slotAttributes(service: secureDataService, account: dataKey)
        XCTAssertEqual(canonical.status, errSecSuccess)
        XCTAssertTrue(KeychainItemOwner.isTagged(attributes: canonical.attributes ?? [:], tag: KeychainItemOwner.dataTag))
        XCTAssertNotEqual(storedValue(service: secureDataService, account: dataKey), "interrupted")
        XCTAssertFalse(protectedItemExists(service: secureDataService, account: staged))
    }

    func testCredentialWriteOverLeftoverStageAndOccupiedSlotEndsWithTheNewValueAtTheSlot() throws {
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: "bob", value: "interrupted")
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "last stored")

        try plugin.storeProtectedCredentialsReplacingExisting(NativeBiometricPlugin.Credentials(username: "bob", password: "new"), server, 2)

        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertNotEqual(storedValue(service: server, account: "bob"), "interrupted")
        XCTAssertFalse(protectedItemExists(service: server, account: staged))
    }

    func testFailedPromotionCleanupOfOlderStageLeavesPendingWriteAuthoritative() throws {
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: "bob", value: "canonical-old")
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "staged-authoritative")

        plugin.testPromotionStagedDeletionHook = { account in
            if account == staged {
                throw WriteError()
            }
        }
        defer { plugin.testPromotionStagedDeletionHook = nil }

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "attempt-new"),
            server,
            2
        )

        let read = plugin.readProtectedCredentials(server, context: LAContext())
        XCTAssertEqual(read.credentials?.password, "attempt-new")
        XCTAssertNotEqual(read.credentials?.password, "staged-authoritative")

        plugin.testPromotionStagedDeletionHook = nil
        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "retry-finish"),
            server,
            2
        )
        let retryRead = plugin.readProtectedCredentials(server, context: LAContext())
        XCTAssertEqual(retryRead.credentials?.password, "retry-finish")
    }

    func testFailedCleanupAfterStagedRecoveryKeepsRecoveredStagedCopy() throws {
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: "bob", value: "canonical-old")
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "staged-authoritative")
        addStandInProtectedItem(service: server, account: "alice", tag: KeychainItemOwner.credentialsTag, value: "alice-secret")

        XCTAssertThrowsError(
            try plugin.storeProtectedCredentialsReplacingExisting(
                NativeBiometricPlugin.Credentials(username: "bob", password: "attempt-new"),
                server,
                2,
                deleteOtherAccount: { account in
                    if account == "alice" {
                        throw WriteError()
                    }
                    return false
                }
            )
        )

        XCTAssertEqual(storedValue(service: server, account: staged), "staged-authoritative")
        XCTAssertTrue(protectedItemExists(service: server, account: staged))
    }

    func testCredentialWriteOverLeftoverStageSucceedsAgainOnRetry() throws {
        let staged = KeychainItemOwner.stagedAccount("bob")
        addStandInProtectedItem(service: server, account: "bob", value: "interrupted")
        addStandInProtectedItem(service: server, account: staged, tag: KeychainItemOwner.stagedCredentialsTag, value: "last stored")

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2
        )
        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "newer"),
            server,
            2
        )

        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertFalse(protectedItemExists(service: server, account: staged))
    }

    func testCredentialWriteRecoversBiometricStagedCopyWithoutReadingPassword() throws {
        let staged = KeychainItemOwner.stagedAccount("bob")
        let canonical = NativeBiometricPlugin.Credentials(username: "bob", password: "interrupted")
        let stagedCredentials = NativeBiometricPlugin.Credentials(username: staged, password: "last stored")
        do {
            try plugin.storeProtectedCredentials(canonical, server, 2)
            try plugin.storeProtectedCredentials(stagedCredentials, server, 2, staged: true)
        } catch NativeBiometricPlugin.KeychainError.unhandledError(let status) {
            if status == errSecAuthFailed || status == errSecNotAvailable {
                throw XCTSkip("This host cannot store items that require a passcode (status \(status))")
            }
            throw NativeBiometricPlugin.KeychainError.unhandledError(status: status)
        }

        let stagedLookup = plugin.slotAttributes(service: server, account: staged)
        XCTAssertEqual(stagedLookup.status, errSecSuccess)
        XCTAssertTrue(itemHasAccessPolicy(service: server, account: staged))

        plugin.testRecordStagedRecoveryPasswordReads = true
        defer { plugin.testRecordStagedRecoveryPasswordReads = false }

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2
        )

        XCTAssertFalse(plugin.testStagedRecoveryPasswordReadRecorded)
        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertFalse(protectedItemExists(service: server, account: staged))
    }

    func testProtectedCredentialWriteSurfacesPartialCleanupWhenPlainDeletionStopsAfterFirstRow() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "alice", password: "1"), server)
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "bob", password: "2"), server)
        var deletedDuringHook = 0
        plugin.testPlainCredentialRowDeletionHook = { count in
            deletedDuringHook = count
            if count >= 1 {
                throw WriteError()
            }
        }

        XCTAssertThrowsError(
            try plugin.storeProtectedCredentialsReplacingExisting(
                NativeBiometricPlugin.Credentials(username: "new", password: "new-pw"),
                server,
                2
            )
        ) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }
        XCTAssertEqual(deletedDuringHook, 1)
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
    }

    // Partial protected cleanup keeps the plain write and reports it.

    func testPartialCleanupKeepsPlainDataOnRead() throws {
        try plugin.storeDataInKeychain("new", dataKey)
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedDataTag, value: "staged")
        deleteRow(service: secureDataService, account: dataKey)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: dataKey, kind: .data)
        try KeychainPendingPlainReplacement.markPlainUpdateCommitted(account: dataKey, kind: .data)

        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testPendingDataMarkerDoesNotRetagCredentialAtSameUsername() throws {
        addStandInProtectedItem(
            service: pendingPlainService,
            account: dataKey,
            tag: KeychainItemOwner.credentialsTag,
            value: "password"
        )
        try KeychainPendingPlainReplacement.mark(account: dataKey, kind: .data)

        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
        let slot = plugin.slotAttributes(service: pendingPlainService, account: dataKey)
        XCTAssertEqual(slot.status, errSecSuccess)
        XCTAssertTrue(KeychainItemOwner.isCredentialOwned(attributes: slot.attributes ?? [:]))
    }

    func testProtectedCredentialsOnPendingServiceReportAsSaved() throws {
        addStandInProtectedItem(
            service: pendingPlainService,
            account: "user",
            tag: KeychainItemOwner.credentialsTag,
            value: "password"
        )
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(pendingPlainService, includeAmbiguous: true))
    }

    func testPendingPlainServiceCountsLegacyUntaggedCredentialsWithoutIncludeAmbiguous() throws {
        addLegacyUntaggedProtectedCredential(service: pendingPlainService, account: "legacy")
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(pendingPlainService))
    }

    func testPendingPlainServiceImplicitCleanupRetiresLegacyUntaggedCredentialsNotMarkers() throws {
        addLegacyUntaggedProtectedCredential(service: pendingPlainService, account: "legacy")
        try KeychainPendingPlainReplacement.mark(account: server, kind: .credentials)

        try plugin.deleteProtectedCredentials(pendingPlainService)

        XCTAssertFalse(protectedItemExists(service: pendingPlainService, account: "legacy"))
        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: server, kind: .credentials))
    }

    func testCredentialCleanupDoesNotDeleteUnrelatedPendingDataMarker() throws {
        try KeychainPendingPlainReplacement.mark(account: dataKey, kind: .data)
        addStandInProtectedItem(
            service: pendingPlainService,
            account: "other",
            tag: KeychainItemOwner.credentialsTag,
            value: "password"
        )

        try plugin.deleteProtectedCredentials(pendingPlainService, includeAmbiguous: true)

        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
        XCTAssertFalse(try plugin.checkProtectedCredentialsExist(pendingPlainService, includeAmbiguous: true))
    }

    func testPlainCredentialWriteToPendingServiceKeepsUnrelatedDataMarker() throws {
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: dataKey, kind: .data)
        try KeychainPendingPlainReplacement.markPlainUpdateCommitted(account: dataKey, kind: .data)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        try plugin.storeDataInKeychain("plain", dataKey)

        try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "user", password: "pw"),
            pendingPlainService
        )

        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "plain")
    }

    func testPartialPlainMarkerSurvivesMarkBeforeProtectedDelete() throws {
        try plugin.storeDataInKeychain("new", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected(
            "newer",
            dataKey,
            deleteProtected: { throw LegacyItemMigration.PartialCleanup(underlying: WriteError()) }
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }

        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "newer")
    }

    func testRetryPlainDataWriteCommitsPreExistingUncommittedMarker() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: dataKey, kind: .data)
        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: dataKey, kind: .data))

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected(
            "newer",
            dataKey,
            deleteProtected: { throw LegacyItemMigration.PartialCleanup(underlying: WriteError()) }
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }

        XCTAssertTrue(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: dataKey, kind: .data))
        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "newer")
    }

    func testRetryPlainCredentialWriteCommitsPreExistingUncommittedMarker() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: server, kind: .credentials)
        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: server, kind: .credentials))

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "user", password: "newer"),
            server,
            deleteProtected: { throw LegacyItemMigration.PartialCleanup(underlying: WriteError()) }
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }

        XCTAssertTrue(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: server, kind: .credentials))
        XCTAssertFalse(try plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertEqual(internetPasswordRows(server)["user"], "newer")
    }

    func testFailedProtectedCleanupBeforeDeletionClearsNewPendingPlainMarkerForData() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected(
            "newer",
            dataKey,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "plain")
    }

    func testFailedProtectedCleanupBeforeDeletionClearsNewPendingPlainMarkerForCredentials() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "user", password: "newer"),
            server,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: server, kind: .credentials))
        XCTAssertEqual(internetPasswordRows(server)["user"], "plain")
    }

    func testFailedPlainRollbackRetainsNewPendingPlainMarkerForCredentials() throws {
        let credentials = NativeBiometricPlugin.Credentials(username: "user", password: "plain")
        try plugin.storeCredentialsInKeychain(credentials, server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "user", password: "newer"),
            server,
            deleteProtected: {
                try self.plugin.deleteCredentialRow(self.server, credentials.username)
                throw WriteError()
            }
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.RollbackFailed)
        }

        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: server, kind: .credentials))
    }

    func testPlainMarkerCommitFailureRollsBackDataWrite() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        plugin.plainUpdateCommittedMarkerWriter = { _, _ in throw WriteError() }
        defer { plugin.plainUpdateCommittedMarkerWriter = nil }

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected("newer", dataKey, deleteProtected: { throw WriteError() })) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "plain")
        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
    }

    func testPlainMarkerCommitFailureRollsBackCredentialWrite() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        plugin.plainUpdateCommittedMarkerWriter = { _, _ in throw WriteError() }
        defer { plugin.plainUpdateCommittedMarkerWriter = nil }

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "user", password: "newer"),
            server,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertEqual(internetPasswordRows(server)["user"], "plain")
        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: server, kind: .credentials))
    }

    func testPlainCredentialWriteRollbackRestoresPriorAuthoritativeUsername() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "A", password: "pw-a"), server)
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "B", password: "pw-b"), server)
        try KeychainPendingPlainReplacement.setPendingPlainCredentialUsername(logicalServer: server, username: "B")
        addStandInProtectedItem(service: server, account: "A", tag: KeychainItemOwner.credentialsTag)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "A", password: "pw-a-new"),
            server,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertEqual(KeychainPendingPlainReplacement.pendingPlainCredentialUsername(logicalServer: server), "B")
        XCTAssertEqual(internetPasswordRows(server)["A"], "pw-a")
        XCTAssertEqual(internetPasswordRows(server)["B"], "pw-b")
    }

    func testProtectedCredentialWriteRejectsUsernameMarkerOccupyingCanonicalSlot() throws {
        let markerAtSlot: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: server,
            kSecAttrAccount as String: "user",
            kSecAttrGeneric as String: KeychainPendingPlainReplacement.credentialsUsernameTag,
            kSecValueData as String: Data("marker".utf8)
        ]
        XCTAssertEqual(SecItemAdd(markerAtSlot as CFDictionary, nil), errSecSuccess)
        defer {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: server,
                kSecAttrAccount as String: "user"
            ] as CFDictionary)
        }

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "user", password: "pw"),
            server,
            2
        )) { error in
            guard case NativeBiometricPlugin.KeychainError.duplicateItem = error else {
                return XCTFail("Expected duplicateItem, got \(error)")
            }
        }
    }

    func testPendingUsernameMarkerSnapshotFailureLeavesPlainCredentialUnchanged() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        plugin.pendingPlainCredentialUsernameSnapshotReader = { _ in throw WriteError() }
        defer { plugin.pendingPlainCredentialUsernameSnapshotReader = nil }

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "user", password: "newer"),
            server
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertEqual(internetPasswordRows(server)["user"], "plain")
    }

    func testPendingUsernameMarkerFailureRollsBackPlainCredentialWrite() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        plugin.pendingPlainCredentialUsernameWriter = { _, _ in throw WriteError() }
        defer { plugin.pendingPlainCredentialUsernameWriter = nil }

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "user", password: "newer"),
            server,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertEqual(internetPasswordRows(server)["user"], "plain")
        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: server, kind: .credentials))
        XCTAssertNil(KeychainPendingPlainReplacement.pendingPlainCredentialUsername(logicalServer: server))

        let insertServer = server + "-insert"
        addStandInProtectedItem(service: insertServer, account: "other", tag: KeychainItemOwner.credentialsTag)
        defer {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: insertServer
            ] as CFDictionary)
            SecItemDelete([
                kSecClass as String: kSecClassInternetPassword,
                kSecAttrServer as String: insertServer
            ] as CFDictionary)
        }
        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "other", password: "new-pw"),
            insertServer,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is WriteError)
        }

        XCTAssertTrue(internetPasswordRows(insertServer).isEmpty)
        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: insertServer, kind: .credentials))
    }

    func testPlainMarkerCommitFailureRollbackFailureRetainsDataMarker() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        plugin.plainUpdateCommittedMarkerWriter = { [self] _, _ in
            try self.plugin.deleteDataFromKeychain(self.dataKey)
            self.addStandInProtectedItem(
                service: self.plugin.dataService,
                account: self.dataKey,
                tag: KeychainItemOwner.credentialsTag
            )
            throw WriteError()
        }
        defer { plugin.plainUpdateCommittedMarkerWriter = nil }

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected(
            "newer",
            dataKey,
            deleteProtected: { throw WriteError() }
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.RollbackFailed)
        }

        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
    }

    func testFailedPlainRollbackRetainsNewPendingPlainMarkerForData() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected(
            "newer",
            dataKey,
            deleteProtected: {
                try self.plugin.deleteDataFromKeychain(self.dataKey)
                self.addStandInProtectedItem(
                    service: self.plugin.dataService,
                    account: self.dataKey,
                    tag: KeychainItemOwner.credentialsTag
                )
                throw WriteError()
            }
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.RollbackFailed)
        }

        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
    }

    func testPendingPlainMarkerClearIsScopedByKind() throws {
        try KeychainPendingPlainReplacement.mark(account: dataKey, kind: .data)
        try? KeychainPendingPlainReplacement.clear(account: dataKey, kind: .credentials)
        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
        try KeychainPendingPlainReplacement.clear(account: dataKey, kind: .data)
        XCTAssertFalse(KeychainPendingPlainReplacement.exists(account: dataKey, kind: .data))
    }

    func testInterruptedProtectedRewriteRemovesStalePlainDataOnRead() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        let staged = KeychainItemOwner.stagedAccount(dataKey)
        addStandInProtectedItem(service: secureDataService, account: staged, tag: KeychainItemOwner.stagedDataTag, value: "staged")
        deleteRow(service: secureDataService, account: dataKey)

        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    func testPartialProtectedCleanupKeepsThePlainWrite() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "old", password: "old-pw"), server)

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "new", password: "new-pw"),
            server,
            deleteProtected: { throw LegacyItemMigration.PartialCleanup(underlying: WriteError()) }
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }

        XCTAssertEqual(internetPasswordRows(server), ["old": "old-pw", "new": "new-pw"])
    }

    func testPostCleanupDataMarkerClearFailureKeepsNewPlainDataWithoutPriorRow() throws {
        addStandInProtectedItem(service: plugin.secureDataService, account: dataKey, tag: KeychainItemOwner.dataTag)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: dataKey, kind: .data)
        plugin.plainDataMarkerClearAfterReplacement = { _ in throw WriteError() }
        defer { plugin.plainDataMarkerClearAfterReplacement = nil }

        XCTAssertThrowsError(try plugin.storePlainDataReplacingProtected("new-plain", dataKey)) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }

        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
        XCTAssertEqual(storedValue(service: plugin.dataService, account: dataKey), "new-plain")
    }

    func testPostCleanupSiblingDeletionFailureKeepsNewPlainCredential() throws {
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        plugin.plainCredentialSiblingDeletion = { _, _ in throw WriteError() }
        defer { plugin.plainCredentialSiblingDeletion = nil }

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "new", password: "new-pw"),
            server
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }

        XCTAssertFalse(try plugin.checkProtectedCredentialsExist(server))
        let stored = try plugin.getCredentialsFromKeychain(server)
        XCTAssertEqual(stored.username, "new")
        XCTAssertEqual(stored.password, "new-pw")
    }

    func testProtectedCredentialWriteDoesNotCommitPlainMarkerDuringLegacyCleanup() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: server, kind: .credentials)

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "user", password: "protected"),
            server,
            2
        )

        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: server, kind: .credentials))
        XCTAssertFalse(plugin.checkCredentialsExist(server))
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
    }

    func testFailedProtectedLegacyRemovalLeavesPlainMarkerUncommittedAndRejectsStalePlainRead() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: server, kind: .credentials)

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "user", password: "protected"),
            server,
            2,
            deleteLegacy: { _ in throw WriteError() }
        ))

        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: server, kind: .credentials))
        XCTAssertTrue(plugin.checkCredentialsExist(server))
        XCTAssertTrue(try plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertThrowsError(try plugin.getCredentialsFromKeychain(server))
    }

    func testPostCleanupSiblingDeletionFailurePrefersNewUsernameOnRead() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "old", password: "old-pw"), server)
        addStandInProtectedItem(service: server, account: "user", tag: KeychainItemOwner.credentialsTag)
        plugin.plainCredentialSiblingDeletion = { _, _ in throw WriteError() }
        defer { plugin.plainCredentialSiblingDeletion = nil }

        XCTAssertThrowsError(try plugin.storePlainCredentialsReplacingProtected(
            NativeBiometricPlugin.Credentials(username: "new", password: "new-pw"),
            server
        )) { error in
            XCTAssertTrue(error is LegacyItemMigration.PartialCleanup)
        }

        let stored = try plugin.getCredentialsFromKeychain(server)
        XCTAssertEqual(stored.username, "new")
        XCTAssertEqual(stored.password, "new-pw")
    }
}

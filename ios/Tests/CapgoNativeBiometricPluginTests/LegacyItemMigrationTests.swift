import LocalAuthentication
import Security
import XCTest
@testable import NativeBiometricPlugin

final class LegacyItemMigrationTests: XCTestCase {

    private struct StepError: Error {}

    private func runReplace(
        add: LegacyItemMigration.ProtectedAdd,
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
                deleteLegacy: { try step("deleteLegacy") },
                deleteSupersededProtected: { stagedInUse in try step(stagedInUse ? "deleteSupersededKeepStaged" : "deleteSuperseded") },
                addStaged: { try step("addStaged") },
                removeStaged: { try step("removeStaged") },
                deleteOccupiedSlot: { try step("deleteSlot") },
                addToSlot: { try step("addToSlot") }
            )
            return (steps, false)
        } catch {
            return (steps, true)
        }
    }

    func testPlainItemIsRemovedAfterProtectedWrite() {
        let result = runReplace(add: .added)
        XCTAssertFalse(result.threw)
        XCTAssertEqual(result.steps, ["add", "deleteLegacy", "deleteSuperseded"])
    }

    func testFailedProtectedWriteKeepsPlainItemUntouched() {
        let result = runReplace(add: .added, failAt: "add")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add"])
    }

    func testFailedPlainRemovalRemovesOnlyTheAddedItem() {
        let result = runReplace(add: .added, failAt: "deleteLegacy")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "deleteLegacy", "removeAdded"])
    }

    func testFailedSupersededRemovalRemovesOnlyTheAddedItem() {
        let result = runReplace(add: .added, failAt: "deleteSuperseded")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "deleteLegacy", "deleteSuperseded", "removeAdded"])
    }

    // Occupied slot: the new value is stored as a staged copy before anything is removed.

    private let occupiedSuccess = [
        "add", "addStaged", "deleteLegacy", "deleteSupersededKeepStaged", "deleteSlot", "addToSlot", "removeStaged"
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

    func testOccupiedSlotIsKeptWhenPlainRemovalFails() {
        let result = runReplace(add: .slotOccupied, failAt: "deleteLegacy")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "deleteLegacy", "removeStaged"])
    }

    func testOccupiedSlotIsKeptWhenSupersededRemovalFails() {
        let result = runReplace(add: .slotOccupied, failAt: "deleteSupersededKeepStaged")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "deleteLegacy", "deleteSupersededKeepStaged", "removeStaged"])
    }

    func testOccupiedSlotIsKeptWhenItsRemovalFails() {
        let result = runReplace(add: .slotOccupied, failAt: "deleteSlot")
        XCTAssertTrue(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "deleteLegacy", "deleteSupersededKeepStaged", "deleteSlot", "removeStaged"])
    }

    func testFailedMoveToSlotKeepsTheStagedCopyAsTheStoredValue() {
        let result = runReplace(add: .slotOccupied, failAt: "addToSlot")
        XCTAssertFalse(result.threw)
        XCTAssertEqual(result.steps, ["add", "addStaged", "deleteLegacy", "deleteSupersededKeepStaged", "deleteSlot", "addToSlot"])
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

    func testDataServiceNamesAreReservedForCredentialCleanup() throws {
        let plugin = NativeBiometricPlugin()
        XCTAssertTrue(plugin.isReservedKeychainService("CapgoNativeBiometricData"))
        XCTAssertTrue(plugin.isReservedKeychainService("CapgoNativeBiometricSecureData"))
        XCTAssertFalse(plugin.isReservedKeychainService("example.com"))
        // Without keychain access (Swift package test host) the lookup fails and must throw instead of reporting none.
        do {
            let found = try plugin.removeLegacyCredentialsIfProtected("CapgoNativeBiometricData")
            XCTAssertFalse(found)
        } catch NativeBiometricPlugin.KeychainError.unhandledError(let status) {
            XCTAssertEqual(status, errSecMissingEntitlement)
        }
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

    override func setUpWithError() throws {
        let suffix = UUID().uuidString
        server = "legacy-test-\(suffix).example.com"
        dataKey = "legacy-test-key-\(suffix)"
        try requireKeychain()
    }

    override func tearDown() {
        try? plugin.deleteCredentialsFromKeychain(server)
        try? plugin.deleteProtectedCredentials(server)
        try? plugin.deleteDataFromKeychain(dataKey)
        try? plugin.deleteProtectedData(dataKey)
        super.tearDown()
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

    private func addStandInProtectedItem(service: String, account: String, tag: Data? = nil, value: String = "secret") {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(value.utf8)
        ]
        if let tag = tag {
            query[kSecAttrGeneric as String] = tag
        }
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

    func testCredentialsReadIgnoresDataItemsWithTheSameServiceName() throws {
        let reserved = "CapgoNativeBiometricData"
        let username = "user-\(UUID().uuidString)"
        defer { deleteInternetPassword(server: reserved, account: username) }
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: username, password: "pw"), reserved)
        try plugin.storeDataInKeychain("value", dataKey)

        XCTAssertFalse(try plugin.removeLegacyCredentialsIfProtected(reserved))
        XCTAssertTrue(plugin.checkCredentialsExist(reserved))
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testPlainWriteRemovesProtectedItem() throws {
        addStandInProtectedItem(service: "CapgoNativeBiometricSecureData", account: dataKey, tag: KeychainItemOwner.dataTag)

        try plugin.deleteProtectedData(dataKey)

        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
    }

    func testDataReadKeepsPlainItemWhenNoProtectedItemExists() throws {
        try plugin.storeDataInKeychain("value", dataKey)

        XCTAssertFalse(plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testDataReadRemovesPlainItemWhenProtectedItemExists() throws {
        try plugin.storeDataInKeychain("value", dataKey)
        addStandInProtectedItem(service: "CapgoNativeBiometricSecureData", account: dataKey, tag: KeychainItemOwner.dataTag)

        XCTAssertTrue(plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertFalse(plugin.checkDataExist(dataKey))
        XCTAssertTrue(plugin.checkProtectedDataExist(dataKey))
    }

    // Failed protected writes (stale credential migration). The earlier protected item is a stand-in without access
    // control, so its value can be read back to prove it was kept.

    private struct WriteError: Error {}

    private func storedValue(service: String, account: String) -> String? {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func protectedItemExists(service: String, account: String) -> Bool {
        return KeychainExistenceCheck.protectedItemExists(service: service, account: account)
    }

    func testFailedPlainRemovalAfterRotationKeepsEarlierProtectedCredentials() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "alice", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "alice")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { throw WriteError() }
        ))

        XCTAssertEqual(storedValue(service: server, account: "alice"), "secret")
        XCTAssertFalse(protectedItemExists(service: server, account: "bob"))
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testFailedPlainRemovalOnSameUsernameKeepsEarlierProtectedItem() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "bob", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "bob")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { throw WriteError() }
        ))

        XCTAssertEqual(storedValue(service: server, account: "bob"), "secret")
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testFailedRemovalOfOtherAccountDoesNotLeaveNewItemStored() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "alice", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "alice")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { try self.plugin.deleteCredentialsFromKeychain(self.server) },
            deleteOtherAccount: { _ in throw WriteError() }
        ))

        XCTAssertFalse(protectedItemExists(service: server, account: "bob"))
        XCTAssertEqual(storedValue(service: server, account: "alice"), "secret")
        // The plain copy was superseded by alice's protected item already, so reads still fail as before the call.
        XCTAssertTrue(try plugin.removeLegacyCredentialsIfProtected(server))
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
            deleteLegacy: { try self.plugin.deleteCredentialsFromKeychain(self.server) }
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
            deleteLegacy: { try self.plugin.deleteCredentialsFromKeychain(self.server) }
        )

        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertNotEqual(storedValue(service: server, account: "bob"), "secret")
        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
        XCTAssertFalse(plugin.checkCredentialsExist(server))
    }

    func testFailedPlainRemovalKeepsEarlierProtectedData() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: "CapgoNativeBiometricSecureData", account: dataKey, tag: KeychainItemOwner.dataTag)

        XCTAssertThrowsError(try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { throw WriteError() }
        ))

        XCTAssertEqual(storedValue(service: "CapgoNativeBiometricSecureData", account: dataKey), "secret")
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testFailedPlainRemovalDoesNotLeaveNewProtectedDataStored() throws {
        try plugin.storeDataInKeychain("plain", dataKey)

        XCTAssertThrowsError(try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { throw WriteError() }
        ))

        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
        XCTAssertTrue(plugin.checkDataExist(dataKey))
    }

    func testSuccessfulProtectedDataWriteReplacesEarlierItemAndPlainCopy() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(service: "CapgoNativeBiometricSecureData", account: dataKey, tag: KeychainItemOwner.dataTag)

        try plugin.storeProtectedDataReplacingExisting(
            "new",
            dataKey,
            2,
            deleteLegacy: { try self.plugin.deleteDataFromKeychain(self.dataKey) }
        )

        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
        XCTAssertNotEqual(storedValue(service: "CapgoNativeBiometricSecureData", account: dataKey), "secret")
        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    // Staged copies: left only when the last move to the slot failed. Reads use them, the next write replaces them.

    func testStagedCredentialCopyIsReadAsTheStoredCredentials() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"))

        let selection = plugin.preferredProtectedCredentialAccount(server)

        XCTAssertEqual(selection.status, errSecSuccess)
        XCTAssertEqual(selection.account.map(KeychainItemOwner.publicAccount), "bob")
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
    }

    func testStagedCredentialCopyIsPreferredOverTheItemItReplaces() {
        addStandInProtectedItem(service: server, account: "bob")
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"))

        XCTAssertEqual(plugin.preferredProtectedCredentialAccount(server).account, KeychainItemOwner.stagedAccount("bob"))
    }

    func testLeftoverStagedCopyIsReadBackWithTheOriginalAccountName() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"))

        let read = plugin.readProtectedCredentials(server, context: LAContext())

        XCTAssertEqual(read.status, errSecSuccess)
        XCTAssertEqual(read.credentials?.username, "bob")
        XCTAssertEqual(read.credentials?.password, "secret")
        XCTAssertFalse(read.credentials?.username.contains(KeychainItemOwner.stagedSuffix) ?? true)
    }

    func testStagedCopyReadBackIsTheNewestValueAndReportsTheOriginalAccountName() throws {
        addStandInProtectedItem(service: server, account: "bob")
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), value: "newest")

        let read = plugin.readProtectedCredentials(server, context: LAContext())

        XCTAssertEqual(read.credentials?.username, "bob")
        XCTAssertEqual(read.credentials?.password, "newest")
    }

    func testLeftoverStagedCopyIsCleanedUpByTheNextWriteAndTheNewValueIsRead() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), value: "stale")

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
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"), value: "stale")

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "carol", password: "new"),
            server,
            2
        )

        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
        XCTAssertTrue(protectedItemExists(service: server, account: "carol"))
    }

    func testLeftoverStagedDataCopyIsCleanedUpByTheNextWrite() throws {
        let service = "CapgoNativeBiometricSecureData"
        addStandInProtectedItem(service: service, account: KeychainItemOwner.stagedAccount(dataKey), tag: KeychainItemOwner.dataTag, value: "stale")
        defer { try? plugin.deleteProtectedData(dataKey) }

        try plugin.storeProtectedDataReplacingExisting("new", dataKey, 2)

        XCTAssertFalse(protectedItemExists(service: service, account: KeychainItemOwner.stagedAccount(dataKey)))
        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
    }

    func testNextCredentialWriteRemovesALeftoverStagedCopy() throws {
        addStandInProtectedItem(service: server, account: KeychainItemOwner.stagedAccount("bob"))

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2
        )

        XCTAssertTrue(protectedItemExists(service: server, account: "bob"))
        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
    }

    func testFailedPlainRemovalOnSameUsernameLeavesNoStagedCopy() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "bob", password: "plain"), server)
        addStandInProtectedItem(service: server, account: "bob")

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: "bob", password: "new"),
            server,
            2,
            deleteLegacy: { throw WriteError() }
        ))

        XCTAssertEqual(storedValue(service: server, account: "bob"), "secret")
        XCTAssertFalse(protectedItemExists(service: server, account: KeychainItemOwner.stagedAccount("bob")))
    }

    func testStagedDataCopyCountsAsTheProtectedCopy() throws {
        try plugin.storeDataInKeychain("plain", dataKey)
        addStandInProtectedItem(
            service: "CapgoNativeBiometricSecureData",
            account: KeychainItemOwner.stagedAccount(dataKey),
            tag: KeychainItemOwner.dataTag
        )
        defer { try? plugin.deleteProtectedData(dataKey) }

        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(dataKey))
        XCTAssertTrue(plugin.removeLegacyDataIfProtected(dataKey))
        XCTAssertFalse(plugin.checkDataExist(dataKey))
    }

    func testDataDeleteRemovesTheStagedCopyToo() throws {
        addStandInProtectedItem(service: "CapgoNativeBiometricSecureData", account: dataKey, tag: KeychainItemOwner.dataTag)
        addStandInProtectedItem(
            service: "CapgoNativeBiometricSecureData",
            account: KeychainItemOwner.stagedAccount(dataKey),
            tag: KeychainItemOwner.dataTag
        )

        try plugin.deleteProtectedData(dataKey, includingUntagged: true)

        XCTAssertFalse(plugin.checkProtectedDataExist(dataKey))
    }

    func testSuccessfulProtectedDataWriteOverOccupiedSlotLeavesNoStagedCopy() throws {
        addStandInProtectedItem(service: "CapgoNativeBiometricSecureData", account: dataKey, tag: KeychainItemOwner.dataTag)

        try plugin.storeProtectedDataReplacingExisting("new", dataKey, 2)

        XCTAssertNotEqual(storedValue(service: "CapgoNativeBiometricSecureData", account: dataKey), "secret")
        XCTAssertFalse(protectedItemExists(service: "CapgoNativeBiometricSecureData", account: KeychainItemOwner.stagedAccount(dataKey)))
    }
}

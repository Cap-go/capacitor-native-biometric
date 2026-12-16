import Security
import XCTest
@testable import NativeBiometricPlugin

final class LegacyItemMigrationTests: XCTestCase {

    private struct StepError: Error {}

    func testPlainItemIsRemovedAfterProtectedWrite() throws {
        var steps: [String] = []
        try LegacyItemMigration.replaceLegacy(
            storeProtected: { steps.append("store") },
            deleteProtected: { steps.append("rollback") },
            deleteLegacy: { steps.append("deleteLegacy") }
        )
        XCTAssertEqual(steps, ["store", "deleteLegacy"])
    }

    func testFailedProtectedWriteKeepsPlainItemUntouched() {
        var steps: [String] = []
        XCTAssertThrowsError(
            try LegacyItemMigration.replaceLegacy(
                storeProtected: { steps.append("store"); throw StepError() },
                deleteProtected: { steps.append("rollback") },
                deleteLegacy: { steps.append("deleteLegacy") }
            )
        )
        XCTAssertEqual(steps, ["store"])
    }

    func testFailedPlainRemovalRollsBackProtectedWrite() {
        var steps: [String] = []
        XCTAssertThrowsError(
            try LegacyItemMigration.replaceLegacy(
                storeProtected: { steps.append("store") },
                deleteProtected: { steps.append("rollback") },
                deleteLegacy: { steps.append("deleteLegacy"); throw StepError() }
            )
        )
        XCTAssertEqual(steps, ["store", "deleteLegacy", "rollback"])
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

    func testReadStillFailsWhenPlainRemovalFails() {
        let mustFail = LegacyItemMigration.removeLegacyIfProtected(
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
        XCTAssertFalse(plugin.removeLegacyCredentialsIfProtected("CapgoNativeBiometricData"))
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

    private func addStandInProtectedItem(service: String, account: String, tag: Data? = nil) {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data("secret".utf8)
        ]
        if let tag = tag {
            query[kSecAttrGeneric as String] = tag
        }
        XCTAssertEqual(SecItemAdd(query as CFDictionary, nil), errSecSuccess)
    }

    func testCredentialsReadKeepsPlainItemWhenNoProtectedItemExists() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "pw"), server)

        XCTAssertFalse(plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertTrue(plugin.checkCredentialsExist(server))
    }

    func testCredentialsReadRemovesPlainItemWhenProtectedItemExists() throws {
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "pw"), server)
        addStandInProtectedItem(service: server, account: "user")

        XCTAssertTrue(plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertFalse(plugin.checkCredentialsExist(server))
        XCTAssertTrue(plugin.checkProtectedCredentialsExist(server))
    }

    func testCredentialsReadIgnoresDataItemsWithTheSameServiceName() throws {
        let reserved = "CapgoNativeBiometricData"
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "pw"), reserved)
        defer { try? plugin.deleteCredentialsFromKeychain(reserved) }
        try plugin.storeDataInKeychain("value", dataKey)

        XCTAssertFalse(plugin.removeLegacyCredentialsIfProtected(reserved))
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
}

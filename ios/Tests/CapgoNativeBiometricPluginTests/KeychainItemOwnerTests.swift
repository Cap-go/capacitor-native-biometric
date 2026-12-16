import XCTest
import Security
import LocalAuthentication
@testable import NativeBiometricPlugin

final class KeychainItemOwnerTests: XCTestCase {

    func testOwnerTagsDiffer() {
        XCTAssertNotEqual(KeychainItemOwner.dataTag, KeychainItemOwner.credentialsTag)
    }

    func testOwnedQueryMatchesServiceAccountAndTag() {
        let query = KeychainItemOwner.query(service: "CapgoNativeBiometricSecureData", account: "token", tag: KeychainItemOwner.dataTag)

        XCTAssertEqual(query[kSecAttrService as String] as? String, "CapgoNativeBiometricSecureData")
        XCTAssertEqual(query[kSecAttrAccount as String] as? String, "token")
        XCTAssertEqual(query[kSecAttrGeneric as String] as? Data, KeychainItemOwner.dataTag)
        XCTAssertNotEqual(query[kSecAttrGeneric as String] as? Data, KeychainItemOwner.credentialsTag)
    }

    func testOwnedQueryOmitsAccountWhenNotProvided() {
        let query = KeychainItemOwner.query(service: "server", tag: KeychainItemOwner.credentialsTag)

        XCTAssertNil(query[kSecAttrAccount as String])
        XCTAssertEqual(query[kSecAttrGeneric as String] as? Data, KeychainItemOwner.credentialsTag)
    }

    func testIsTaggedOnlyMatchesTheSameTag() {
        let dataItem: [String: Any] = [kSecAttrGeneric as String: KeychainItemOwner.dataTag]
        let credentialItem: [String: Any] = [kSecAttrGeneric as String: KeychainItemOwner.credentialsTag]
        let legacyItem: [String: Any] = [:]

        XCTAssertTrue(KeychainItemOwner.isTagged(attributes: dataItem, tag: KeychainItemOwner.dataTag))
        XCTAssertFalse(KeychainItemOwner.isTagged(attributes: credentialItem, tag: KeychainItemOwner.dataTag))
        XCTAssertFalse(KeychainItemOwner.isTagged(attributes: legacyItem, tag: KeychainItemOwner.dataTag))
    }

    func testExistenceQueryAddsGenericTagOnlyWhenRequested() {
        let tagged = KeychainExistenceCheck.protectedItemExistenceQuery(
            service: "CapgoNativeBiometricSecureData",
            account: "token",
            generic: KeychainItemOwner.dataTag
        )
        let untagged = KeychainExistenceCheck.protectedItemExistenceQuery(service: "CapgoNativeBiometricSecureData", account: "token")

        XCTAssertEqual(tagged[kSecAttrGeneric as String] as? Data, KeychainItemOwner.dataTag)
        XCTAssertNil(untagged[kSecAttrGeneric as String])
    }

    private let defaultAccessible = kSecAttrAccessibleWhenUnlocked as String
    private let protectedAccessible = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String

    func testPlainDataCleanupKeepsCredentialsTaggedItems() {
        XCTAssertFalse(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: true, dataTagged: false, lookupStatus: errSecSuccess, accessible: defaultAccessible))
        XCTAssertFalse(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: true, dataTagged: true, lookupStatus: errSecSuccess, accessible: defaultAccessible))
    }

    func testPlainDataCleanupRemovesDataTaggedItems() {
        XCTAssertTrue(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: false, dataTagged: true, lookupStatus: errSecItemNotFound, accessible: nil))
    }

    func testPlainDataCleanupRemovesUntaggedItemsWithDefaultAccessibility() {
        // Plain data written by an older version.
        XCTAssertTrue(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: false, dataTagged: false, lookupStatus: errSecSuccess, accessible: defaultAccessible))
    }

    func testPlainDataCleanupKeepsUntaggedItemsStoredLikeProtectedItems() {
        // Protected credentials of a server named like the data service, written by an older version.
        XCTAssertFalse(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: false, dataTagged: false, lookupStatus: errSecSuccess, accessible: protectedAccessible))
    }

    func testPlainDataCleanupKeepsItemsWhoseLookupFails() {
        XCTAssertFalse(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: false, dataTagged: false, lookupStatus: errSecItemNotFound, accessible: nil))
        XCTAssertFalse(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: false, dataTagged: false, lookupStatus: errSecInteractionNotAllowed, accessible: nil))
        XCTAssertFalse(KeychainItemOwner.shouldDeletePlainData(credentialsTagged: false, dataTagged: false, lookupStatus: errSecSuccess, accessible: nil))
    }

    func testProtectedCredentialItemIsRecognisedByTagOrAccessibility() {
        let protectedAccessible = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String
        let defaultAccessible = kSecAttrAccessibleWhenUnlocked as String

        XCTAssertTrue(KeychainItemOwner.isProtectedCredentialItem(attributes: [kSecAttrGeneric as String: KeychainItemOwner.credentialsTag, kSecAttrAccessible as String: defaultAccessible]))
        XCTAssertTrue(KeychainItemOwner.isProtectedCredentialItem(attributes: [kSecAttrAccessible as String: protectedAccessible]))
        XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: [kSecAttrGeneric as String: KeychainItemOwner.dataTag, kSecAttrAccessible as String: protectedAccessible]))
        XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: [kSecAttrAccessible as String: defaultAccessible]))
        XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: [:]))
    }

    func testReservedCredentialServersAreNotMatchedAsData() {
        let plugin = NativeBiometricPlugin()
        // Nothing is stored, so neither lookup may report an item, whatever the keychain access of the host.
        XCTAssertFalse(plugin.checkOwnedProtectedDataExist("token-\(UUID().uuidString)"))
        XCTAssertFalse(plugin.checkProtectedCredentialsExist("CapgoNativeBiometricSecureData"))
    }
}

/// Keychain-backed checks for items that share a service and account. A plain generic password stands in for
/// the protected item. They skip where the keychain is unavailable to the test process (errSecMissingEntitlement).
final class KeychainItemOwnerKeychainTests: XCTestCase {

    private let plugin = NativeBiometricPlugin()
    private let secureService = "CapgoNativeBiometricSecureData"
    private let plainService = "CapgoNativeBiometricData"
    private var key = ""

    override func setUpWithError() throws {
        key = "owner-test-key-\(UUID().uuidString)"
        let probe = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "owner-test-probe-\(UUID().uuidString)",
            kSecValueData as String: Data("x".utf8)
        ] as [String: Any]
        let status = SecItemAdd(probe as CFDictionary, nil)
        if status == errSecMissingEntitlement {
            throw XCTSkip("Keychain is not available to this test host")
        }
        XCTAssertEqual(status, errSecSuccess)
        SecItemDelete(probe as CFDictionary)
    }

    override func tearDown() {
        for service in [secureService, plainService] {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: key
            ] as CFDictionary)
        }
        super.tearDown()
    }

    private func add(service: String, tag: Data?) {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecValueData as String: Data("secret".utf8)
        ]
        if let tag = tag {
            query[kSecAttrGeneric as String] = tag
        }
        XCTAssertEqual(SecItemAdd(query as CFDictionary, nil), errSecSuccess)
    }

    private func exists(service: String, tag: Data? = nil) -> Bool {
        return KeychainExistenceCheck.protectedItemExists(service: service, account: key, generic: tag)
    }

    func testPlainDataWriteKeepsCredentialStoredUnderSecureDataService() throws {
        add(service: secureService, tag: KeychainItemOwner.credentialsTag)

        try plugin.deleteProtectedData(key)

        XCTAssertTrue(exists(service: secureService, tag: KeychainItemOwner.credentialsTag))
    }

    func testExplicitDataDeleteKeepsCredentialStoredUnderSecureDataService() throws {
        add(service: secureService, tag: KeychainItemOwner.credentialsTag)

        try plugin.deleteProtectedData(key, includingUntagged: true)

        XCTAssertTrue(exists(service: secureService, tag: KeychainItemOwner.credentialsTag))
    }

    func testDataReadKeepsPlainDataWhenCredentialOccupiesProtectedSlot() throws {
        try plugin.storeDataInKeychain("plain", key)
        add(service: secureService, tag: KeychainItemOwner.credentialsTag)

        XCTAssertFalse(plugin.removeLegacyDataIfProtected(key))
        XCTAssertTrue(plugin.checkDataExist(key))
    }

    func testDataReadRemovesPlainDataWhenDataOwnedProtectedItemExists() throws {
        try plugin.storeDataInKeychain("plain", key)
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        XCTAssertTrue(plugin.removeLegacyDataIfProtected(key))
        XCTAssertFalse(plugin.checkDataExist(key))
    }

    func testPlainDataWriteRemovesDataOwnedProtectedItem() throws {
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        try plugin.deleteProtectedData(key)

        XCTAssertFalse(exists(service: secureService))
    }

    func testUntaggedProtectedDataIsAmbiguousForCleanupButRemovedByExplicitDelete() throws {
        add(service: secureService, tag: nil)

        XCTAssertFalse(plugin.checkOwnedProtectedDataExist(key))
        try plugin.deleteProtectedData(key)
        XCTAssertTrue(exists(service: secureService))

        try plugin.deleteProtectedData(key, includingUntagged: true)
        XCTAssertFalse(exists(service: secureService))
    }

    func testPlainDataCleanupKeepsCredentialStoredUnderDataService() throws {
        add(service: plainService, tag: KeychainItemOwner.credentialsTag)

        try plugin.deleteDataFromKeychain(key)

        XCTAssertTrue(exists(service: plainService, tag: KeychainItemOwner.credentialsTag))
    }

    func testPlainDataCleanupKeepsUntaggedProtectedCredentialsFromOlderVersions() throws {
        // Same shape as protected credentials of a server named CapgoNativeBiometricData written by an older version:
        // untagged, biometric access control, accessible only when a passcode is set.
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryAny,
            nil
        ) else {
            return XCTFail("Could not create access control")
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: plainService,
            kSecAttrAccount as String: key,
            kSecValueData as String: Data("secret".utf8),
            kSecAttrAccessControl as String: access
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecAuthFailed || status == errSecNotAvailable {
            throw XCTSkip("This host cannot store items that require a passcode (status \(status))")
        }
        XCTAssertEqual(status, errSecSuccess)

        try plugin.deleteDataFromKeychain(key)

        XCTAssertTrue(exists(service: plainService))
    }

    func testPlainDataCleanupRemovesDataWrittenByOlderVersions() throws {
        add(service: plainService, tag: nil)

        try plugin.deleteDataFromKeychain(key)

        XCTAssertFalse(exists(service: plainService))
    }

    func testPlainDataWritesAreTaggedAsData() throws {
        add(service: plainService, tag: nil)

        try plugin.updateDataInKeychain("new", key)

        XCTAssertTrue(exists(service: plainService, tag: KeychainItemOwner.dataTag))
    }

    func testPlainCredentialWriteKeepsDataStoredUnderSameServiceAndAccount() throws {
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        try plugin.removeProtectedCredentialsReplacedByPlainWrite(secureService)

        XCTAssertTrue(exists(service: secureService, tag: KeychainItemOwner.dataTag))
    }

    func testCredentialsReadIgnoresDataStoredUnderSameServiceAndAccount() throws {
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        XCTAssertFalse(plugin.checkProtectedCredentialsExist(secureService))
        XCTAssertFalse(plugin.removeLegacyCredentialsIfProtected(secureService))
    }

    func testCredentialsUnderDataServiceNameAreRemovedByCredentialDelete() throws {
        add(service: secureService, tag: KeychainItemOwner.credentialsTag)

        try plugin.deleteProtectedCredentials(secureService)

        XCTAssertFalse(exists(service: secureService))
    }

    // Legacy untagged protected credentials under the data service names

    private func addLegacyProtectedCredential(service: String, account: String) throws {
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryAny,
            nil
        ) else {
            return XCTFail("Could not create access control")
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data("secret".utf8),
            kSecAttrAccessControl as String: access
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecAuthFailed || status == errSecNotAvailable {
            throw XCTSkip("This host cannot store items that require a passcode (status \(status))")
        }
        XCTAssertEqual(status, errSecSuccess)
    }

    private func readStatus(service: String) -> OSStatus {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        return SecItemCopyMatching(query as CFDictionary, nil)
    }

    func testDeleteCredentialsRemovesLegacyUntaggedProtectedCredentialUnderDataService() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)
        XCTAssertTrue(plugin.checkProtectedCredentialsExist(plainService))

        try plugin.deleteProtectedCredentials(plainService)

        XCTAssertFalse(exists(service: plainService))
    }

    func testDeleteCredentialsRemovesLegacyUntaggedProtectedCredentialUnderSecureDataService() throws {
        try addLegacyProtectedCredential(service: secureService, account: key)
        XCTAssertTrue(plugin.checkProtectedCredentialsExist(secureService))

        try plugin.deleteProtectedCredentials(secureService)

        XCTAssertFalse(exists(service: secureService))
    }

    func testCredentialsReadAfterDeleteFindsNothing() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)

        try plugin.deleteProtectedCredentials(plainService)

        XCTAssertEqual(readStatus(service: plainService), errSecItemNotFound)
        XCTAssertFalse(plugin.checkProtectedCredentialsExist(plainService))
    }

    func testSameUsernameReplacementSucceedsOverLegacyUntaggedProtectedCredential() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: key, password: "new-password"),
            plainService,
            2
        )

        XCTAssertTrue(exists(service: plainService, tag: KeychainItemOwner.credentialsTag))
        XCTAssertTrue(plugin.checkProtectedCredentialsExist(plainService))
    }

    func testPlainDataUnderDataServiceSurvivesCredentialDelete() throws {
        try plugin.storeDataInKeychain("plain", key)
        try addLegacyProtectedCredential(service: plainService, account: key + "-credential")
        defer { SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: plainService, kSecAttrAccount as String: key + "-credential"] as CFDictionary) }

        try plugin.deleteProtectedCredentials(plainService)

        XCTAssertTrue(plugin.checkDataExist(key))
        XCTAssertEqual(readStatus(service: plainService), errSecSuccess)
    }

    func testDataTaggedProtectedItemSurvivesCredentialDelete() throws {
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        try plugin.deleteProtectedCredentials(secureService)

        XCTAssertTrue(exists(service: secureService, tag: KeychainItemOwner.dataTag))
    }
}

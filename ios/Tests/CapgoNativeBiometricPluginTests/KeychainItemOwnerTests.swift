import XCTest
import Security
import LocalAuthentication
@testable import NativeBiometricPlugin

// Keychain scenario suites are kept together per subject; their size is not a code smell here.
// swiftlint:disable type_body_length file_length

final class KeychainItemOwnerTests: XCTestCase {

    func testVerifiedCleanupGroupRequiresTheReadGroupToMatchTheCleanupScope() {
        let scoped = NativeBiometricPlugin.PlainLegacyCleanupScope(accessGroup: "group.a", scoped: true)
        XCTAssertEqual(NativeBiometricPlugin.verifiedCleanupGroup(scoped, verifiedAccessGroup: "group.a"), "group.a")
        XCTAssertNil(NativeBiometricPlugin.verifiedCleanupGroup(scoped, verifiedAccessGroup: "group.b"))
        let unscoped = NativeBiometricPlugin.PlainLegacyCleanupScope(accessGroup: nil, scoped: false)
        XCTAssertNil(NativeBiometricPlugin.verifiedCleanupGroup(unscoped, verifiedAccessGroup: "group.a"))
    }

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

    private func attributes(tag: Data? = nil, accessible: String?) -> [String: Any] {
        var item: [String: Any] = [kSecAttrAccount as String: "token"]
        if let tag = tag { item[kSecAttrGeneric as String] = tag }
        if let accessible = accessible { item[kSecAttrAccessible as String] = accessible }
        return item
    }

    private func plainSlot(_ status: OSStatus, _ item: [String: Any]?) -> KeychainItemOwner.SlotKind {
        return KeychainItemOwner.classifyPlainDataSlot(lookupStatus: status, attributes: item)
    }

    func testPlainDataCleanupKeepsCredentialsTaggedItems() {
        XCTAssertEqual(plainSlot(errSecSuccess, attributes(tag: KeychainItemOwner.credentialsTag, accessible: defaultAccessible)), .kept)
    }

    func testPlainDataCleanupRemovesDataTaggedItems() {
        XCTAssertEqual(plainSlot(errSecSuccess, attributes(tag: KeychainItemOwner.dataTag, accessible: defaultAccessible)), .removable)
    }

    func testPlainDataCleanupRemovesUntaggedItemsWithDefaultAccessibility() {
        // Plain data written by an older version.
        XCTAssertEqual(plainSlot(errSecSuccess, attributes(accessible: defaultAccessible)), .removable)
    }

    func testPlainDataCleanupKeepsUntaggedItemsStoredLikeProtectedItems() {
        // Protected credentials of a server named like the data service, written by an older version.
        XCTAssertEqual(plainSlot(errSecSuccess, attributes(accessible: protectedAccessible)), .kept)
    }

    func testPlainDataSlotIsAbsentOnlyWhenNothingIsFound() {
        XCTAssertEqual(plainSlot(errSecItemNotFound, nil), .absent)
    }

    func testPlainDataSlotIsUnknownWhenTheLookupFails() {
        // A locked device returns errSecInteractionNotAllowed for plain data too, so it proves nothing.
        XCTAssertEqual(plainSlot(errSecInteractionNotAllowed, nil), .unknown(errSecInteractionNotAllowed))
        XCTAssertEqual(plainSlot(errSecNotAvailable, nil), .unknown(errSecNotAvailable))
        XCTAssertEqual(plainSlot(errSecSuccess, attributes(accessible: nil)), .unknown(errSecSuccess))
    }

    func testProtectedDataSlotKeepsOnlyCredentials() {
        func slot(_ status: OSStatus, _ item: [String: Any]?) -> KeychainItemOwner.SlotKind {
            return KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: status, attributes: item)
        }
        XCTAssertEqual(slot(errSecSuccess, attributes(tag: KeychainItemOwner.credentialsTag, accessible: protectedAccessible)), .kept)
        XCTAssertEqual(slot(errSecSuccess, attributes(tag: KeychainItemOwner.dataTag, accessible: protectedAccessible)), .removable)
        XCTAssertEqual(slot(errSecSuccess, attributes(accessible: protectedAccessible)), .removable)
        XCTAssertEqual(slot(errSecItemNotFound, nil), .absent)
        XCTAssertEqual(slot(errSecInteractionNotAllowed, nil), .unknown(errSecInteractionNotAllowed))
    }

    func testModernStagedAccountRequiresBothDelimiters() {
        let prefixOnly = KeychainItemOwner.stagedAccount("bob") + "extra"
        XCTAssertEqual(
            KeychainItemOwner.publicAccount(attributes: item(prefixOnly, tag: KeychainItemOwner.stagedCredentialsTag)),
            prefixOnly
        )
        let legacy = "literal" + KeychainItemOwner.stagedSuffix
        XCTAssertEqual(
            KeychainItemOwner.publicAccount(attributes: item(legacy, tag: KeychainItemOwner.stagedCredentialsTag)),
            "literal"
        )
    }

    func testModernStagedAccountAllowsEmptyUsername() {
        let staged = KeychainItemOwner.stagedAccount("")
        XCTAssertEqual(
            KeychainItemOwner.publicAccount(attributes: item(staged, tag: KeychainItemOwner.stagedCredentialsTag)),
            ""
        )
    }

    func testPendingWriteStagedAccountReportsCanonicalName() {
        let pending = KeychainItemOwner.pendingWriteStagedAccount("bob")
        XCTAssertEqual(
            KeychainItemOwner.publicAccount(attributes: item(pending, tag: KeychainItemOwner.stagedCredentialsTag)),
            "bob"
        )
        XCTAssertTrue(KeychainItemOwner.isPendingWriteStagedAccount(pending))
    }

    func testPreferredCredentialSelectionPrefersPendingWriteStage() {
        let modern = KeychainItemOwner.stagedAccount("bob")
        let pending = KeychainItemOwner.pendingWriteStagedAccount("bob")
        let items = [
            item(modern, tag: KeychainItemOwner.stagedCredentialsTag),
            item(pending, tag: KeychainItemOwner.stagedCredentialsTag),
        ]
        XCTAssertEqual(KeychainItemOwner.preferredCredentialAccount(items: items, reserved: false), pending)
    }

    func testStagedCopyIsRecognizedByItsTagNotItsAccountName() {
        let staged = KeychainItemOwner.stagedAccount("bob")
        XCTAssertEqual(KeychainItemOwner.publicAccount(attributes: item(staged, tag: KeychainItemOwner.stagedCredentialsTag)), "bob")
        // A username that only ends like a staged account is reported as stored.
        XCTAssertEqual(KeychainItemOwner.publicAccount(attributes: item(staged)), staged)
        XCTAssertEqual(KeychainItemOwner.publicAccount(attributes: item(staged, tag: KeychainItemOwner.credentialsTag)), staged)
        XCTAssertEqual(KeychainItemOwner.publicAccount(attributes: item("bob")), "bob")
        XCTAssertTrue(KeychainItemOwner.isStagedCredential(attributes: item(staged, tag: KeychainItemOwner.stagedCredentialsTag)))
        XCTAssertFalse(KeychainItemOwner.isStagedCredential(attributes: item(staged, tag: KeychainItemOwner.stagedDataTag)))
    }

    func testCanonicalDataItemIsDataTaggedOrUntagged() {
        XCTAssertTrue(KeychainItemOwner.isCanonicalDataItem(attributes: [kSecAttrGeneric as String: KeychainItemOwner.dataTag]))
        XCTAssertTrue(KeychainItemOwner.isCanonicalDataItem(attributes: [:]))
        for tag in [KeychainItemOwner.stagedDataTag, KeychainItemOwner.stagedCredentialsTag, KeychainItemOwner.credentialsTag] {
            XCTAssertFalse(KeychainItemOwner.isCanonicalDataItem(attributes: [kSecAttrGeneric as String: tag]))
        }
    }

    func testStagedSlotsAreRemovableOnlyWithTheirOwnTag() {
        func attributes(_ tag: Data?) -> [String: Any] {
            guard let tag = tag else { return [:] }
            return [kSecAttrGeneric as String: tag]
        }
        let tags: [Data?] = [nil, KeychainItemOwner.dataTag, KeychainItemOwner.credentialsTag, KeychainItemOwner.stagedDataTag, KeychainItemOwner.stagedCredentialsTag]
        for tag in tags {
            let dataStage = KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: errSecSuccess, attributes: attributes(tag), staged: true)
            XCTAssertEqual(dataStage, tag == KeychainItemOwner.stagedDataTag ? .removable : .kept)
            let credentialStage = KeychainItemOwner.classifyStagedSlot(
                lookupStatus: errSecSuccess,
                attributes: attributes(tag),
                tag: KeychainItemOwner.stagedCredentialsTag
            )
            XCTAssertEqual(credentialStage, tag == KeychainItemOwner.stagedCredentialsTag ? .removable : .kept)
            // At the key's own account, only its data (tagged or from older versions) may be replaced.
            let slot = KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: errSecSuccess, attributes: attributes(tag))
            XCTAssertEqual(slot, tag == nil || tag == KeychainItemOwner.dataTag ? .removable : .kept)
        }
        XCTAssertEqual(KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: errSecItemNotFound, attributes: nil, staged: true), .absent)
        XCTAssertEqual(
            KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: errSecInteractionNotAllowed, attributes: nil, staged: true),
            .unknown(errSecInteractionNotAllowed)
        )
    }

    func testStagedCredentialsCountAsCredentialsAndStagedDataNever() {
        let protectedAccessible = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String
        let stagedCredential: [String: Any] = [kSecAttrGeneric as String: KeychainItemOwner.stagedCredentialsTag]
        let stagedData: [String: Any] = [
            kSecAttrGeneric as String: KeychainItemOwner.stagedDataTag,
            kSecAttrAccessible as String: protectedAccessible
        ]
        XCTAssertTrue(KeychainItemOwner.isProtectedCredentialItem(attributes: stagedCredential))
        XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: stagedData, includeAmbiguous: true))
        XCTAssertFalse(KeychainItemOwner.isUntaggedProtectedItem(attributes: stagedData))
        XCTAssertEqual(KeychainItemOwner.classifyPlainDataSlot(lookupStatus: errSecSuccess, attributes: stagedCredential), .kept)
    }

    // Secure credential reads under a data service name never return data items.

    private func item(_ account: String, tag: Data? = nil, accessible: String? = nil) -> [String: Any] {
        var item: [String: Any] = [kSecAttrAccount as String: account]
        if let tag = tag { item[kSecAttrGeneric as String] = tag }
        if let accessible = accessible { item[kSecAttrAccessible as String] = accessible }
        return item
    }

    func testCredentialReadUnderReservedServicePrefersTaggedCredentials() {
        let items = [
            item("data", tag: KeychainItemOwner.dataTag, accessible: defaultAccessible),
            item("legacy", accessible: protectedAccessible),
            item("plain", accessible: defaultAccessible),
            item("user", tag: KeychainItemOwner.credentialsTag, accessible: protectedAccessible)
        ]
        XCTAssertEqual(KeychainItemOwner.preferredCredentialAccount(items: items, reserved: true), "user")
    }

    func testCredentialReadUnderReservedServiceFallsBackToLegacyProtectedItems() {
        let items = [
            item("data", tag: KeychainItemOwner.dataTag, accessible: protectedAccessible),
            item("plain", accessible: defaultAccessible),
            item("legacy", accessible: protectedAccessible)
        ]
        XCTAssertEqual(KeychainItemOwner.preferredCredentialAccount(items: items, reserved: true), "legacy")
    }

    func testCredentialReadUnderReservedServiceNeverReturnsData() {
        let items = [
            item("data", tag: KeychainItemOwner.dataTag, accessible: protectedAccessible),
            item("plain", accessible: defaultAccessible)
        ]
        XCTAssertNil(KeychainItemOwner.preferredCredentialAccount(items: items, reserved: true))
    }

    func testCredentialReadPrefersTheStagedCopy() {
        let staged = KeychainItemOwner.stagedAccount("user")
        let stagedItem = item(staged, tag: KeychainItemOwner.stagedCredentialsTag)
        XCTAssertEqual(KeychainItemOwner.preferredCredentialAccount(items: [item("user"), stagedItem], reserved: false), staged)
        XCTAssertEqual(KeychainItemOwner.preferredCredentialAccount(items: [item("user")], reserved: false), "user")
        XCTAssertEqual(KeychainItemOwner.preferredCredentialAccount(items: [item("user"), stagedItem], reserved: true), staged)
    }

    func testCredentialReadDoesNotTreatAnUntaggedSuffixedUsernameAsAStagedCopy() {
        let literal = KeychainItemOwner.legacyStagedAccount("user")
        XCTAssertEqual(KeychainItemOwner.preferredCredentialAccount(items: [item("user"), item(literal)], reserved: false), "user")
    }

    func testCredentialReadUnderReservedServiceNeverReturnsAStagedDataCopy() {
        let stagedData = item(KeychainItemOwner.stagedAccount("token"), tag: KeychainItemOwner.stagedDataTag, accessible: protectedAccessible)
        XCTAssertNil(KeychainItemOwner.preferredCredentialAccount(items: [stagedData], reserved: true))
    }

    func testProtectedCredentialItemNeedsATagUnlessAmbiguousIsIncluded() {
        let protectedAccessible = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String
        let defaultAccessible = kSecAttrAccessibleWhenUnlocked as String
        let credentials: [String: Any] = [kSecAttrGeneric as String: KeychainItemOwner.credentialsTag, kSecAttrAccessible as String: defaultAccessible]
        let data: [String: Any] = [kSecAttrGeneric as String: KeychainItemOwner.dataTag, kSecAttrAccessible as String: protectedAccessible]
        let untaggedProtected: [String: Any] = [kSecAttrAccessible as String: protectedAccessible]
        let untaggedPlain: [String: Any] = [kSecAttrAccessible as String: defaultAccessible]

        for includeAmbiguous in [false, true] {
            XCTAssertTrue(KeychainItemOwner.isProtectedCredentialItem(attributes: credentials, includeAmbiguous: includeAmbiguous))
            XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: data, includeAmbiguous: includeAmbiguous))
            XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: untaggedPlain, includeAmbiguous: includeAmbiguous))
            XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: [:], includeAmbiguous: includeAmbiguous))
        }
        // Accessibility alone does not prove ownership, so implicit cleanup never counts untagged protected items.
        XCTAssertFalse(KeychainItemOwner.isProtectedCredentialItem(attributes: untaggedProtected))
        XCTAssertTrue(KeychainItemOwner.isProtectedCredentialItem(attributes: untaggedProtected, includeAmbiguous: true))
        XCTAssertTrue(KeychainItemOwner.isUntaggedProtectedItem(attributes: untaggedProtected))
        XCTAssertFalse(KeychainItemOwner.isUntaggedProtectedItem(attributes: data))
    }

    func testReservedCredentialServersAreNotMatchedAsData() throws {
        let plugin = NativeBiometricPlugin()
        plugin.dataService = "owner-test-data-\(UUID().uuidString)"
        plugin.secureDataService = "owner-test-secure-\(UUID().uuidString)"
        let key = "token-\(UUID().uuidString)"
        // Nothing is stored in these unique services, so neither lookup may report an item, whatever the keychain access.
        XCTAssertFalse(plugin.checkOwnedProtectedDataExist(key))
        // Without keychain access (Swift package test host) the lookup fails and must throw instead of reporting none.
        do {
            let accounts = try plugin.protectedCredentialAccounts(plugin.secureDataService)
            XCTAssertTrue(accounts.isEmpty)
        } catch NativeBiometricPlugin.KeychainError.unhandledError(let status) {
            XCTAssertEqual(status, errSecMissingEntitlement)
        }
    }

    // Credential account lookup: only errSecItemNotFound means there are none.

    private let credentialItem: [String: Any] = [
        kSecAttrAccount as String: "user",
        kSecAttrGeneric as String: KeychainItemOwner.credentialsTag
    ]
    private let dataItem: [String: Any] = [
        kSecAttrAccount as String: "token",
        kSecAttrGeneric as String: KeychainItemOwner.dataTag
    ]

    func testCredentialAccountLookupReturnsNoneOnlyWhenNothingIsFound() throws {
        XCTAssertEqual(try KeychainItemOwner.protectedCredentialAccounts(
            lookupStatus: errSecItemNotFound, items: nil, reserved: true, includeAmbiguous: false
        ), [])
    }

    func testCredentialAccountLookupThrowsOnOtherFailures() {
        for status in [errSecInteractionNotAllowed, errSecNotAvailable, errSecMissingEntitlement, errSecDecode] {
            XCTAssertThrowsError(try KeychainItemOwner.protectedCredentialAccounts(
                lookupStatus: status, items: nil, reserved: true, includeAmbiguous: false
            ))
        }
    }

    func testCredentialAccountLookupKeepsOnlyCredentialItemsUnderReservedService() throws {
        XCTAssertEqual(try KeychainItemOwner.protectedCredentialAccounts(
            lookupStatus: errSecSuccess, items: [credentialItem, dataItem], reserved: true, includeAmbiguous: false
        ), ["user"])
        XCTAssertEqual(try KeychainItemOwner.protectedCredentialAccounts(
            lookupStatus: errSecSuccess, items: [credentialItem, dataItem], reserved: false, includeAmbiguous: false
        ), ["user", "token"])
    }
}

/// Keychain-backed checks for items that share a service and account. A plain generic password stands in for
/// the protected item. They skip where the keychain is unavailable to the test process (errSecMissingEntitlement).
final class KeychainItemOwnerKeychainTests: XCTestCase {

    private let plugin = NativeBiometricPlugin()
    private var secureService: String { return plugin.secureDataService }
    private var plainService: String { return plugin.dataService }
    private var key = ""

    override func setUpWithError() throws {
        key = "owner-test-key-\(UUID().uuidString)"
        // Service-wide scenarios run on unique service names, never on the real ones, so leftovers of an earlier run or
        // credentials of a real app can neither break a test nor be removed by it.
        let suffix = UUID().uuidString
        plugin.dataService = "owner-test-data-\(suffix)"
        plugin.secureDataService = "owner-test-secure-\(suffix)"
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
        removeWholeTestServices()
        super.tearDown()
    }

    private func removeWholeTestServices() {
        for (cls, service) in [
            (kSecClassGenericPassword, plugin.dataService),
            (kSecClassGenericPassword, plugin.secureDataService),
            (kSecClassInternetPassword, plugin.dataService)
        ] {
            let attribute = cls == kSecClassInternetPassword ? kSecAttrServer : kSecAttrService
            SecItemDelete([kSecClass as String: cls, attribute as String: service] as CFDictionary)
        }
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

        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(key))
        XCTAssertTrue(plugin.checkDataExist(key))
    }

    func testDataReadRemovesPlainDataWhenDataOwnedProtectedItemExists() throws {
        try plugin.storeDataInKeychain("plain", key)
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(key))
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

        XCTAssertFalse(try plugin.checkProtectedCredentialsExist(secureService))
        XCTAssertFalse(try plugin.removeLegacyCredentialsIfProtected(secureService))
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
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(plainService, includeAmbiguous: true))

        try plugin.deleteProtectedCredentials(plainService, includeAmbiguous: true)

        XCTAssertFalse(exists(service: plainService))
    }

    func testDeleteCredentialsRemovesLegacyUntaggedProtectedCredentialUnderSecureDataService() throws {
        try addLegacyProtectedCredential(service: secureService, account: key)
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(secureService, includeAmbiguous: true))

        try plugin.deleteProtectedCredentials(secureService, includeAmbiguous: true)

        XCTAssertFalse(exists(service: secureService))
    }

    func testCredentialsReadAfterDeleteFindsNothing() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)

        try plugin.deleteProtectedCredentials(plainService, includeAmbiguous: true)

        XCTAssertEqual(readStatus(service: plainService), errSecItemNotFound)
        XCTAssertFalse(try plugin.checkProtectedCredentialsExist(plainService, includeAmbiguous: true))
    }

    func testSameUsernameReplacementSucceedsOverLegacyUntaggedProtectedCredential() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)

        try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: key, password: "new-password"),
            plainService,
            2
        )

        XCTAssertTrue(exists(service: plainService, tag: KeychainItemOwner.credentialsTag))
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(plainService))
    }

    func testPlainDataUnderDataServiceSurvivesCredentialDelete() throws {
        try plugin.storeDataInKeychain("plain", key)
        try addLegacyProtectedCredential(service: plainService, account: key + "-credential")
        defer { SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: plainService, kSecAttrAccount as String: key + "-credential"] as CFDictionary) }

        try plugin.deleteProtectedCredentials(plainService, includeAmbiguous: true)

        XCTAssertTrue(plugin.checkDataExist(key))
        XCTAssertEqual(readStatus(service: plainService), errSecSuccess)
    }

    func testDataTaggedProtectedItemSurvivesCredentialDelete() throws {
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        try plugin.deleteProtectedCredentials(secureService)

        XCTAssertTrue(exists(service: secureService, tag: KeychainItemOwner.dataTag))
    }

    // Ambiguous legacy items: untagged, protected accessibility. Implicit cleanup keeps them, explicit delete removes them.

    func testPlainCredentialWriteKeepsAmbiguousLegacyProtectedDataUnderSecureDataService() throws {
        try addLegacyProtectedCredential(service: secureService, account: key)

        try plugin.removeProtectedCredentialsReplacedByPlainWrite(secureService)

        XCTAssertTrue(exists(service: secureService))
    }

    func testPlainCredentialWriteKeepsAmbiguousLegacyProtectedItemUnderDataService() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)

        try plugin.removeProtectedCredentialsReplacedByPlainWrite(plainService)

        XCTAssertTrue(exists(service: plainService))
    }

    func testCredentialsReadKeepsPlainCredentialsWhenOnlyAmbiguousLegacyItemExists() throws {
        let username = "user-\(key)"
        defer {
            SecItemDelete([
                kSecClass as String: kSecClassInternetPassword,
                kSecAttrServer as String: secureService,
                kSecAttrAccount as String: username
            ] as CFDictionary)
        }
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: username, password: "pw"), secureService)
        try addLegacyProtectedCredential(service: secureService, account: key)

        XCTAssertFalse(try plugin.removeLegacyCredentialsIfProtected(secureService))
        XCTAssertTrue(plugin.checkCredentialsExist(secureService))
        XCTAssertTrue(exists(service: secureService))
    }

    func testDataPathsKeepAmbiguousLegacyProtectedItemAndPlainData() throws {
        try plugin.storeDataInKeychain("plain", key)
        try addLegacyProtectedCredential(service: secureService, account: key)

        XCTAssertFalse(plugin.checkOwnedProtectedDataExist(key))
        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(key))
        try plugin.deleteProtectedData(key)

        XCTAssertTrue(plugin.checkDataExist(key))
        XCTAssertTrue(exists(service: secureService))
    }

    func testIsCredentialsSavedCountsAmbiguousLegacyItem() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)

        XCTAssertFalse(try plugin.checkProtectedCredentialsExist(plainService))
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(plainService, includeAmbiguous: true))
    }

    func testExplicitDeleteRemovesAmbiguousItemButNotDataTaggedItem() throws {
        try addLegacyProtectedCredential(service: secureService, account: key)
        let other = key + "-data"
        let dataItem: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: secureService,
            kSecAttrAccount as String: other,
            kSecAttrGeneric as String: KeychainItemOwner.dataTag,
            kSecValueData as String: Data("v".utf8)
        ]
        XCTAssertEqual(SecItemAdd(dataItem as CFDictionary, nil), errSecSuccess)
        defer { SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: secureService, kSecAttrAccount as String: other] as CFDictionary) }

        try plugin.deleteProtectedCredentials(secureService, includeAmbiguous: true)

        XCTAssertFalse(exists(service: secureService))
        XCTAssertTrue(KeychainExistenceCheck.protectedItemExists(service: secureService, account: other, generic: KeychainItemOwner.dataTag))
    }

    func testReplacementOverDataTaggedItemAtSameSlotFailsAndKeepsData() throws {
        add(service: secureService, tag: KeychainItemOwner.dataTag)

        XCTAssertThrowsError(try plugin.storeProtectedCredentialsReplacingExisting(
            NativeBiometricPlugin.Credentials(username: key, password: "pw"),
            secureService,
            2
        ))

        XCTAssertTrue(exists(service: secureService, tag: KeychainItemOwner.dataTag))
    }

    func testProtectedCredentialRotationToAnotherUsernameLeavesOnlyTheNewOne() throws {
        let second = key + "-second"
        defer { SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: plainService, kSecAttrAccount as String: second] as CFDictionary) }
        try plugin.storeProtectedCredentialsReplacingExisting(NativeBiometricPlugin.Credentials(username: key, password: "one"), plainService, 2)

        try plugin.storeProtectedCredentialsReplacingExisting(NativeBiometricPlugin.Credentials(username: second, password: "two"), plainService, 2)

        XCTAssertFalse(exists(service: plainService))
        XCTAssertTrue(KeychainExistenceCheck.protectedItemExists(service: plainService, account: second))
    }

    // Interrupted migration: the protected copy was stored and the process stopped before the plain copy was removed.
    // A plain read finishes the migration, repeating it changes nothing, and it never removes a protected item, an
    // untagged protected item of an older version, a data tagged item or the items of other servers and keys.
    // The keychain has no separate pending marker: the owner tag lives on the protected item and must stay.
    func testInterruptedCredentialMigrationIsFinishedByReadsAndIsIdempotent() throws {
        let server = "interrupted-\(UUID().uuidString).example.com"
        let other = "interrupted-other-\(UUID().uuidString).example.com"
        let bystanderAccount = key + "-bystander"
        defer {
            try? plugin.deleteCredentialsFromKeychain(server)
            try? plugin.deleteProtectedCredentials(server)
            try? plugin.deleteCredentialsFromKeychain(other)
            for service in [secureService, plainService] {
                SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: bystanderAccount] as CFDictionary)
            }
        }
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "user", password: "plain"), server)
        try plugin.storeProtectedCredentials(NativeBiometricPlugin.Credentials(username: "user", password: "secret"), server, 2)
        try plugin.storeCredentialsInKeychain(NativeBiometricPlugin.Credentials(username: "other", password: "pw"), other)
        try addLegacyProtectedCredential(service: secureService, account: bystanderAccount)
        XCTAssertEqual(SecItemAdd([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: plainService,
            kSecAttrAccount as String: bystanderAccount,
            kSecAttrGeneric as String: KeychainItemOwner.dataTag,
            kSecValueData as String: Data("data".utf8)
        ] as CFDictionary, nil), errSecSuccess)

        XCTAssertTrue(try plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertFalse(plugin.checkCredentialsExist(server))
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))

        XCTAssertTrue(try plugin.removeLegacyCredentialsIfProtected(server))
        XCTAssertTrue(try plugin.removeLegacyCredentialsIfProtected(server))

        XCTAssertFalse(plugin.checkCredentialsExist(server))
        XCTAssertTrue(try plugin.checkProtectedCredentialsExist(server))
        XCTAssertTrue(plugin.checkCredentialsExist(other))
        XCTAssertTrue(KeychainExistenceCheck.protectedItemExists(service: secureService, account: bystanderAccount))
        XCTAssertTrue(KeychainExistenceCheck.protectedItemExists(service: plainService, account: bystanderAccount, generic: KeychainItemOwner.dataTag))
        XCTAssertThrowsError(try plugin.getCredentialsFromKeychain(server))
    }

    func testInterruptedDataMigrationIsFinishedByReadsAndIsIdempotent() throws {
        let bystander = key + "-bystander"
        defer {
            for service in [secureService, plainService] {
                SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: bystander] as CFDictionary)
            }
        }
        try plugin.storeDataInKeychain("plain", key)
        try plugin.storeProtectedData("secret", key, 2)
        try plugin.storeDataInKeychain("other-plain", bystander)
        try addLegacyProtectedCredential(service: secureService, account: bystander)

        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(key))
        XCTAssertFalse(plugin.checkDataExist(key))
        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(key))

        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(key))
        XCTAssertTrue(try plugin.removeLegacyDataIfProtected(key))

        XCTAssertFalse(plugin.checkDataExist(key))
        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(key))
        XCTAssertTrue(exists(service: secureService, tag: KeychainItemOwner.dataTag))
        XCTAssertTrue(plugin.checkDataExist(bystander))
        XCTAssertTrue(KeychainExistenceCheck.protectedItemExists(service: secureService, account: bystander))
        XCTAssertFalse(KeychainExistenceCheck.protectedItemExists(service: secureService, account: bystander, generic: KeychainItemOwner.dataTag))
    }

    func testReadWithoutProtectedCopyIsANoOpEvenWhenRepeated() throws {
        try plugin.storeDataInKeychain("plain", key)
        try addLegacyProtectedCredential(service: secureService, account: key)

        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(key))
        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(key))

        XCTAssertTrue(plugin.checkDataExist(key))
        XCTAssertTrue(exists(service: secureService))
    }

    func testUntaggedRowWithPlainAccessibilityDoesNotTriggerImplicitDataCleanup() throws {
        try plugin.storeDataInKeychain("plain", key)
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: secureService,
            kSecAttrAccount as String: key,
            kSecValueData as String: Data("other".utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked as String
        ]
        XCTAssertEqual(SecItemAdd(item as CFDictionary, nil), errSecSuccess)
        defer {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: secureService,
                kSecAttrAccount as String: key
            ] as CFDictionary)
        }

        XCTAssertFalse(plugin.checkOwnedProtectedDataExist(key))
        XCTAssertFalse(try plugin.removeLegacyDataIfProtected(key))
        XCTAssertTrue(plugin.checkDataExist(key))
    }

    func testStrictPlainDataCleanupRemovesPlainDataAndKeepsProtectedItem() throws {
        try plugin.storeDataInKeychain("plain", key)
        try plugin.deleteDataFromKeychain(key)
        XCTAssertFalse(plugin.checkDataExist(key))

        try addLegacyProtectedCredential(service: plainService, account: key)
        XCTAssertNoThrow(try plugin.deleteDataFromKeychain(key))
        XCTAssertTrue(exists(service: plainService))
    }

    func testProtectedDataWriteRemovesPlainCopyThroughStrictCleanup() throws {
        try plugin.storeDataInKeychain("plain", key)

        try plugin.storeProtectedDataReplacingExisting(
            "new",
            key,
            2,
            deleteLegacy: { removed in try self.plugin.deleteDataFromKeychain(self.key); removed = true }
        )

        XCTAssertFalse(plugin.checkDataExist(key))
        XCTAssertTrue(plugin.checkOwnedProtectedDataExist(key))
    }

    func testCredentialAccountLookupUnderReservedServiceFindsStoredCredentials() throws {
        add(service: secureService, tag: KeychainItemOwner.credentialsTag)
        XCTAssertEqual(try plugin.protectedCredentialAccounts(secureService).contains(key), true)
    }

    // A plain setData never overwrites or retags a protected credential stored at the same slot.

    private func generic(service: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return (item as? [String: Any])?[kSecAttrGeneric as String] as? Data
    }

    func testPlainDataUpdateRejectsTaggedCredentialAtSameSlot() throws {
        add(service: plainService, tag: KeychainItemOwner.credentialsTag)

        XCTAssertThrowsError(try plugin.updateDataInKeychain("new", key)) { error in
            guard case NativeBiometricPlugin.KeychainError.duplicateItem = error else {
                return XCTFail("Expected duplicateItem, got \(error)")
            }
        }

        XCTAssertEqual(generic(service: plainService), KeychainItemOwner.credentialsTag)
    }

    func testPlainDataUpdateRejectsLegacyUntaggedProtectedCredentialAtSameSlot() throws {
        try addLegacyProtectedCredential(service: plainService, account: key)

        XCTAssertThrowsError(try plugin.updateDataInKeychain("new", key))

        XCTAssertTrue(exists(service: plainService))
        XCTAssertNil(generic(service: plainService))
    }

    func testPlainDataUpdateStillOverwritesPlainData() throws {
        try plugin.storeDataInKeychain("old", key)

        try plugin.updateDataInKeychain("new", key)

        XCTAssertEqual(try plugin.getDataFromKeychain(key), "new")
    }

    func testSecureCredentialReadUnderReservedServiceSkipsDataItems() throws {
        let other = key + "-data"
        defer { SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: plainService, kSecAttrAccount as String: other] as CFDictionary) }
        XCTAssertEqual(SecItemAdd([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: plainService,
            kSecAttrAccount as String: other,
            kSecAttrGeneric as String: KeychainItemOwner.dataTag,
            kSecValueData as String: Data("data".utf8)
        ] as CFDictionary, nil), errSecSuccess)
        add(service: plainService, tag: KeychainItemOwner.credentialsTag)

        let selection = plugin.preferredProtectedCredentialAccount(plainService)

        XCTAssertEqual(selection.status, errSecSuccess)
        XCTAssertEqual(selection.account, key)
    }

    func testProtectedCredentialAccessGroupMatchesImplicitDefaultWrite() {
        let defaultGroup = "TEAMAPP.example"
        XCTAssertTrue(KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: nil, writeGroup: nil, defaultAccessGroup: defaultGroup
        ))
        XCTAssertTrue(KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: defaultGroup, writeGroup: nil, defaultAccessGroup: defaultGroup
        ))
        XCTAssertFalse(KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: "TEAMAPP.other-group", writeGroup: nil, defaultAccessGroup: defaultGroup
        ))
    }

    func testProbeInstalledDefaultGenericPasswordAccessGroup() throws {
        guard let group = NativeBiometricPlugin.probeInstalledDefaultGenericPasswordAccessGroup() else {
            throw XCTSkip("Keychain default access group probe unavailable")
        }
        XCTAssertFalse(group.isEmpty)
    }

    func testProtectedCredentialAccessGroupMatchesExplicitWriteGroup() {
        let defaultGroup = "TEAMAPP.example"
        XCTAssertTrue(KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: "TEAMAPP.shared", writeGroup: "TEAMAPP.shared", defaultAccessGroup: defaultGroup
        ))
        XCTAssertFalse(KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: "TEAMAPP.shared", writeGroup: "TEAMAPP.other", defaultAccessGroup: defaultGroup
        ))
        XCTAssertTrue(KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: nil, writeGroup: defaultGroup, defaultAccessGroup: defaultGroup
        ))
    }
}

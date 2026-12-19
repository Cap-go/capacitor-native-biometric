import XCTest
@testable import NativeBiometricPlugin

final class KeychainPendingPlainReplacementTests: XCTestCase {
    private var service = ""

    override func setUpWithError() throws {
        try super.setUpWithError()
        service = "pending-phase-test-\(UUID().uuidString)"
        KeychainPendingPlainReplacement.service = service
        try requireKeychain()
    }

    private func requireKeychain() throws {
        let probe = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "pending-phase-probe-\(UUID().uuidString)",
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
        try? KeychainPendingPlainReplacement.clear(account: "account", kind: .data)
        KeychainPendingPlainReplacement.service = "CapgoNativeBiometricPendingPlain"
        super.tearDown()
    }

    func testPendingUsernameSnapshotAbsentWhenMarkerMissing() throws {
        switch try KeychainPendingPlainReplacement.pendingPlainCredentialUsernameSnapshot(logicalServer: "missing-server") {
        case .absent:
            break
        default:
            XCTFail("Expected absent username marker snapshot")
        }
    }

    func testIsMarkerItemRecognizesUsernameMarkerTag() {
        XCTAssertTrue(KeychainPendingPlainReplacement.isMarkerItem(attributes: [
            kSecAttrGeneric as String: KeychainPendingPlainReplacement.credentialsUsernameTag
        ]))
        XCTAssertTrue(KeychainPendingPlainReplacement.isMarkerItem(attributes: [
            kSecAttrGeneric as String: Data("capgo.pending-plain.credentials".utf8)
        ]))
        XCTAssertFalse(KeychainPendingPlainReplacement.isMarkerItem(attributes: [
            kSecAttrGeneric as String: Data("capgo.native-biometric.credentials".utf8)
        ]))
    }

    func testPlainUpdateCommittedUpgradesMarkerPayload() throws {
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: "account", kind: .data)
        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: "account", kind: .data))
        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: "account", kind: .data))

        try KeychainPendingPlainReplacement.markPlainUpdateCommitted(account: "account", kind: .data)
        XCTAssertTrue(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: "account", kind: .data))
    }
}
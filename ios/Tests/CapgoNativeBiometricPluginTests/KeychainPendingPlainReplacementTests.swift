import XCTest
@testable import NativeBiometricPlugin

final class KeychainPendingPlainReplacementTests: XCTestCase {
    private var service = ""

    override func setUp() {
        super.setUp()
        service = "pending-phase-test-\(UUID().uuidString)"
        KeychainPendingPlainReplacement.service = service
    }

    override func tearDown() {
        KeychainPendingPlainReplacement.clear(account: "account", kind: .data)
        KeychainPendingPlainReplacement.service = "CapgoNativeBiometricPendingPlain"
        super.tearDown()
    }

    func testPlainUpdateCommittedUpgradesMarkerPayload() throws {
        try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: "account", kind: .data)
        XCTAssertTrue(KeychainPendingPlainReplacement.exists(account: "account", kind: .data))
        XCTAssertFalse(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: "account", kind: .data))

        try KeychainPendingPlainReplacement.markPlainUpdateCommitted(account: "account", kind: .data)
        XCTAssertTrue(KeychainPendingPlainReplacement.isPlainUpdateCommitted(account: "account", kind: .data))
    }
}
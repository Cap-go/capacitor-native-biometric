import Foundation

/// Records that a plain write replaced a protected copy but protected cleanup only finished part way.
/// Reads keep the newest plain value until protected cleanup completes.
enum KeychainPendingPlainReplacement {
    static var service = "CapgoNativeBiometricPendingPlain"

    enum Kind {
        case data
        case credentials

        fileprivate var tag: Data {
            switch self {
            case .data:
                return Self.dataTag
            case .credentials:
                return Self.credentialsTag
            }
        }

        fileprivate static let dataTag = Data("capgo.pending-plain.data".utf8)
        fileprivate static let credentialsTag = Data("capgo.pending-plain.credentials".utf8)
    }

    /// Keychain account for the marker row. Logical account names (data keys, credential servers) may also be used
    /// as credential usernames under `service`, so markers never share a service/account pair with user credentials.
    private static func markerAccount(logicalAccount: String, kind: Kind) -> String {
        switch kind {
        case .data:
            return "capgo.pending-marker.data.\(logicalAccount)"
        case .credentials:
            return "capgo.pending-marker.credentials.\(logicalAccount)"
        }
    }

    /// True when the keychain item is a pending plain-replacement marker, not a credential payload.
    static func isMarkerItem(attributes: [String: Any]) -> Bool {
        guard let generic = attributes[kSecAttrGeneric as String] as? Data else { return false }
        return generic == Kind.dataTag || generic == Kind.credentialsTag
    }

    static func mark(account: String, kind: Kind) throws {
        let markerRowAccount = markerAccount(logicalAccount: account, kind: kind)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: markerRowAccount,
            kSecAttrGeneric as String: kind.tag,
            kSecValueData as String: Data([1])
        ]
        let add = SecItemAdd(query as CFDictionary, nil)
        if add == errSecDuplicateItem {
            let update = SecItemUpdate(
                [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: service,
                    kSecAttrAccount as String: markerRowAccount,
                    kSecAttrGeneric as String: kind.tag
                ] as CFDictionary,
                [kSecValueData as String: Data([1])] as CFDictionary
            )
            guard update == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: update) }
            return
        }
        guard add == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: add) }
    }

    static func clear(account: String, kind: Kind) {
        let markerRowAccount = markerAccount(logicalAccount: account, kind: kind)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: markerRowAccount,
            kSecAttrGeneric as String: kind.tag
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func exists(account: String, kind: Kind) -> Bool {
        let markerRowAccount = markerAccount(logicalAccount: account, kind: kind)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: markerRowAccount,
            kSecAttrGeneric as String: kind.tag,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }
}
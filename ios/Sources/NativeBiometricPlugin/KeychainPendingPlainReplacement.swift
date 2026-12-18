import Foundation

/// Records that a plain write replaced a protected copy but protected cleanup only finished part way.
/// Reads keep the newest plain value until protected cleanup completes.
enum KeychainPendingPlainReplacement {
    static let service = "CapgoNativeBiometricPendingPlain"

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

    /// True when the keychain item is a pending plain-replacement marker, not a credential payload.
    static func isMarkerItem(attributes: [String: Any]) -> Bool {
        guard let generic = attributes[kSecAttrGeneric as String] as? Data else { return false }
        return generic == Kind.dataTag || generic == Kind.credentialsTag
    }

    static func mark(account: String, kind: Kind) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrGeneric as String: kind.tag,
            kSecValueData as String: Data([1])
        ]
        let add = SecItemAdd(query as CFDictionary, nil)
        if add == errSecDuplicateItem {
            let update = SecItemUpdate(
                [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: service,
                    kSecAttrAccount as String: account
                ] as CFDictionary,
                [kSecAttrGeneric as String: kind.tag] as CFDictionary
            )
            guard update == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: update) }
            return
        }
        guard add == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: add) }
    }

    static func clear(account: String, kind: Kind) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrGeneric as String: kind.tag
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func exists(account: String, kind: Kind) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrGeneric as String: kind.tag,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }
}
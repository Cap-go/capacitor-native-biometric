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

    enum MarkerPhase {
        case absent
        case uncommitted
        case committed
        case unreadable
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

    static let credentialsUsernameTag = Data("capgo.pending-plain.credentials.username".utf8)

    /// True when the keychain item is a pending plain-replacement marker, not a credential payload.
    static func isMarkerItem(attributes: [String: Any]) -> Bool {
        guard let generic = attributes[kSecAttrGeneric as String] as? Data else { return false }
        return generic == Kind.dataTag || generic == Kind.credentialsTag || generic == credentialsUsernameTag
    }

    private static let markerBeforePlainUpdate = Data([1])
    private static let markerAfterPlainUpdate = Data([2])

    static func markBeforePlainReplacement(account: String, kind: Kind) throws {
        try writeMarker(account: account, kind: kind, payload: markerBeforePlainUpdate)
    }

    static func markPlainUpdateCommitted(account: String, kind: Kind) throws {
        try writeMarker(account: account, kind: kind, payload: markerAfterPlainUpdate)
    }

    static func isPlainUpdateCommitted(account: String, kind: Kind) -> Bool {
        switch markerPhase(account: account, kind: kind) {
        case .committed:
            return true
        case .absent, .uncommitted, .unreadable:
            return false
        }
    }

    static func mark(account: String, kind: Kind) throws {
        try markBeforePlainReplacement(account: account, kind: kind)
    }

    static func markerPhase(account: String, kind: Kind) -> MarkerPhase {
        let markerRowAccount = markerAccount(logicalAccount: account, kind: kind)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: markerRowAccount,
            kSecAttrGeneric as String: kind.tag,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecItemNotFound:
            return .absent
        case errSecSuccess:
            guard let payload = item as? Data else { return .unreadable }
            if payload == markerAfterPlainUpdate { return .committed }
            if payload == markerBeforePlainUpdate { return .uncommitted }
            return .unreadable
        default:
            return .unreadable
        }
    }

    private static func writeMarker(account: String, kind: Kind, payload: Data) throws {
        let markerRowAccount = markerAccount(logicalAccount: account, kind: kind)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: markerRowAccount,
            kSecAttrGeneric as String: kind.tag,
            kSecValueData as String: payload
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
                [kSecValueData as String: payload] as CFDictionary
            )
            guard update == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: update) }
            return
        }
        guard add == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: add) }
    }

    static func clear(account: String, kind: Kind) throws {
        let markerRowAccount = markerAccount(logicalAccount: account, kind: kind)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: markerRowAccount,
            kSecAttrGeneric as String: kind.tag
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NativeBiometricPlugin.KeychainError.unhandledError(status: status)
        }
    }

    static func exists(account: String, kind: Kind) -> Bool {
        switch markerPhase(account: account, kind: kind) {
        case .absent:
            return false
        case .uncommitted, .committed, .unreadable:
            return true
        }
    }

    private static func usernameMarkerAccount(logicalServer: String) -> String {
        "capgo.pending-username.credentials.\(logicalServer)"
    }

    /// Records which plain credential username is authoritative for a server during an incomplete replacement.
    static func setPendingPlainCredentialUsername(logicalServer: String, username: String) throws {
        let rowAccount = usernameMarkerAccount(logicalServer: logicalServer)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: rowAccount,
            kSecAttrGeneric as String: credentialsUsernameTag,
            kSecValueData as String: Data(username.utf8)
        ]
        let add = SecItemAdd(query as CFDictionary, nil)
        if add == errSecDuplicateItem {
            let update = SecItemUpdate(
                [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: service,
                    kSecAttrAccount as String: rowAccount,
                    kSecAttrGeneric as String: credentialsUsernameTag
                ] as CFDictionary,
                [kSecValueData as String: Data(username.utf8)] as CFDictionary
            )
            guard update == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: update) }
            return
        }
        guard add == errSecSuccess else { throw NativeBiometricPlugin.KeychainError.unhandledError(status: add) }
    }

    enum PendingUsernameMarkerSnapshot {
        case absent
        case username(String)
        case unreadable(NativeBiometricPlugin.KeychainError)
    }

    static func pendingPlainCredentialUsernameSnapshot(logicalServer: String) throws -> PendingUsernameMarkerSnapshot {
        let rowAccount = usernameMarkerAccount(logicalServer: logicalServer)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: rowAccount,
            kSecAttrGeneric as String: credentialsUsernameTag,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return .absent
        }
        guard status == errSecSuccess else {
            throw NativeBiometricPlugin.KeychainError.unhandledError(status: status)
        }
        guard let data = item as? Data, let username = String(data: data, encoding: .utf8) else {
            return .unreadable(.unexpectedPasswordData)
        }
        return .username(username)
    }

    static func pendingPlainCredentialUsername(logicalServer: String) -> String? {
        switch (try? pendingPlainCredentialUsernameSnapshot(logicalServer: logicalServer)) {
        case .username(let name):
            return name
        case .absent, .unreadable, nil:
            return nil
        }
    }

    @discardableResult
    static func clearPendingPlainCredentialUsername(logicalServer: String) throws -> Bool {
        let rowAccount = usernameMarkerAccount(logicalServer: logicalServer)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: rowAccount,
            kSecAttrGeneric as String: credentialsUsernameTag
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NativeBiometricPlugin.KeychainError.unhandledError(status: status)
        }
        return status == errSecSuccess
    }

    /// Restores the pending plain credential username marker to an earlier value, or clears it when absent before.
    static func restorePendingPlainCredentialUsername(
        logicalServer: String,
        snapshot: PendingUsernameMarkerSnapshot
    ) throws {
        switch snapshot {
        case .absent:
            try clearPendingPlainCredentialUsername(logicalServer: logicalServer)
        case .username(let previousUsername):
            try setPendingPlainCredentialUsername(logicalServer: logicalServer, username: previousUsername)
        case .unreadable(let error):
            throw error
        }
    }
}
import Foundation

/// Marks keychain items with the kind of entry that wrote them. A credential stored under one of the data
/// service names has the same service and account as a data item, so service and account alone cannot tell
/// them apart. The kind is kept in the generic attribute, which keychain queries can match.
enum KeychainItemOwner {
    static let dataTag = Data("capgo.native-biometric.data".utf8)
    static let credentialsTag = Data("capgo.native-biometric.credentials".utf8)

    /// Query for an item that carries the given tag.
    static func query(
        service: String,
        account: String? = nil,
        tag: Data
    ) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrGeneric as String: tag
        ]
        if let account = account {
            query[kSecAttrAccount as String] = account
        }
        return query
    }

    /// True when the item that the attributes describe was positively written with the given tag.
    static func isTagged(attributes: [String: Any], tag: Data) -> Bool {
        return (attributes[kSecAttrGeneric as String] as? Data) == tag
    }

    /// Whether cleanup may delete the plain item stored under a data service name.
    /// - credentialsTagged: the item was written as protected credentials, so it is never data.
    /// - dataTagged: the item was written as data.
    /// - readStatus: result of reading an untagged item without a prompt. Plain data from older versions reads fine
    ///   (errSecSuccess). Access-controlled items, such as protected credentials from older versions, do not, and
    ///   an absent item has nothing to delete. Anything else is ambiguous and is kept.
    static func shouldDeletePlainData(credentialsTagged: Bool, dataTagged: Bool, readStatus: OSStatus) -> Bool {
        if credentialsTagged { return false }
        if dataTagged { return true }
        return readStatus == errSecSuccess
    }
}

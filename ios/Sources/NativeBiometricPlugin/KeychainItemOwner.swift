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
    /// - lookupStatus and accessible: attribute lookup of an untagged item. Plain data is stored with the default
    ///   accessibility, while protected items (credentials of a server named like the data service, from older
    ///   versions) are always stored as kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, so those are kept. An absent
    ///   item has nothing to delete, and a failed lookup is ambiguous, so it is kept too.
    static func shouldDeletePlainData(credentialsTagged: Bool, dataTagged: Bool, lookupStatus: OSStatus, accessible: String?) -> Bool {
        if credentialsTagged { return false }
        if dataTagged { return true }
        guard lookupStatus == errSecSuccess, let accessible = accessible else { return false }
        return accessible != (kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)
    }

    /// Whether the attribute lookup of an untagged item under a data service name failed, so it is unknown whether a
    /// plain copy is still there. errSecItemNotFound means nothing is there. errSecInteractionNotAllowed means the item
    /// needs user interaction, which plain data never does, so it is a protected item that is kept on purpose. Any other
    /// failure counts, and a protected write then fails instead of resolving while a plain copy may remain.
    static func isPlainDataLookupFailure(credentialsTagged: Bool, dataTagged: Bool, lookupStatus: OSStatus) -> Bool {
        if credentialsTagged || dataTagged { return false }
        return lookupStatus != errSecSuccess && lookupStatus != errSecItemNotFound && lookupStatus != errSecInteractionNotAllowed
    }

    /// Accounts of the protected credential items in a lookup of all items under a service. Only errSecItemNotFound
    /// means there are none. Any other failed lookup throws, so cleanup and reads never act on an incomplete list.
    static func protectedCredentialAccounts(
        lookupStatus: OSStatus,
        items: [[String: Any]]?,
        reserved: Bool,
        includeAmbiguous: Bool
    ) throws -> [String] {
        if lookupStatus == errSecItemNotFound { return [] }
        guard lookupStatus == errSecSuccess else {
            throw NativeBiometricPlugin.KeychainError.unhandledError(status: lookupStatus)
        }
        return (items ?? [])
            .filter { !reserved || KeychainItemOwner.isProtectedCredentialItem(attributes: $0, includeAmbiguous: includeAmbiguous) }
            .compactMap { $0[kSecAttrAccount as String] as? String }
    }

    /// Whether the keychain item that the attributes describe is a protected credential stored under a data service name.
    /// Items tagged as credentials are. Items tagged as data are not. Untagged protected items come from older versions
    /// and are ambiguous: protected credentials and protected data both used the same accessibility, so accessibility
    /// does not prove the kind. They only count when the caller opts in with includeAmbiguous, which explicit deletes do.
    static func isProtectedCredentialItem(attributes: [String: Any], includeAmbiguous: Bool = false) -> Bool {
        if isTagged(attributes: attributes, tag: credentialsTag) { return true }
        if isTagged(attributes: attributes, tag: dataTag) { return false }
        guard includeAmbiguous else { return false }
        return isUntaggedProtectedItem(attributes: attributes)
    }

    /// An item without an owner tag that is stored like protected items of older versions.
    static func isUntaggedProtectedItem(attributes: [String: Any]) -> Bool {
        if isTagged(attributes: attributes, tag: credentialsTag) || isTagged(attributes: attributes, tag: dataTag) { return false }
        let accessible = attributes[kSecAttrAccessible as String] as? String
        return accessible == (kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)
    }
}

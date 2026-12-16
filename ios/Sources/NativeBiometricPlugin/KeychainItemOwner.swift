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

    /// What a lookup found at one service and account.
    enum SlotKind: Equatable {
        /// Nothing is stored there.
        case absent
        /// An item this call may remove or overwrite.
        case removable
        /// An item that must stay: a protected credential, tagged or from an older version.
        case kept
        /// The lookup failed, so it is unknown what is stored. Callers fail instead of reporting success.
        case unknown(OSStatus)
    }

    /// Classifies the item at a plain data slot (CapgoNativeBiometricData) from one attribute lookup. Data tagged
    /// items and untagged items with the default accessibility are plain data. Credentials tagged items and untagged
    /// items stored like protected items (credentials of a server named like the data service, from older versions)
    /// are kept. Any failed lookup, errSecInteractionNotAllowed included (a locked device returns it for plain data
    /// too), is unknown, and so is an untagged item whose accessibility is missing.
    static func classifyPlainDataSlot(lookupStatus: OSStatus, attributes: [String: Any]?) -> SlotKind {
        if lookupStatus == errSecItemNotFound { return .absent }
        guard lookupStatus == errSecSuccess, let attributes = attributes else { return .unknown(lookupStatus) }
        if isTagged(attributes: attributes, tag: credentialsTag) { return .kept }
        if isTagged(attributes: attributes, tag: dataTag) { return .removable }
        guard let accessible = attributes[kSecAttrAccessible as String] as? String else { return .unknown(lookupStatus) }
        return accessible == (kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String) ? .kept : .removable
    }

    /// Classifies the item at a protected data slot (CapgoNativeBiometricSecureData) for an explicit write or delete
    /// of that key. Only credentials tagged items are kept. Untagged items of older versions are data written for this
    /// key, so the explicit call may replace them, as before.
    static func classifyProtectedDataSlot(lookupStatus: OSStatus, attributes: [String: Any]?) -> SlotKind {
        if lookupStatus == errSecItemNotFound { return .absent }
        guard lookupStatus == errSecSuccess, let attributes = attributes else { return .unknown(lookupStatus) }
        return isTagged(attributes: attributes, tag: credentialsTag) ? .kept : .removable
    }

    /// Suffix of the account of a staged copy. A protected item at an occupied slot can only be replaced by deleting
    /// it, and its value cannot be read back to restore it. The new value is therefore first stored under the staged
    /// account, so a protected copy exists at every step. The unit separator cannot appear in usernames or keys an
    /// app passes in practice.
    static let stagedSuffix = "\u{1F}capgo-staged"

    static func stagedAccount(_ account: String) -> String {
        return account + stagedSuffix
    }

    static func isStaged(_ account: String) -> Bool {
        return account.hasSuffix(stagedSuffix)
    }

    /// The account to report to the app: a staged copy reports the account it stands for.
    static func publicAccount(_ account: String) -> String {
        return isStaged(account) ? String(account.dropLast(stagedSuffix.count)) : account
    }

    /// The account a protected credential read should use among the items stored under a service.
    /// Under a data service name, data tagged items and untagged plain data are never returned. Credentials tagged
    /// items come first, then untagged protected items of older versions, which can be credentials or data, as the
    /// previous release read them. A staged copy holds the newest value, so it comes before the item it replaces.
    static func preferredCredentialAccount(items: [[String: Any]], reserved: Bool) -> String? {
        var best: (rank: Int, account: String)?
        for item in items {
            guard let account = item[kSecAttrAccount as String] as? String else { continue }
            var rank: Int
            if !reserved || isTagged(attributes: item, tag: credentialsTag) {
                rank = 0
            } else if isUntaggedProtectedItem(attributes: item) {
                rank = 2
            } else {
                continue
            }
            if !isStaged(account) { rank += 1 }
            if best == nil || rank < best!.rank { best = (rank, account) }
        }
        return best?.account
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

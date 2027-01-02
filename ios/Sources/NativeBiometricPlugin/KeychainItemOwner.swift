import Foundation

/// Marks keychain items with the kind of entry that wrote them. A credential stored under one of the data
/// service names has the same service and account as a data item, so service and account alone cannot tell
/// them apart. The kind is kept in the generic attribute, which keychain queries can match.
enum KeychainItemOwner {
    static let dataTag = Data("capgo.native-biometric.data".utf8)
    static let credentialsTag = Data("capgo.native-biometric.credentials".utf8)
    /// Tags of staged copies. A staged copy is recognized by its tag, never by its account name alone, so a key or
    /// username that happens to end like a staged account is never read, renamed or removed as a staged copy, and a
    /// staged copy of one kind is never taken for the other kind.
    static let stagedDataTag = Data("capgo.native-biometric.staged-data".utf8)
    static let stagedCredentialsTag = Data("capgo.native-biometric.staged-credentials".utf8)

    /// Whether a stored protected credential belongs to the same access group bucket as a write. A write with no
    /// `kSecAttrAccessGroup` matches items with no returned group and items in the app default group string that
    /// Keychain materializes on read. An explicit write group matches only rows with the same group.
    static func protectedCredentialAccessGroupMatches(
        itemGroup: String?,
        writeGroup: String?,
        defaultAccessGroup: String?
    ) -> Bool {
        if let writeGroup {
            if itemGroup == writeGroup { return true }
            if itemGroup == nil, let defaultAccessGroup, writeGroup == defaultAccessGroup { return true }
            return false
        }
        guard let itemGroup else { return true }
        guard let defaultAccessGroup else { return true }
        return itemGroup == defaultAccessGroup
    }

    /// Query for an item that carries the given tag.
    /// Deletes the exact generic-password row described by a prior attribute lookup.
    static func deletionQuery(service: String, account: String, attributes: [String: Any]) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        if let group = attributes[kSecAttrAccessGroup as String] as? String {
            query[kSecAttrAccessGroup as String] = group
        }
        if let generic = attributes[kSecAttrGeneric as String] as? Data {
            query[kSecAttrGeneric as String] = generic
        }
        return query
    }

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

    /// True when the item carries any of the tags this plugin writes.
    static func isOwnerTagged(attributes: [String: Any]) -> Bool {
        return [dataTag, credentialsTag, stagedDataTag, stagedCredentialsTag].contains { isTagged(attributes: attributes, tag: $0) }
    }

    /// True when the item was written as credentials, staged or not.
    static func isCredentialOwned(attributes: [String: Any]) -> Bool {
        return isTagged(attributes: attributes, tag: credentialsTag) || isTagged(attributes: attributes, tag: stagedCredentialsTag)
    }

    /// True when an item at a key's own account of the secure data service is that key's data: tagged as data, or
    /// untagged data of older versions. Staged copies of other keys and credentials stored there are not.
    static func isCanonicalDataItem(attributes: [String: Any]) -> Bool {
        return isTagged(attributes: attributes, tag: dataTag) || !isOwnerTagged(attributes: attributes)
    }

    /// True when an item under a data service name may supply a protected credential: tagged as credentials (staged or
    /// not), or untagged and stored like protected items of older versions (the deliberate fallback).
    static func isEligibleCredentialItem(attributes: [String: Any]) -> Bool {
        return isCredentialOwned(attributes: attributes) || isUntaggedProtectedItem(attributes: attributes)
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
        if isCredentialOwned(attributes: attributes) { return .kept }
        if isTagged(attributes: attributes, tag: dataTag) { return .removable }
        if isOwnerTagged(attributes: attributes) { return .kept }
        guard let accessible = attributes[kSecAttrAccessible as String] as? String else { return .unknown(lookupStatus) }
        return accessible == (kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String) ? .kept : .removable
    }

    /// Classifies the item at a protected data slot (CapgoNativeBiometricSecureData) for an explicit write or delete
    /// of that key. At the key's own account, data tagged items and untagged items of older versions (data written for
    /// this key) may be replaced, as before, and every other tagged item (credentials, staged copies) is kept. At the
    /// key's staged account, only an item with the staged data tag is removable.
    static func classifyProtectedDataSlot(lookupStatus: OSStatus, attributes: [String: Any]?, staged: Bool = false) -> SlotKind {
        if staged { return classifyStagedSlot(lookupStatus: lookupStatus, attributes: attributes, tag: stagedDataTag) }
        if lookupStatus == errSecItemNotFound { return .absent }
        guard lookupStatus == errSecSuccess, let attributes = attributes else { return .unknown(lookupStatus) }
        if isTagged(attributes: attributes, tag: dataTag) || !isOwnerTagged(attributes: attributes) { return .removable }
        return .kept
    }

    /// Classifies the canonical protected data slot when storing protected credentials under the secure data service.
    static func classifyCredentialReplacementAtProtectedDataSlot(lookupStatus: OSStatus, attributes: [String: Any]?) -> SlotKind {
        if lookupStatus == errSecItemNotFound { return .absent }
        guard lookupStatus == errSecSuccess, let attributes = attributes else { return .unknown(lookupStatus) }
        if isCredentialOwned(attributes: attributes) { return .removable }
        if isTagged(attributes: attributes, tag: dataTag) || isTagged(attributes: attributes, tag: stagedDataTag) {
            return .kept
        }
        if !isOwnerTagged(attributes: attributes) { return .removable }
        return .kept
    }

    /// Classifies the item at a staged account: only an item carrying the given staged tag is a staged copy that may be
    /// removed. Anything else there (data or credentials of another key or username) is kept.
    static func classifyStagedSlot(lookupStatus: OSStatus, attributes: [String: Any]?, tag: Data) -> SlotKind {
        if lookupStatus == errSecItemNotFound { return .absent }
        guard lookupStatus == errSecSuccess, let attributes = attributes else { return .unknown(lookupStatus) }
        return isTagged(attributes: attributes, tag: tag) ? .removable : .kept
    }

    /// Suffix of the account of a staged copy. A protected item at an occupied slot can only be replaced by deleting
    /// it, and its value cannot be read back to restore it. The new value is therefore first stored under the staged
    /// account, so a protected copy exists at every step. The suffix only keeps the staged copy apart from the item it
    /// replaces. What marks a staged copy is its tag (stagedDataTag or stagedCredentialsTag), so an app key or
    /// username that ends with the suffix is still treated as a regular item.
    static let stagedSuffix = "\u{1F}capgo-staged"
    private static let stagedAccountPrefix = "\u{1F}capgo-staged\u{1F}"
    private static let stagedAccountEnd = "\u{1F}capgo-staged-end\u{1F}"
    private static let pendingWriteStagedAccountPrefix = "\u{1F}capgo-pending-write\u{1F}"
    private static let pendingWriteStagedAccountEnd = "\u{1F}capgo-pending-write-end\u{1F}"

    /// Staging account for new writes. Prefix and suffix delimiters keep staging apart from public account names.
    static func stagedAccount(_ account: String) -> String {
        return stagedAccountPrefix + account + stagedAccountEnd
    }

    /// Separate owned stage slot for a new protected credential while an existing staged copy stays untouched.
    static func pendingWriteStagedAccount(_ account: String) -> String {
        return pendingWriteStagedAccountPrefix + account + pendingWriteStagedAccountEnd
    }

    static func isPendingWriteStagedAccount(_ account: String) -> Bool {
        return account.hasPrefix(pendingWriteStagedAccountPrefix) && account.hasSuffix(pendingWriteStagedAccountEnd)
    }

    /// Staging account used by earlier releases of this plugin (suffix form).
    static func legacyStagedAccount(_ account: String) -> String {
        return account + stagedSuffix
    }

    /// Accounts that may hold a staged copy of the given canonical account, newest format first.
    static func stagedAccounts(for canonical: String) -> [String] {
        let modern = stagedAccount(canonical)
        let legacy = legacyStagedAccount(canonical)
        if modern == legacy {
            return [modern]
        }
        return [modern, legacy]
    }

    /// True for a staged credential copy, from its tag.
    static func isStagedCredential(attributes: [String: Any]) -> Bool {
        return isTagged(attributes: attributes, tag: stagedCredentialsTag)
    }

    /// The account to report to the app: a staged credential copy reports the account it stands for. Any other item
    /// reports its account unchanged, even when the name ends with the suffix.
    static func publicAccount(attributes: [String: Any]) -> String? {
        guard let account = attributes[kSecAttrAccount as String] as? String else { return nil }
        guard isStagedCredential(attributes: attributes) else { return account }
        if isPendingWriteStagedAccount(account) {
            let start = account.index(account.startIndex, offsetBy: pendingWriteStagedAccountPrefix.count)
            let end = account.index(account.endIndex, offsetBy: -pendingWriteStagedAccountEnd.count)
            return String(account[start..<end])
        }
        if account.hasPrefix(stagedAccountPrefix), account.hasSuffix(stagedAccountEnd), account.count >= stagedAccountPrefix.count + stagedAccountEnd.count {
            let start = account.index(account.startIndex, offsetBy: stagedAccountPrefix.count)
            let end = account.index(account.endIndex, offsetBy: -stagedAccountEnd.count)
            return String(account[start..<end])
        }
        if account.hasSuffix(stagedSuffix) {
            return String(account.dropLast(stagedSuffix.count))
        }
        return account
    }

    /// The account a protected credential read should use among the items stored under a service.
    /// Under a data service name, data tagged items and untagged plain data are never returned. Credentials tagged
    /// items (staged or not) come first, then untagged protected items of older versions, which can be credentials or
    /// data, as the previous release read them. A staged credential copy (by its tag) holds the newest value, so it
    /// comes before the item it replaces.
    struct PreferredCredentialSelection {
        let account: String
        let accessGroup: String?
    }

    static func preferredCredentialSelection(items: [[String: Any]], reserved: Bool) -> PreferredCredentialSelection? {
        var best: (rank: Int, account: String, accessGroup: String?)?
        for item in items {
            guard let account = item[kSecAttrAccount as String] as? String else { continue }
            if KeychainPendingPlainReplacement.isMarkerItem(attributes: item) { continue }
            var rank: Int
            if !reserved || isCredentialOwned(attributes: item) {
                rank = 0
            } else if isUntaggedProtectedItem(attributes: item) {
                rank = 2
            } else {
                continue
            }
            if isStagedCredential(attributes: item) && isPendingWriteStagedAccount(account) {
                rank = -1
            } else if !isStagedCredential(attributes: item) {
                rank += 1
            }
            let accessGroup = item[kSecAttrAccessGroup as String] as? String
            if best == nil || rank < best!.rank { best = (rank, account, accessGroup) }
        }
        guard let best else { return nil }
        return PreferredCredentialSelection(account: best.account, accessGroup: best.accessGroup)
    }

    static func preferredCredentialAccount(items: [[String: Any]], reserved: Bool) -> String? {
        preferredCredentialSelection(items: items, reserved: reserved)?.account
    }

    /// Accounts of the protected credential items in a lookup of all items under a service. Only errSecItemNotFound
    /// means there are none. Any other failed lookup throws, so cleanup and reads never act on an incomplete list.
    static func protectedCredentialAccounts(
        lookupStatus: OSStatus,
        items: [[String: Any]]?,
        reserved: Bool,
        includeAmbiguous: Bool
    ) throws -> [String] {
        try protectedCredentialItems(
            lookupStatus: lookupStatus,
            items: items,
            reserved: reserved,
            includeAmbiguous: includeAmbiguous
        )
        .compactMap { $0[kSecAttrAccount as String] as? String }
    }

    static func protectedCredentialItems(
        lookupStatus: OSStatus,
        items: [[String: Any]]?,
        reserved: Bool,
        includeAmbiguous: Bool
    ) throws -> [[String: Any]] {
        if lookupStatus == errSecItemNotFound { return [] }
        guard lookupStatus == errSecSuccess else {
            throw NativeBiometricPlugin.KeychainError.unhandledError(status: lookupStatus)
        }
        return (items ?? [])
            .filter { item in
                if KeychainPendingPlainReplacement.isMarkerItem(attributes: item) { return false }
                return !reserved || KeychainItemOwner.isProtectedCredentialItem(attributes: item, includeAmbiguous: includeAmbiguous)
            }
    }

    /// Whether the keychain item that the attributes describe is a protected credential stored under a data service name.
    /// Items tagged as credentials are. Items tagged as data are not. Untagged protected items come from older versions
    /// and are ambiguous: protected credentials and protected data both used the same accessibility, so accessibility
    /// does not prove the kind. They only count when the caller opts in with includeAmbiguous, which explicit deletes do.
    static func isProtectedCredentialItem(attributes: [String: Any], includeAmbiguous: Bool = false) -> Bool {
        if KeychainPendingPlainReplacement.isMarkerItem(attributes: attributes) { return false }
        if isCredentialOwned(attributes: attributes) { return true }
        if isOwnerTagged(attributes: attributes) { return false }
        guard includeAmbiguous else { return false }
        return isUntaggedProtectedItem(attributes: attributes)
    }

    /// An item without an owner tag that is stored like protected items of older versions.
    static func isUntaggedProtectedItem(attributes: [String: Any]) -> Bool {
        if isOwnerTagged(attributes: attributes) { return false }
        let accessible = attributes[kSecAttrAccessible as String] as? String
        return accessible == (kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)
    }
}

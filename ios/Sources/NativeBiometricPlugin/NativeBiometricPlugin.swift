import Foundation
import Capacitor
import LocalAuthentication

// swiftlint:disable type_body_length cyclomatic_complexity file_length

/**
 * Please read the Capacitor iOS Plugin Development Guide
 * here: https://capacitor.ionicframework.com/docs/plugins/ios
 */

@objc(NativeBiometricPlugin)
public class NativeBiometricPlugin: CAPPlugin, CAPBridgedPlugin {
    private let pluginVersion: String = "9.0.3"
    public let identifier = "NativeBiometricPlugin"
    public let jsName = "NativeBiometric"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "isAvailable", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "verifyIdentity", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "getCredentials", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "setCredentials", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "deleteCredentials", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "getSecureCredentials", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "isCredentialsSaved", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "setData", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "getData", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "getSecureData", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "deleteData", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "isDataSaved", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "getPluginVersion", returnType: CAPPluginReturnPromise)
    ]

    override public func load() {
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleAppDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }

    @objc private func handleAppDidBecomeActive() {
        // Notify listeners when app becomes active (resumes from background)
        let result = checkBiometryAvailability(useFallback: false)
        notifyListeners("biometryChange", data: result)
    }

    private func checkBiometryAvailability(useFallback: Bool) -> JSObject {
        let context = LAContext()
        var error: NSError?
        var obj = JSObject()

        obj["isAvailable"] = false
        obj["authenticationStrength"] = 0 // NONE
        obj["biometryType"] = 0 // NONE
        obj["deviceIsSecure"] = false
        obj["strongBiometryIsAvailable"] = false

        // Check biometric-only policy first
        let biometricPolicy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
        let hasBiometric = context.canEvaluatePolicy(biometricPolicy, error: &error)

        // Determine biometry type
        let biometryType: Int
        switch context.biometryType {
        case .touchID:
            biometryType = 1 // TOUCH_ID
        case .faceID:
            biometryType = 2 // FACE_ID
        case .opticID:
            biometryType = 2 // Treat opticID as FACE_ID for compatibility
        default:
            biometryType = 0 // NONE
        }
        obj["biometryType"] = biometryType

        // Check if device has passcode set (device is secure)
        let devicePolicy = LAPolicy.deviceOwnerAuthentication
        var deviceError: NSError?
        let deviceIsSecure = context.canEvaluatePolicy(devicePolicy, error: &deviceError)
        obj["deviceIsSecure"] = deviceIsSecure

        // Check device credentials policy if fallback is enabled
        var hasDeviceCredentials = false
        if useFallback {
            hasDeviceCredentials = deviceIsSecure
        }

        // Strong biometry is available if biometric authentication works
        // On iOS, both Face ID and Touch ID are considered STRONG
        obj["strongBiometryIsAvailable"] = hasBiometric

        if hasBiometric {
            obj["authenticationStrength"] = 1 // STRONG
            obj["isAvailable"] = true
        } else if hasDeviceCredentials {
            obj["authenticationStrength"] = 2 // WEAK
            obj["isAvailable"] = true
        } else {
            if let authError = error {
                let pluginErrorCode = convertToPluginErrorCode(authError.code)
                obj["errorCode"] = pluginErrorCode
            } else {
                obj["errorCode"] = 0
            }
        }

        return obj
    }
    struct Credentials {
        var username: String
        var password: String
    }

    enum KeychainError: Error {
        case noPassword
        case unexpectedPasswordData
        case duplicateItem
        case plainReplacementIncomplete
        case unhandledError(status: OSStatus)
    }

    typealias JSObject = [String: Any]

    @objc func isAvailable(_ call: CAPPluginCall) {
        let useFallback = call.getBool("useFallback", false)
        let result = checkBiometryAvailability(useFallback: useFallback)
        call.resolve(result)
    }

    @objc func verifyIdentity(_ call: CAPPluginCall) {
        let context = LAContext()
        var canEvaluateError: NSError?

        let useFallback = call.getBool("useFallback", false)
        context.localizedFallbackTitle = ""

        if useFallback {
            context.localizedFallbackTitle = nil
            if let fallbackTitle = call.getString("fallbackTitle") {
                context.localizedFallbackTitle = fallbackTitle
            }
        }

        let policy = useFallback ? LAPolicy.deviceOwnerAuthentication : LAPolicy.deviceOwnerAuthenticationWithBiometrics

        if context.canEvaluatePolicy(policy, error: &canEvaluateError) {

            let reason = call.getString("reason") ?? "For biometric authentication"

            context.evaluatePolicy(policy, localizedReason: reason) { (success, evaluateError) in

                if success {
                    call.resolve()
                } else {
                    guard let error = evaluateError else {
                        call.reject("Biometrics Error", "0")
                        return
                    }

                    let pluginErrorCode = self.convertToPluginErrorCode(error._code)
                    // use pluginErrorCode.description to convert Int to String
                    call.reject(error.localizedDescription, pluginErrorCode.description, error )
                }

            }

        } else {
            call.reject("Authentication not available")
        }
    }

    @objc func getCredentials(_ call: CAPPluginCall) {
        guard let server = call.getString("server") else {
            call.reject("No server name was provided")
            return
        }
        do {
            let credentials = try getCredentialsFromKeychain(server)
            var obj = JSObject()
            obj["username"] = credentials.username
            obj["password"] = credentials.password
            call.resolve(obj)
        } catch {
            call.reject(error.localizedDescription)
        }
    }

    @objc func setCredentials(_ call: CAPPluginCall) {

        guard let server = call.getString("server"), let username = call.getString("username"), let password = call.getString("password") else {
            call.reject("Missing properties")
            return
        }

        let accessControl = call.getInt("accessControl") ?? 0
        let credentials = Credentials(username: username, password: password)

        if accessControl > 0 {
            do {
                try storeProtectedCredentialsReplacingExisting(credentials, server, accessControl)
                call.resolve()
            } catch {
                call.reject(error.localizedDescription)
            }
        } else {
            do {
                try storePlainCredentialsReplacingProtected(credentials, server)
                call.resolve()
            } catch {
                call.reject(error.localizedDescription)
            }
        }
    }

    @objc func getSecureCredentials(_ call: CAPPluginCall) {
        guard let server = call.getString("server") else {
            call.reject("No server name was provided")
            return
        }

        let context = LAContext()
        if let reason = call.getString("reason") {
            context.localizedReason = reason
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let read = self.readProtectedCredentials(server, context: context)
            let status = read.status
            if status == errSecSuccess, read.credentials != nil {
                self.removeLegacyCredentialsAfterVerifiedProtectedRead(server, verifiedAccessGroup: read.accessGroup)
            }

            DispatchQueue.main.async {
                if status == errSecUserCanceled {
                    call.reject("User canceled biometric authentication", "16")
                    return
                }
                guard status == errSecSuccess else {
                    if status == errSecItemNotFound {
                        call.reject("No protected credentials found for server", "21")
                    } else if status == errSecAuthFailed {
                        call.reject("Biometric authentication failed", "10")
                    } else {
                        call.reject("Failed to retrieve credentials: \(status)", "0")
                    }
                    return
                }

                guard let credentials = read.credentials else {
                    call.reject("Unexpected credential data")
                    return
                }

                var obj = JSObject()
                obj["username"] = credentials.username
                obj["password"] = credentials.password
                call.resolve(obj)
            }
        }
    }

    /// Reads the protected credentials of a server. The account is chosen from the attributes first (no prompt), so a
    /// data item under a data service name is never returned as credentials and a staged copy is found, then only that
    /// item is read. The returned username is the original account name: the reserved suffix of a staged copy (known
    /// by its staged tag) is stripped, so callers never see it. Any other username is returned as stored. Returns
    /// errSecItemNotFound when nothing qualifies. If the selected account is gone by the time it is read (a rewrite moved
    /// the staged copy to the canonical account meanwhile), the selection runs once more. Only not found retries, never a
    /// cancelled or failed authentication. afterSelection is a test seam that runs between choosing and reading.
    func readProtectedCredentials(
        _ server: String,
        context: LAContext,
        afterSelection: (() -> Void)? = nil
    ) -> (status: OSStatus, credentials: Credentials?, accessGroup: String?) {
        var read = readSelectedCredentials(server, context: context, afterSelection: afterSelection)
        if read.vanished { read = readSelectedCredentials(server, context: context, afterSelection: nil) }
        return (read.status, read.credentials, read.accessGroup)
    }

    /// One protected credential read. accessGroup is the access group of the row whose password was returned.
    private struct SelectedCredentialRead {
        let status: OSStatus
        var credentials: Credentials?
        var vanished = false
        var accessGroup: String?
    }

    private func readSelectedCredentials(
        _ server: String,
        context: LAContext,
        afterSelection: (() -> Void)?
    ) -> SelectedCredentialRead {
        let selection = preferredProtectedCredentialAccount(server)
        guard selection.status == errSecSuccess else { return SelectedCredentialRead(status: selection.status) }
        guard let account = selection.account else { return SelectedCredentialRead(status: errSecItemNotFound) }
        afterSelection?()
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: server,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        if let accessGroup = selection.accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            return SelectedCredentialRead(status: status, vanished: status == errSecItemNotFound)
        }
        guard let existingItem = item as? [String: Any] else { return SelectedCredentialRead(status: status) }
        // The row that supplies the password is checked, not only the row that was selected: under a data service name
        // the account can hold data by the time it is read. Such a row is never returned, and the selection runs again.
        if isReservedKeychainService(server), !KeychainItemOwner.isEligibleCredentialItem(attributes: existingItem) {
            return SelectedCredentialRead(status: errSecItemNotFound, vanished: true)
        }
        guard let passwordData = existingItem[kSecValueData as String] as? Data,
              let password = String(data: passwordData, encoding: .utf8),
              let username = existingItem[kSecAttrAccount as String] as? String
        else { return SelectedCredentialRead(status: status) }
        let credentials = Credentials(username: KeychainItemOwner.publicAccount(attributes: existingItem) ?? username, password: password)
        return SelectedCredentialRead(
            status: status,
            credentials: credentials,
            accessGroup: existingItem[kSecAttrAccessGroup as String] as? String ?? selection.accessGroup
        )
    }

    @objc func deleteCredentials(_ call: CAPPluginCall) {
        guard let server = call.getString("server") else {
            call.reject("No server name was provided")
            return
        }

        let stagedOnly = call.getBool("stagedProtectedCopiesOnly") ?? false
        do {
            if stagedOnly {
                try deleteStagedProtectedCredentialCopies(server)
            } else {
                try deleteCredentialsFromKeychain(server)
                // An explicit delete for this server also removes untagged protected items of older versions.
                try deleteProtectedCredentials(server, includeAmbiguous: true)
            }
            try clearAllPendingPlainCredentialsMarkers(forServer: server)
            call.resolve()
        } catch {
            call.reject(error.localizedDescription)
        }
    }

    /// Keychain service names of the data items. Tests that act on a whole service set unique names, so they never
    /// touch the services of a real app or leftovers of an earlier run.
    var dataService = "CapgoNativeBiometricData"
    var secureDataService = "CapgoNativeBiometricSecureData"

    private func dataAccount(_ key: String) -> String {
        return key
    }

    /// Replaces `markPlainUpdateCommitted` in unit tests to simulate marker write failures.
    var plainUpdateCommittedMarkerWriter: ((String, KeychainPendingPlainReplacement.Kind) throws -> Void)?

    /// Replaces `deletePlainCredentialRows` after protected credential cleanup in unit tests.
    var plainCredentialSiblingDeletion: ((String, String) throws -> Void)?

    /// Called in tests after each successful plain credential row removal during legacy cleanup.
    internal var testPlainCredentialRowDeletionHook: ((_ deletedCount: Int) throws -> Void)?

    /// Called in tests after stale plain data is identified and before scoped legacy deletion runs.
    internal var testBeforeScopedPlainDataLegacyDeleteHook: (() throws -> Void)?

    /// When true, `storeOrRecoverOwnedStagedProtectedCredentials` records whether it read the staged secret.
    internal var testRecordStagedRecoveryPasswordReads = false

    internal private(set) var testStagedRecoveryPasswordReadRecorded = false

    /// Called in tests before each staged row removal during successful promotion (`removeStaged(false)`).
    internal var testPromotionStagedDeletionHook: ((_ account: String) throws -> Void)?

    private var stagedRecoveryPasswordReadInFlight = false

    /// Replaces post-cleanup pending plain data marker removal in unit tests.
    var plainDataMarkerClearAfterReplacement: ((String) throws -> Void)?

    /// Replaces `setPendingPlainCredentialUsername` in unit tests to simulate username marker write failures.
    var pendingPlainCredentialUsernameWriter: ((String, String) throws -> Void)?

    /// Replaces `pendingPlainCredentialUsernameSnapshot` in unit tests to simulate marker lookup failures.
    var pendingPlainCredentialUsernameSnapshotReader: ((String) throws -> KeychainPendingPlainReplacement.PendingUsernameMarkerSnapshot)?

    /// True when `addStaged` overwrote an owned staged credential in place; rollback must not delete it.
    private var ownedStagedCredentialRecoveredInPlace = false
    private var ownedStagedCredentialRollbackSnapshot: Credentials?
    private var ownedStagedCredentialStagedWasMutated = false
    /// Owned pending-write stage account created beside an existing staged copy during slot-occupied writes.
    private var ownedStagedCredentialPendingWriteAccount: String?

    private enum PlainReplacementMarkerSnapshot {
        case absent
        case uncommittedBeforePlainUpdate
        case committedBeforePlainUpdate
        case unreadable
    }

    private func plainReplacementMarkerSnapshot(
        account: String,
        kind: KeychainPendingPlainReplacement.Kind,
        accessGroup: String? = nil
    ) -> PlainReplacementMarkerSnapshot {
        switch KeychainPendingPlainReplacement.markerPhase(account: account, kind: kind, accessGroup: accessGroup) {
        case .absent:
            return .absent
        case .uncommitted:
            return .uncommittedBeforePlainUpdate
        case .committed:
            return .committedBeforePlainUpdate
        case .unreadable:
            return .unreadable
        }
    }

    struct PlainLegacyCleanupScope {
        let accessGroup: String?
        let scoped: Bool
    }

    private enum PlainLegacyReadOutcome {
        case allowPlainRead
        case rejectPlainReadDeleteLegacyIfPresent(scope: PlainLegacyCleanupScope)
        /// Pending plain-replacement marker: block plain reads but keep the plain row until protected cleanup finishes.
        case rejectPlainReadWithoutDeletingPlain
        case rejectPlainReadKeepLegacy(Error)
    }

    private static var defaultInternetPasswordAccessGroup: String? {
        resolveDefaultProtectedCredentialAccessGroup()
    }

    private static var resolvedDefaultProtectedCredentialAccessGroupCache: String?
    private static let defaultProtectedCredentialAccessGroupLock = NSLock()

    /// Best-effort default group from bundle metadata (entitlements are not always copied into Info.plist).
    static func defaultProtectedCredentialAccessGroupFromBundle() -> String? {
        if let groups = Bundle.main.object(forInfoDictionaryKey: "keychain-access-groups") as? [String],
           let first = groups.first,
           !first.isEmpty {
            return first
        }
        guard let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String,
              let bundle = Bundle.main.bundleIdentifier else { return nil }
        return "\(prefix)\(bundle)"
    }

    /// App default access group for generic-password protected credentials, resolved from bundle metadata or Keychain.
    static func resolveDefaultProtectedCredentialAccessGroup() -> String? {
        if let cached = resolvedDefaultProtectedCredentialAccessGroupCache { return cached }
        defaultProtectedCredentialAccessGroupLock.lock()
        defer { defaultProtectedCredentialAccessGroupLock.unlock() }
        if let cached = resolvedDefaultProtectedCredentialAccessGroupCache { return cached }
        let resolved = defaultProtectedCredentialAccessGroupFromBundle()
            ?? probeInstalledDefaultGenericPasswordAccessGroup()
        if let resolved {
            resolvedDefaultProtectedCredentialAccessGroupCache = resolved
        }
        return resolved
    }

    /// Installs a throwaway generic-password item and reads back the access group Keychain assigns by default.
    static func probeInstalledDefaultGenericPasswordAccessGroup() -> String? {
        let service = "capgo.default-access-group.probe.\(UUID().uuidString)"
        let account = "capgo.default-access-group.probe"
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data([0])
        ]
        guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { return nil }
        defer {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account
            ] as CFDictionary)
        }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let attributes = item as? [String: Any],
              let group = attributes[kSecAttrAccessGroup as String] as? String else {
            return nil
        }
        return group
    }

    private func accessGroupMatchesProtectedCredentialScope(itemGroup: String?, writeGroup: String?) -> Bool {
        KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: itemGroup,
            writeGroup: writeGroup,
            defaultAccessGroup: Self.resolveDefaultProtectedCredentialAccessGroup()
        )
    }

    static func slotLookupScopedToProtectedWriteGroup(
        _ lookup: (status: OSStatus, attributes: [String: Any]?),
        writeGroup: String?,
        defaultAccessGroup: String?
    ) -> (status: OSStatus, attributes: [String: Any]?) {
        guard writeGroup != nil else { return lookup }
        guard lookup.status == errSecSuccess, let attributes = lookup.attributes else { return lookup }
        let itemGroup = attributes[kSecAttrAccessGroup as String] as? String
        if KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: itemGroup,
            writeGroup: writeGroup,
            defaultAccessGroup: defaultAccessGroup
        ) {
            return lookup
        }
        return (errSecItemNotFound, nil)
    }

    static func resolveProtectedCredentialWriteAccessGroup(
        plainCredentialAccessGroup: String?,
        intendedWriteGroup: String?,
        canonicalSlot: (status: OSStatus, attributes: [String: Any]?),
        stagedSlot: (status: OSStatus, attributes: [String: Any]?),
        defaultAccessGroup: String?
    ) -> String? {
        if let plainCredentialAccessGroup {
            return plainCredentialAccessGroup
        }
        if let group = accessGroupFromSlotMatchingWriteScope(
            canonicalSlot,
            writeGroup: intendedWriteGroup,
            defaultAccessGroup: defaultAccessGroup
        ) {
            return group
        }
        if let group = accessGroupFromSlotMatchingWriteScope(
            stagedSlot,
            writeGroup: intendedWriteGroup,
            defaultAccessGroup: defaultAccessGroup
        ) {
            return group
        }
        return intendedWriteGroup
    }

    private static func accessGroupFromSlotMatchingWriteScope(
        _ slot: (status: OSStatus, attributes: [String: Any]?),
        writeGroup: String?,
        defaultAccessGroup: String?
    ) -> String? {
        guard slot.status == errSecSuccess, let attributes = slot.attributes else { return nil }
        let itemGroup = attributes[kSecAttrAccessGroup as String] as? String
        guard KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: itemGroup,
            writeGroup: writeGroup,
            defaultAccessGroup: defaultAccessGroup
        ) else {
            return nil
        }
        return itemGroup ?? writeGroup
    }

    private func internetPasswordUnscopedSearchQuery(
        server: String,
        account: String? = nil,
        matchLimit: CFString = kSecMatchLimitOne,
        returnAttributes: Bool = false,
        returnData: Bool = false
    ) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassInternetPassword,
            kSecAttrServer as String: server
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        query[kSecMatchLimit as String] = matchLimit
        if returnAttributes {
            query[kSecReturnAttributes as String] = true
        }
        if returnData {
            query[kSecReturnData as String] = true
        }
        return query
    }

    struct PlainGenericDataRow {
        let service: String
        let account: String
        let accessGroup: String?
        let persistentRef: Data?
        let value: String

        func mutationQuery() -> [String: Any] {
            if let persistentRef {
                return [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecValuePersistentRef as String: persistentRef
                ]
            }
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account
            ]
            if let accessGroup {
                query[kSecAttrAccessGroup as String] = accessGroup
            }
            return query
        }
    }

    struct PlainInternetPasswordRow {
        let server: String
        let account: String
        let port: Int?
        let path: String?
        let accessGroup: String?
        let persistentRef: Data?
        let password: String

        func mutationQuery() -> [String: Any] {
            if let persistentRef {
                return [
                    kSecClass as String: kSecClassInternetPassword,
                    kSecValuePersistentRef as String: persistentRef
                ]
            }
            var query: [String: Any] = [
                kSecClass as String: kSecClassInternetPassword,
                kSecAttrServer as String: server,
                kSecAttrAccount as String: account
            ]
            if let port {
                query[kSecAttrPort as String] = port
            }
            if let path {
                query[kSecAttrPath as String] = path
            }
            if let accessGroup {
                query[kSecAttrAccessGroup as String] = accessGroup
            } else if let group = NativeBiometricPlugin.defaultInternetPasswordAccessGroup {
                query[kSecAttrAccessGroup as String] = group
            }
            return query
        }
    }

    private func internetPasswordItemQuery(server: String, account: String? = nil) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassInternetPassword,
            kSecAttrServer as String: server
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        if let group = Self.defaultInternetPasswordAccessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }

    private func internetPasswordSearchQuery(
        server: String,
        account: String? = nil,
        matchLimit: CFString = kSecMatchLimitOne,
        returnAttributes: Bool = false,
        returnData: Bool = false,
        returnPersistentRef: Bool = false
    ) -> [String: Any] {
        var query = internetPasswordItemQuery(server: server, account: account)
        query[kSecMatchLimit as String] = matchLimit
        if returnAttributes {
            query[kSecReturnAttributes as String] = true
        }
        if returnData {
            query[kSecReturnData as String] = true
        }
        if returnPersistentRef {
            query[kSecReturnPersistentRef as String] = true
        }
        return query
    }

    private enum OwnedProtectedDataMigrationLookup {
        case absent
        case owned
        case unknown(NativeBiometricPlugin.KeychainError)
    }

    private enum OwnedProtectedDataSlotClassification {
        case owned
        case absent
        case otherItem
        case unknown(NativeBiometricPlugin.KeychainError)
    }

    private func classifyOwnedProtectedDataSlot(service: String, account: String, staged: Bool) -> OwnedProtectedDataSlotClassification {
        classifyOwnedProtectedDataSlot(
            lookup: slotAttributes(service: service, account: account),
            staged: staged
        )
    }

    private func classifyOwnedProtectedDataSlot(
        lookup: (status: OSStatus, attributes: [String: Any]?),
        staged: Bool
    ) -> OwnedProtectedDataSlotClassification {
        switch lookup.status {
        case errSecItemNotFound:
            return .absent
        case errSecSuccess:
            guard let attributes = lookup.attributes else {
                return .unknown(.unhandledError(status: errSecInternalError))
            }
            if staged {
                if KeychainItemOwner.isTagged(attributes: attributes, tag: KeychainItemOwner.stagedDataTag) {
                    return .owned
                }
                if KeychainItemOwner.isCredentialOwned(attributes: attributes) {
                    return .otherItem
                }
                return .otherItem
            }
            if KeychainItemOwner.isTagged(attributes: attributes, tag: KeychainItemOwner.dataTag) {
                return .owned
            }
            if KeychainItemOwner.isCredentialOwned(attributes: attributes) {
                return .otherItem
            }
            if KeychainItemOwner.isUntaggedProtectedItem(attributes: attributes) {
                return .otherItem
            }
            return .otherItem
        default:
            return .unknown(.unhandledError(status: lookup.status))
        }
    }

    private func ownedProtectedDataMigrationLookup(_ key: String) -> OwnedProtectedDataMigrationLookup {
        let slot = dataAccount(key)
        switch classifyOwnedProtectedDataSlot(service: secureDataService, account: slot, staged: false) {
        case .owned:
            return .owned
        case .unknown(let error):
            return .unknown(error)
        case .absent, .otherItem:
            break
        }
        for stagedAccount in KeychainItemOwner.stagedAccounts(for: slot) {
            switch classifyOwnedProtectedDataSlot(service: secureDataService, account: stagedAccount, staged: true) {
            case .owned:
                return .owned
            case .unknown(let error):
                return .unknown(error)
            case .absent, .otherItem:
                continue
            }
        }
        return .absent
    }

    private func plainDataLegacyReadOutcome(_ key: String) throws -> PlainLegacyReadOutcome {
        let logicalAccount = dataAccount(key)
        let scope = try plainDataLegacyProtectedCheckScope(key)
        let markerGroup = scope.scoped ? scope.group : nil
        switch KeychainPendingPlainReplacement.markerPhase(account: logicalAccount, kind: .data, accessGroup: markerGroup) {
        case .unreadable:
            return .rejectPlainReadKeepLegacy(KeychainError.unhandledError(status: errSecDecode))
        case .committed:
            return .allowPlainRead
        case .uncommitted:
            guard scope.scoped else { return .allowPlainRead }
            if try checkProtectedOwnedDataExist(
                key,
                matchingAccessGroup: scope.group,
                scopedToAccessGroup: true
            ) {
                return .rejectPlainReadWithoutDeletingPlain
            }
            if try stagedProtectedDataWithoutCanonicalData(
                key,
                matchingAccessGroup: scope.group,
                scopedToAccessGroup: true
            ) {
                return .rejectPlainReadWithoutDeletingPlain
            }
            return .allowPlainRead
        case .absent:
            guard scope.scoped else { return .allowPlainRead }
            let cleanupScope = PlainLegacyCleanupScope(accessGroup: scope.group, scoped: true)
            if try checkProtectedOwnedDataExist(
                key,
                matchingAccessGroup: scope.group,
                scopedToAccessGroup: true
            ) {
                return .rejectPlainReadDeleteLegacyIfPresent(scope: cleanupScope)
            }
            if try stagedProtectedDataWithoutCanonicalData(
                key,
                matchingAccessGroup: scope.group,
                scopedToAccessGroup: true
            ) {
                return .rejectPlainReadDeleteLegacyIfPresent(scope: cleanupScope)
            }
            return .allowPlainRead
        }
    }

    private func plainCredentialsLegacyReadOutcome(_ server: String) throws -> PlainLegacyReadOutcome {
        let scope = try plainCredentialLegacyProtectedCheckScope(server)
        let markerGroup = scope.scoped ? scope.group : nil
        switch KeychainPendingPlainReplacement.markerPhase(account: server, kind: .credentials, accessGroup: markerGroup) {
        case .unreadable:
            return .rejectPlainReadKeepLegacy(KeychainError.unhandledError(status: errSecDecode))
        case .committed:
            return .allowPlainRead
        case .uncommitted:
            if try checkProtectedCredentialsExist(
                server,
                matchingAccessGroup: scope.group,
                scopedToAccessGroup: scope.scoped
            ) {
                return .rejectPlainReadWithoutDeletingPlain
            }
            return .allowPlainRead
        case .absent:
            let cleanupScope = PlainLegacyCleanupScope(accessGroup: scope.group, scoped: scope.scoped)
            if try checkProtectedCredentialsExist(
                server,
                matchingAccessGroup: scope.group,
                scopedToAccessGroup: scope.scoped
            ) {
                return .rejectPlainReadDeleteLegacyIfPresent(scope: cleanupScope)
            }
            return .allowPlainRead
        }
    }

    private func plainDataLegacyProtectedCheckScope(_ key: String) throws -> (group: String?, scoped: Bool) {
        if let row = try plainDataRowForUndo(key) {
            let group = row.accessGroup ?? Self.resolveDefaultProtectedCredentialAccessGroup()
            return (group, group != nil)
        }
        if let defaultGroup = Self.resolveDefaultProtectedCredentialAccessGroup() {
            return (defaultGroup, true)
        }
        return (nil, false)
    }

    /// Whether a protected data row in another access group should block plain reads for tests and policy checks.
    internal static func plainDataProtectedAffectsPlainRead(
        plainRowAccessGroup: String?,
        plainRowPresent: Bool,
        protectedCanonicalAccessGroup: String?,
        protectedExists: Bool,
        defaultAccessGroup: String?
    ) -> Bool {
        guard protectedExists else { return false }
        let scopeGroup: String?
        if plainRowPresent {
            scopeGroup = plainRowAccessGroup ?? defaultAccessGroup
        } else {
            scopeGroup = defaultAccessGroup
        }
        guard let scopeGroup else { return false }
        return KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: protectedCanonicalAccessGroup,
            writeGroup: scopeGroup,
            defaultAccessGroup: defaultAccessGroup
        )
    }

    private func protectedDataPlainCleanupScope(_ key: String) throws -> PlainLegacyCleanupScope {
        let scope = try plainDataLegacyProtectedCheckScope(key)
        return PlainLegacyCleanupScope(accessGroup: scope.group, scoped: scope.scoped)
    }

    private func checkProtectedOwnedDataExist(
        _ key: String,
        matchingAccessGroup: String?,
        scopedToAccessGroup: Bool
    ) throws -> Bool {
        let slot = dataAccount(key)
        let canonicalLookup = slotAttributes(
            service: secureDataService,
            account: slot,
            matchingAccessGroup: scopedToAccessGroup ? matchingAccessGroup : nil
        )
        switch classifyOwnedProtectedDataSlot(lookup: canonicalLookup, staged: false) {
        case .owned:
            return true
        case .unknown(let error):
            throw error
        case .absent, .otherItem:
            break
        }
        for stagedAccount in KeychainItemOwner.stagedAccounts(for: slot) {
            let stagedLookup = slotAttributes(
                service: secureDataService,
                account: stagedAccount,
                matchingAccessGroup: scopedToAccessGroup ? matchingAccessGroup : nil
            )
            switch classifyOwnedProtectedDataSlot(lookup: stagedLookup, staged: true) {
            case .owned:
                return true
            case .unknown(let error):
                throw error
            case .absent, .otherItem:
                continue
            }
        }
        return false
    }

    private func plainCredentialLegacyProtectedCheckScope(
        _ server: String
    ) throws -> (group: String?, scoped: Bool) {
        let preliminaryGroup = try anyPlainCredentialRowAccessGroup(forServer: server) ?? Self.resolveDefaultProtectedCredentialAccessGroup()
        if case .username(let name) = try KeychainPendingPlainReplacement.pendingPlainCredentialUsernameSnapshot(
            logicalServer: server,
            accessGroup: preliminaryGroup
        ), let row = try plainCredentialRow(server, name) {
            let group = row.accessGroup ?? Self.resolveDefaultProtectedCredentialAccessGroup()
            return (group, group != nil)
        }
        if let group = try anyPlainCredentialRowAccessGroup(forServer: server) {
            return (group, true)
        }
        if let group = Self.resolveDefaultProtectedCredentialAccessGroup() {
            return (group, true)
        }
        return (nil, false)
    }

    private func anyPlainCredentialRowAccessGroup(forServer server: String) throws -> String? {
        let queries: [[String: Any]] = [
            internetPasswordSearchQuery(server: server, matchLimit: kSecMatchLimitOne, returnAttributes: true),
            internetPasswordUnscopedSearchQuery(server: server, matchLimit: kSecMatchLimitOne, returnAttributes: true)
        ]
        for query in queries {
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
            if let attributes = item as? [String: Any],
               let group = attributes[kSecAttrAccessGroup as String] as? String {
                return group
            }
        }
        return nil
    }

    func deletePlainLegacyFinishingProtectedCredentialWrite(
        _ server: String,
        matchingAccessGroup: String? = nil,
        scopedToAccessGroup: Bool = false,
        legacyRemoved: inout Bool
    ) throws {
        if scopedToAccessGroup {
            let group = matchingAccessGroup ?? Self.resolveDefaultProtectedCredentialAccessGroup()
            if let group {
                try deletePlainCredentialRows(
                    forServer: server,
                    exceptUsername: nil,
                    matchingAccessGroup: group,
                    filterRowsToAccessGroupScope: true,
                    legacyRemoved: &legacyRemoved
                )
                return
            }
        }
        if matchingAccessGroup != nil {
            try deletePlainCredentialRows(
                forServer: server,
                exceptUsername: nil,
                matchingAccessGroup: matchingAccessGroup,
                filterRowsToAccessGroupScope: true,
                legacyRemoved: &legacyRemoved
            )
            return
        }
        try deleteScopedPlainCredentialRowsForMigration(
            forServer: server,
            exceptUsername: nil,
            legacyRemoved: &legacyRemoved
        )
    }

    func deletePlainLegacyFinishingProtectedDataWrite(
        _ key: String,
        matchingAccessGroup: String?,
        scopedToAccessGroup: Bool
    ) throws {
        if scopedToAccessGroup, let group = matchingAccessGroup {
            var unused = false
            try deletePlainDataRows(
                forKey: key,
                matchingAccessGroup: group,
                filterToAccessGroup: true,
                legacyRemoved: &unused
            )
            return
        }
        try deletePlainDataRowForMigrationCleanup(key, matchingAccessGroup: nil)
    }

    private func restorePlainReplacementMarker(
        account: String,
        kind: KeychainPendingPlainReplacement.Kind,
        to snapshot: PlainReplacementMarkerSnapshot,
        accessGroup: String? = nil
    ) throws {
        switch snapshot {
        case .absent:
            try KeychainPendingPlainReplacement.clear(account: account, kind: kind, accessGroup: accessGroup)
        case .uncommittedBeforePlainUpdate:
            try KeychainPendingPlainReplacement.markBeforePlainReplacement(account: account, kind: kind, accessGroup: accessGroup)
        case .committedBeforePlainUpdate:
            try KeychainPendingPlainReplacement.markPlainUpdateCommitted(account: account, kind: kind, accessGroup: accessGroup)
        case .unreadable:
            break
        }
    }

    private func commitPlainReplacementMarkerIfNeeded(
        needsCommit: Bool,
        account: String,
        kind: KeychainPendingPlainReplacement.Kind,
        accessGroup: String? = nil,
        undo: () throws -> Void
    ) throws {
        guard needsCommit else { return }
        do {
            if let plainUpdateCommittedMarkerWriter {
                try plainUpdateCommittedMarkerWriter(account, kind)
            } else {
                try KeychainPendingPlainReplacement.markPlainUpdateCommitted(account: account, kind: kind, accessGroup: accessGroup)
            }
        } catch {
            do {
                try undo()
            } catch let rollbackError {
                throw LegacyItemMigration.RollbackFailed(cleanupError: error, rollbackError: rollbackError)
            }
            throw error
        }
    }

    private func assignPendingPlainCredentialUsernameAfterPlainWrite(
        logicalServer: String,
        username: String,
        usernameMarkerBefore: KeychainPendingPlainReplacement.PendingUsernameMarkerSnapshot,
        undoPlain: @escaping () throws -> Void,
        account: String,
        kind: KeychainPendingPlainReplacement.Kind,
        markerSnapshotOnPlainRollback: PlainReplacementMarkerSnapshot,
        markerAccessGroup: String? = nil
    ) throws -> () throws -> Void {
        do {
            if let pendingPlainCredentialUsernameWriter {
                try pendingPlainCredentialUsernameWriter(logicalServer, username)
            } else {
                try KeychainPendingPlainReplacement.setPendingPlainCredentialUsername(
                    logicalServer: logicalServer,
                    username: username,
                    accessGroup: markerAccessGroup
                )
            }
        } catch {
            do {
                try undoPlain()
                try self.restorePlainReplacementMarker(
                    account: account,
                    kind: kind,
                    to: markerSnapshotOnPlainRollback,
                    accessGroup: markerAccessGroup
                )
                try KeychainPendingPlainReplacement.restorePendingPlainCredentialUsername(
                    logicalServer: logicalServer,
                    snapshot: usernameMarkerBefore,
                    accessGroup: markerAccessGroup
                )
            } catch let rollbackError {
                throw LegacyItemMigration.RollbackFailed(cleanupError: error, rollbackError: rollbackError)
            }
            throw error
        }
        let previousUsernameMarker = usernameMarkerBefore
        return { [self] in
            try undoPlain()
            try self.restorePlainReplacementMarker(
                account: account,
                kind: kind,
                to: markerSnapshotOnPlainRollback,
                accessGroup: markerAccessGroup
            )
            try KeychainPendingPlainReplacement.restorePendingPlainCredentialUsername(
                logicalServer: logicalServer,
                snapshot: previousUsernameMarker,
                accessGroup: markerAccessGroup
            )
        }
    }

    @objc func setData(_ call: CAPPluginCall) {
        guard let key = call.getString("key"), let value = call.getString("value") else {
            call.reject("Missing properties")
            return
        }

        let accessControl = call.getInt("accessControl") ?? 0

        if accessControl > 0 {
            do {
                try storeProtectedDataReplacingExisting(value, key, accessControl)
                call.resolve()
            } catch {
                call.reject(error.localizedDescription)
            }
        } else {
            do {
                try storePlainDataReplacingProtected(value, key)
                call.resolve()
            } catch {
                call.reject(error.localizedDescription)
            }
        }
    }

    @objc func getData(_ call: CAPPluginCall) {
        guard let key = call.getString("key") else {
            call.reject("No key was provided")
            return
        }

        do {
            if try isPlainDataReadBlockedByProtected(key) {
                throw KeychainError.noPassword
            }
            let value = try getDataFromKeychain(key)
            var obj = JSObject()
            obj["value"] = value
            call.resolve(obj)
        } catch {
            call.reject(error.localizedDescription)
        }
    }

    @objc func getSecureData(_ call: CAPPluginCall) {
        guard let key = call.getString("key") else {
            call.reject("No key was provided")
            return
        }

        let context = LAContext()
        if let reason = call.getString("reason") {
            context.localizedReason = reason
        }
        if let fallbackTitle = call.getString("fallbackTitle") {
            context.localizedFallbackTitle = fallbackTitle
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let read = self.readProtectedData(key, context: context)
            let status = read.status
            if status == errSecSuccess, read.value != nil {
                self.removeLegacyDataAfterVerifiedProtectedRead(key, verifiedAccessGroup: read.accessGroup)
            }

            DispatchQueue.main.async {
                if status == errSecUserCanceled {
                    call.reject("User canceled biometric authentication", "16")
                    return
                }
                guard status == errSecSuccess else {
                    if status == errSecItemNotFound {
                        call.reject("No protected data found for key", "21")
                    } else if status == errSecAuthFailed {
                        call.reject("Biometric authentication failed", "10")
                    } else {
                        call.reject("Failed to retrieve data: \(status)", "0")
                    }
                    return
                }

                guard let value = read.value else {
                    call.reject("Unexpected data format")
                    return
                }

                var obj = JSObject()
                obj["value"] = value
                call.resolve(obj)
            }
        }
    }

    /// Reads the protected data of a key. A staged copy holds the newest value when the last write could not move it
    /// to the slot, so it is read first, but only when it carries the staged data tag: the same service and account
    /// can hold a credential or the data of another key, which must never be returned here. If the staged copy is
    /// gone by the time it is read (a write moved it to the slot meanwhile), the slot is read instead. Only
    /// errSecItemNotFound falls back, never a cancelled or failed authentication. afterSelection is a test seam that
    /// runs between choosing the account and reading it.
    func readProtectedData(
        _ key: String,
        context: LAContext,
        afterSelection: (() -> Void)? = nil
    ) -> (status: OSStatus, value: String?, accessGroup: String?) {
        let first = selectAndReadProtectedData(key, context: context, afterSelection: afterSelection)
        // A concurrent rewrite can move the value between the selection and the read (the stage is stored before the slot
        // is removed, and the slot is stored before the stage is removed), so not found selects once more.
        guard first.status == errSecItemNotFound else { return first }
        return selectAndReadProtectedData(key, context: context, afterSelection: nil)
    }

    private func selectAndReadProtectedData(
        _ key: String,
        context: LAContext,
        afterSelection: (() -> Void)?
    ) -> (status: OSStatus, value: String?, accessGroup: String?) {
        var stagedAccountToRead: String?
        for staged in KeychainItemOwner.stagedAccounts(for: dataAccount(key)) {
            let stagedLookup = slotAttributes(service: secureDataService, account: staged)
            if stagedLookup.status == errSecSuccess,
               KeychainItemOwner.isTagged(attributes: stagedLookup.attributes ?? [:], tag: KeychainItemOwner.stagedDataTag) {
                stagedAccountToRead = staged
                break
            }
            if stagedLookup.status != errSecItemNotFound, stagedLookup.status != errSecSuccess {
                return (stagedLookup.status, nil, nil)
            }
        }
        afterSelection?()
        if let staged = stagedAccountToRead {
            let read = readProtectedValue(account: staged, tag: KeychainItemOwner.stagedDataTag, context: context)
            if read.status != errSecItemNotFound { return read }
        }
        // The key's own account can hold a row that is not its data: the staged copy of another key (whose staged
        // account equals this key) or a credential. Ownership is checked from the attributes first, so no prompt is
        // shown for such a row, and again on the returned item. Untagged data of older versions stays readable.
        let canonical = slotAttributes(service: secureDataService, account: dataAccount(key))
        if canonical.status == errSecSuccess,
           let attributes = canonical.attributes,
           !KeychainItemOwner.isCanonicalDataItem(attributes: attributes) {
            return (errSecItemNotFound, nil, nil)
        }
        if canonical.status != errSecSuccess && canonical.status != errSecItemNotFound {
            return (canonical.status, nil, nil)
        }
        return readProtectedValue(account: dataAccount(key), tag: nil, context: context, owned: KeychainItemOwner.isCanonicalDataItem)
    }

    private func readProtectedValue(
        account: String,
        tag: Data?,
        context: LAContext,
        owned: (([String: Any]) -> Bool)? = nil
    ) -> (status: OSStatus, value: String?, accessGroup: String?) {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: secureDataService,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        if let tag = tag {
            query[kSecAttrGeneric as String] = tag
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else { return (status, nil, nil) }
        guard let existingItem = item as? [String: Any] else { return (status, nil, nil) }
        if let owned = owned, !owned(existingItem) { return (errSecItemNotFound, nil, nil) }
        guard let valueData = existingItem[kSecValueData as String] as? Data,
              let value = String(data: valueData, encoding: .utf8)
        else { return (status, nil, nil) }
        return (status, value, existingItem[kSecAttrAccessGroup as String] as? String)
    }

    @objc func deleteData(_ call: CAPPluginCall) {
        guard let key = call.getString("key") else {
            call.reject("No key was provided")
            return
        }

        do {
            let logicalAccount = dataAccount(key)
            let markerGroups = try pendingPlainDataMarkerAccessGroups(forDataKey: key)
            try deleteDataFromKeychain(key)
            try deleteProtectedData(key, includingUntagged: true)
            try clearPendingPlainDataMarkers(logicalAccount, in: markerGroups)
            call.resolve()
        } catch {
            call.reject(error.localizedDescription)
        }
    }

    @objc func isDataSaved(_ call: CAPPluginCall) {
        guard let key = call.getString("key") else {
            call.reject("No key was provided")
            return
        }

        var obj = JSObject()
        obj["isSaved"] = checkDataExist(key) || checkProtectedDataExist(key)
        call.resolve(obj)
    }

    /// Plain data write that replaces any protected copy of the key, through
    /// LegacyItemMigration.writePlainReplacingProtected: if removing the protected copy fails, the exact change is undone
    /// (the previous plain value is put back, or the new one removed when there was none), so a rejected call leaves
    /// storage as it was. deleteProtected is a test seam.
    func storePlainDataReplacingProtected(_ value: String, _ key: String, deleteProtected: (() throws -> Void)? = nil) throws {
        let logicalAccount = self.dataAccount(key)
        let markerScope = try plainDataLegacyProtectedCheckScope(key)
        let markerGroup = markerScope.scoped ? markerScope.group : nil
        let markerBeforeWrite = plainReplacementMarkerSnapshot(
            account: logicalAccount,
            kind: .data,
            accessGroup: markerGroup
        )
        var createdMarker = false
        if self.mayHaveOwnedProtectedData(key) && markerBeforeWrite == .absent {
            try KeychainPendingPlainReplacement.markBeforePlainReplacement(
                account: logicalAccount,
                kind: .data,
                accessGroup: markerGroup
            )
            createdMarker = true
        }
        let needsMarkerCommit = createdMarker || markerBeforeWrite == .uncommittedBeforePlainUpdate
        let markerSnapshotOnPlainRollback: PlainReplacementMarkerSnapshot =
            markerBeforeWrite == .absent && createdMarker ? .absent : markerBeforeWrite
        do {
            try LegacyItemMigration.writePlainReplacingProtected(
                writePlain: {
                    if let previousRow = try self.plainDataRowForUndo(key) {
                        try self.updatePlainDataRow(previousRow, value: value)
                        let snapshot = previousRow
                        let undoPlain = { try self.restorePlainDataRow(snapshot) }
                        try self.commitPlainReplacementMarkerIfNeeded(
                            needsCommit: needsMarkerCommit,
                            account: logicalAccount,
                            kind: .data,
                            accessGroup: markerGroup,
                            undo: undoPlain
                        )
                        return {
                            try undoPlain()
                            try self.restorePlainReplacementMarker(
                                account: logicalAccount,
                                kind: .data,
                                to: markerSnapshotOnPlainRollback,
                                accessGroup: markerGroup
                            )
                        }
                    }
                    try self.storeDataInKeychain(value, key)
                    let undoPlain = {
                        if let added = try self.plainDataRowForUndo(key) {
                            try self.deletePlainDataRow(added)
                        } else {
                            try self.deleteDataFromKeychain(key)
                        }
                    }
                    try self.commitPlainReplacementMarkerIfNeeded(
                        needsCommit: needsMarkerCommit,
                        account: logicalAccount,
                        kind: .data,
                        accessGroup: markerGroup,
                        undo: undoPlain
                    )
                    return {
                        try undoPlain()
                        try self.restorePlainReplacementMarker(
                            account: logicalAccount,
                            kind: .data,
                            to: markerSnapshotOnPlainRollback,
                            accessGroup: markerGroup
                        )
                    }
                },
                deleteProtected: {
                    if let deleteProtected {
                        try deleteProtected()
                    } else {
                        try self.deleteProtectedDataReplacingWithPlainWrite(key)
                    }
                    do {
                        if let plainDataMarkerClearAfterReplacement {
                            try plainDataMarkerClearAfterReplacement(logicalAccount)
                        } else {
                            try self.clearPendingPlainDataMarkerAfterReplacement(logicalAccount, accessGroup: markerGroup)
                        }
                    } catch let partial as LegacyItemMigration.PartialCleanup {
                        throw partial
                    } catch {
                        throw LegacyItemMigration.PartialCleanup(underlying: error)
                    }
                }
            )
        } catch let partial as LegacyItemMigration.PartialCleanup {
            throw partial
        } catch let rollback as LegacyItemMigration.RollbackFailed {
            throw rollback
        } catch {
            if createdMarker {
                try KeychainPendingPlainReplacement.clear(account: logicalAccount, kind: .data, accessGroup: markerGroup)
            }
            throw error
        }
    }

    private func markPendingPlainDataReplacement(_ key: String) throws {
        let scope = try plainDataLegacyProtectedCheckScope(key)
        let markerGroup = scope.scoped ? scope.group : nil
        try KeychainPendingPlainReplacement.mark(account: dataAccount(key), kind: .data, accessGroup: markerGroup)
    }

    private func markPendingPlainCredentialReplacement(_ server: String, accessGroup: String? = nil) throws {
        try KeychainPendingPlainReplacement.mark(account: server, kind: .credentials, accessGroup: accessGroup)
    }

    private func clearPendingPlainDataMarkerAfterReplacement(_ logicalAccount: String, accessGroup: String?) throws {
        guard KeychainPendingPlainReplacement.exists(account: logicalAccount, kind: .data, accessGroup: accessGroup) else { return }
        try KeychainPendingPlainReplacement.clear(account: logicalAccount, kind: .data, accessGroup: accessGroup)
        if KeychainPendingPlainReplacement.exists(account: logicalAccount, kind: .data, accessGroup: accessGroup) {
            throw LegacyItemMigration.PartialCleanup(underlying: KeychainError.unhandledError(status: errSecInternalError))
        }
    }

    private func clearPendingPlainCredentialsMarkerAfterReplacement(_ server: String, accessGroup: String?) throws {
        guard KeychainPendingPlainReplacement.exists(account: server, kind: .credentials, accessGroup: accessGroup) else {
            try KeychainPendingPlainReplacement.clearPendingPlainCredentialUsername(logicalServer: server, accessGroup: accessGroup)
            return
        }
        try KeychainPendingPlainReplacement.clear(account: server, kind: .credentials, accessGroup: accessGroup)
        if KeychainPendingPlainReplacement.exists(account: server, kind: .credentials, accessGroup: accessGroup) {
            throw LegacyItemMigration.PartialCleanup(underlying: KeychainError.unhandledError(status: errSecInternalError))
        }
        try KeychainPendingPlainReplacement.clearPendingPlainCredentialUsername(logicalServer: server, accessGroup: accessGroup)
    }

    private func plainGenericDataRowHasSameIdentity(_ lhs: PlainGenericDataRow, _ rhs: PlainGenericDataRow) -> Bool {
        if let left = lhs.persistentRef, let right = rhs.persistentRef {
            return left == right
        }
        return lhs.service == rhs.service
            && lhs.account == rhs.account
            && lhs.accessGroup == rhs.accessGroup
    }

    private func plainRemovableDataRowInAccessGroup(key: String, matchingAccessGroup: String) throws -> PlainGenericDataRow? {
        let account = dataAccount(key)
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dataService,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecReturnPersistentRef as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unhandledError(status: status)
        }
        guard let items = item as? [[String: Any]] else { return nil }
        for attributes in items {
            let itemGroup = attributes[kSecAttrAccessGroup as String] as? String
            if !KeychainItemOwner.protectedCredentialAccessGroupMatches(
                itemGroup: itemGroup,
                writeGroup: matchingAccessGroup,
                defaultAccessGroup: Self.resolveDefaultProtectedCredentialAccessGroup()
            ) {
                continue
            }
            switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: errSecSuccess, attributes: attributes) {
            case .absent, .kept:
                continue
            case .unknown(let slotStatus):
                throw KeychainError.unhandledError(status: slotStatus)
            case .removable:
                guard let value = try plainGenericDataPassword(account: account, attributes: attributes) else {
                    throw KeychainError.unexpectedPasswordData
                }
                return PlainGenericDataRow(
                    service: dataService,
                    account: account,
                    accessGroup: itemGroup,
                    persistentRef: attributes[kSecValuePersistentRef as String] as? Data,
                    value: value
                )
            }
        }
        return nil
    }

    func plainDataRowForUndo(_ key: String) throws -> PlainGenericDataRow? {
        let account = dataAccount(key)
        let lookup = plainDataSlotAttributesForUndo(account: account)
        switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes) {
        case .absent, .kept:
            return nil
        case .unknown(let slotStatus):
            throw KeychainError.unhandledError(status: slotStatus)
        case .removable:
            guard let attributes = lookup.attributes else {
                throw KeychainError.unhandledError(status: errSecInternalError)
            }
            guard let value = try plainGenericDataPassword(account: account, attributes: attributes) else {
                throw KeychainError.unexpectedPasswordData
            }
            return PlainGenericDataRow(
                service: dataService,
                account: account,
                accessGroup: attributes[kSecAttrAccessGroup as String] as? String,
                persistentRef: attributes[kSecValuePersistentRef as String] as? Data,
                value: value
            )
        }
    }

    private func plainGenericDataPassword(account: String, attributes: [String: Any]) throws -> String? {
        var query = KeychainItemOwner.deletionQuery(service: dataService, account: account, attributes: attributes)
        query[kSecReturnData as String] = true
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unhandledError(status: status)
        }
        let data: Data?
        if let direct = item as? Data {
            data = direct
        } else if let payload = item as? [String: Any] {
            data = payload[kSecValueData as String] as? Data
        } else {
            data = nil
        }
        guard let data, let value = String(data: data, encoding: .utf8) else {
            return nil
        }
        return value
    }

    private func plainDataSlotAttributesForUndo(account: String) -> (status: OSStatus, attributes: [String: Any]?) {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dataService,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true,
            kSecReturnPersistentRef as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        return (status, item as? [String: Any])
    }

    func updatePlainDataRow(_ row: PlainGenericDataRow, value: String) throws {
        guard let valueData = value.data(using: .utf8) else { throw KeychainError.unexpectedPasswordData }
        let status = SecItemUpdate(row.mutationQuery() as CFDictionary, [kSecValueData as String: valueData] as CFDictionary)
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    func restorePlainDataRow(_ row: PlainGenericDataRow) throws {
        try updatePlainDataRow(row, value: row.value)
    }

    func deletePlainDataRow(_ row: PlainGenericDataRow) throws {
        let status = SecItemDelete(row.mutationQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unhandledError(status: status)
        }
    }

    /// The plain data value of a key, read only when the slot holds plain data, so no prompt is shown. nil when there
    /// is none, or when the slot holds a protected credential, which a plain write leaves alone. A failed lookup throws.
    func plainDataValue(_ key: String) throws -> String? {
        let lookup = slotAttributes(service: dataService, account: dataAccount(key))
        switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes) {
        case .absent, .kept:
            return nil
        case .unknown(let status):
            throw KeychainError.unhandledError(status: status)
        case .removable:
            return try getDataFromKeychain(key)
        }
    }

    func storeDataInKeychain(_ value: String, _ key: String) throws {
        guard let valueData = value.data(using: .utf8) else {
            throw KeychainError.unexpectedPasswordData
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dataService,
            kSecAttrAccount as String: dataAccount(key),
            kSecAttrGeneric as String: KeychainItemOwner.dataTag,
            kSecValueData as String: valueData
        ]

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status != errSecDuplicateItem else { throw KeychainError.duplicateItem }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    /// Overwrites the plain data item of a key. Only plain data is overwritten: a slot that holds a protected
    /// credential (tagged, or untagged from an older version) is left unchanged and the write fails with
    /// duplicateItem, as the protected write does, and a failed lookup fails the write.
    func updateDataInKeychain(_ value: String, _ key: String) throws {
        guard let valueData = value.data(using: .utf8) else {
            throw KeychainError.unexpectedPasswordData
        }
        let lookup = slotAttributes(service: dataService, account: dataAccount(key))
        switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes) {
        case .removable:
            break
        case .absent:
            return try storeDataInKeychain(value, key)
        case .kept:
            throw KeychainError.duplicateItem
        case .unknown(let status):
            throw KeychainError.unhandledError(status: status)
        }

        guard let rowAttributes = lookup.attributes else {
            throw KeychainError.unhandledError(status: errSecInternalError)
        }
        var query = KeychainItemOwner.deletionQuery(
            service: dataService,
            account: dataAccount(key),
            attributes: rowAttributes
        )
        query.removeValue(forKey: kSecAttrGeneric as String)

        let attributes: [String: Any] = [
            kSecValueData as String: valueData,
            kSecAttrGeneric as String: KeychainItemOwner.dataTag
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    func getDataFromKeychain(_ key: String) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dataService,
            kSecAttrAccount as String: dataAccount(key),
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status != errSecItemNotFound else { throw KeychainError.noPassword }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }

        guard let existingItem = item as? [String: Any],
              let valueData = existingItem[kSecValueData as String] as? Data,
              let value = String(data: valueData, encoding: .utf8)
        else {
            throw KeychainError.unexpectedPasswordData
        }

        return value
    }

    /// Removes the plain data item of a key, using one attribute lookup to decide (KeychainItemOwner.classifyPlainDataSlot).
    /// Protected credentials stored at that slot are left alone. When the lookup fails, for example on a locked device,
    /// the call throws instead of reporting success, so a protected write or an explicit delete never resolves while a
    /// plain copy may remain. Reads ignore the error.
    func deleteDataFromKeychain(_ key: String) throws {
        try deleteAllPlainDataRows(forKey: key)
    }

    /// Removes the plain data row targeted by a protected or plain migration.
    func deletePlainDataRowForMigrationCleanup(_ key: String, matchingAccessGroup: String?) throws {
        let lookup = slotAttributes(
            service: dataService,
            account: dataAccount(key),
            matchingAccessGroup: matchingAccessGroup
        )
        switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes) {
        case .absent, .kept:
            return
        case .unknown(let status):
            throw KeychainError.unhandledError(status: status)
        case .removable:
            break
        }
        guard let rowAttributes = lookup.attributes else {
            throw KeychainError.unhandledError(status: errSecInternalError)
        }
        let query = KeychainItemOwner.deletionQuery(
            service: dataService,
            account: dataAccount(key),
            attributes: rowAttributes
        )
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unhandledError(status: status)
        }
    }

    private func deleteAllPlainDataRows(forKey key: String) throws {
        try deletePlainDataRows(forKey: key, matchingAccessGroup: nil, filterToAccessGroup: false)
    }

    private func deletePlainDataRows(
        forKey key: String,
        matchingAccessGroup: String?,
        filterToAccessGroup: Bool,
        legacyRemoved: inout Bool
    ) throws {
        let account = dataAccount(key)
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: dataService,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecReturnPersistentRef as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
        guard let items = item as? [[String: Any]] else { return }
        var seenPersistentRefs = Set<Data>()
        for attributes in items {
            if filterToAccessGroup, let matchingAccessGroup {
                let itemGroup = attributes[kSecAttrAccessGroup as String] as? String
                if !KeychainItemOwner.protectedCredentialAccessGroupMatches(
                    itemGroup: itemGroup,
                    writeGroup: matchingAccessGroup,
                    defaultAccessGroup: Self.resolveDefaultProtectedCredentialAccessGroup()
                ) {
                    continue
                }
            }
            if let ref = attributes[kSecValuePersistentRef as String] as? Data {
                if seenPersistentRefs.contains(ref) { continue }
                seenPersistentRefs.insert(ref)
            }
            switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: errSecSuccess, attributes: attributes) {
            case .absent, .kept:
                continue
            case .unknown(let slotStatus):
                throw KeychainError.unhandledError(status: slotStatus)
            case .removable:
                let row = PlainGenericDataRow(
                    service: dataService,
                    account: account,
                    accessGroup: attributes[kSecAttrAccessGroup as String] as? String,
                    persistentRef: attributes[kSecValuePersistentRef as String] as? Data,
                    value: ""
                )
                try deletePlainDataRow(row)
                legacyRemoved = true
            }
        }
    }

    private func deletePlainDataRows(
        forKey key: String,
        matchingAccessGroup: String?,
        filterToAccessGroup: Bool
    ) throws {
        var unused = false
        try deletePlainDataRows(
            forKey: key,
            matchingAccessGroup: matchingAccessGroup,
            filterToAccessGroup: filterToAccessGroup,
            legacyRemoved: &unused
        )
    }

    /// Looks up the attributes of an item without reading its value, so no prompt is shown.
    func slotAttributes(
        service: String,
        account: String,
        matchingAccessGroup: String? = nil
    ) -> (status: OSStatus, attributes: [String: Any]?) {
        let context = LAContext()
        context.interactionNotAllowed = true
        if let matchingAccessGroup {
            let defaultAccessGroup = Self.resolveDefaultProtectedCredentialAccessGroup()
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecMatchLimit as String: kSecMatchLimitAll,
                kSecReturnAttributes as String: true,
                kSecUseAuthenticationContext as String: context
            ]
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound {
                return (status, nil)
            }
            guard status == errSecSuccess else {
                return (status, nil)
            }
            guard let items = item as? [[String: Any]] else {
                return (errSecInternalError, nil)
            }
            for attributes in items {
                let itemGroup = attributes[kSecAttrAccessGroup as String] as? String
                if KeychainItemOwner.protectedCredentialAccessGroupMatches(
                    itemGroup: itemGroup,
                    writeGroup: matchingAccessGroup,
                    defaultAccessGroup: defaultAccessGroup
                ) {
                    return (errSecSuccess, attributes)
                }
            }
            return (errSecItemNotFound, nil)
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        return (status, item as? [String: Any])
    }

    /// Adds the protected data item of a key, or its staged copy (staged account, staged data tag).
    func storeProtectedData(
        _ value: String,
        _ key: String,
        _ accessControl: Int,
        staged: Bool = false,
        accessGroup: String? = nil
    ) throws {
        guard let valueData = value.data(using: .utf8) else {
            throw KeychainError.unexpectedPasswordData
        }

        let flags: SecAccessControlCreateFlags = accessControl == 1 ? .biometryCurrentSet : .biometryAny
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags,
            nil
        ) else {
            throw KeychainError.unhandledError(status: errSecParam)
        }

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: secureDataService,
            kSecAttrAccount as String: staged ? KeychainItemOwner.stagedAccount(dataAccount(key)) : dataAccount(key),
            kSecAttrGeneric as String: staged ? KeychainItemOwner.stagedDataTag : KeychainItemOwner.dataTag,
            kSecValueData as String: valueData,
            kSecAttrAccessControl as String: access
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status != errSecDuplicateItem else { throw KeychainError.duplicateItem }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    /// Writes protected data and removes the plain copy through LegacyItemMigration.replaceLegacy: the new value is
    /// stored before anything is removed, and the call only succeeds once the plain copy is gone. An explicit write
    /// replaces data items of any age at this slot, but never credentials stored under it: then the write fails with
    /// duplicateItem and nothing is removed.
    // swiftlint:disable:next function_body_length
    func storeProtectedDataReplacingExisting(
        _ value: String,
        _ key: String,
        _ accessControl: Int,
        deleteLegacy: ((inout Bool) throws -> Void)? = nil
    ) throws {
        let slot = dataAccount(key)
        let staged = KeychainItemOwner.stagedAccount(slot)
        let plainWriteGroup = try plainDataRowForUndo(key)?.accessGroup
        let defaultAccessGroup = Self.resolveDefaultProtectedCredentialAccessGroup()
        let protectedWriteAccessGroup = plainWriteGroup ?? defaultAccessGroup
        let scopePlainCleanup = protectedWriteAccessGroup != nil
        let scopedLookupGroup = scopePlainCleanup ? protectedWriteAccessGroup : nil
        try LegacyItemMigration.replaceLegacy(
            addProtected: {
                do {
                    try self.storeProtectedData(
                        value,
                        key,
                        accessControl,
                        accessGroup: protectedWriteAccessGroup
                    )
                    return .added
                } catch KeychainError.duplicateItem {
                    let lookup = self.slotAttributes(
                        service: self.secureDataService,
                        account: slot,
                        matchingAccessGroup: scopedLookupGroup
                    )
                    switch KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes) {
                    case .removable:
                        // Reads prefer a staged copy of this key, so the item at the slot is shadowed by it and may be
                        // replaced without staging again. The staged copy keeps the last stored value readable until the
                        // new item is stored (a failed add leaves it in place) and is retired as a superseded item.
                        if try self.stagedProtectedDataExists(
                            key,
                            matchingAccessGroup: protectedWriteAccessGroup,
                            scopedToAccessGroup: scopePlainCleanup
                        ) {
                            _ = try self.deleteProtectedDataItem(
                                account: slot,
                                matchingAccessGroup: scopedLookupGroup
                            )
                            try self.storeProtectedData(
                                value,
                                key,
                                accessControl,
                                accessGroup: protectedWriteAccessGroup
                            )
                            return .added
                        }
                        return .slotOccupied
                    case .unknown(let status):
                        throw KeychainError.unhandledError(status: status)
                    case .absent, .kept:
                        throw KeychainError.duplicateItem
                    }
                }
            },
            removeAddedProtected: {
                _ = try self.deleteProtectedDataItem(account: slot, matchingAccessGroup: scopedLookupGroup)
            },
            deleteLegacy: { removed in
                if let deleteLegacy {
                    try deleteLegacy(&removed)
                } else {
                    try self.deletePlainLegacyFinishingProtectedDataWrite(
                        key,
                        matchingAccessGroup: protectedWriteAccessGroup,
                        scopedToAccessGroup: scopePlainCleanup
                    )
                    removed = true
                }
            },
            supersededProtected: { stagedInUse in
                // A staged copy left by an earlier write is superseded by the new value at the slot. Only a row with
                // the staged data tag is one: a credential or the data of another key at that account is left alone.
                guard !stagedInUse else { return [] }
                var superseded: [String] = []
                for stagedAccount in KeychainItemOwner.stagedAccounts(for: slot) {
                    let lookup = self.slotAttributes(
                        service: self.secureDataService,
                        account: stagedAccount,
                        matchingAccessGroup: scopedLookupGroup
                    )
                    switch KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes, staged: true) {
                    case .removable:
                        superseded.append(stagedAccount)
                    case .absent, .kept:
                        break
                    case .unknown(let status):
                        throw KeychainError.unhandledError(status: status)
                    }
                }
                return superseded
            },
            deleteSuperseded: { account in
                try self.deleteProtectedDataItem(
                    account: account,
                    staged: true,
                    matchingAccessGroup: scopedLookupGroup
                )
            },
            addStaged: {
                // Any row at the staged account (another key's data, a credential) is kept: the add fails with
                // duplicateItem before anything is removed. An own staged copy never gets here, the slot is replaced
                // directly in that case.
                try self.storeProtectedData(
                    value,
                    key,
                    accessControl,
                    staged: true,
                    accessGroup: protectedWriteAccessGroup
                )
            },
            removeStaged: { _ in
                _ = try self.deleteProtectedDataItem(
                    account: staged,
                    staged: true,
                    failIfKept: false,
                    matchingAccessGroup: scopedLookupGroup
                )
            },
            deleteOccupiedSlot: {
                try self.deleteProtectedDataItem(account: slot, matchingAccessGroup: scopedLookupGroup)
            },
            addToSlot: {
                try self.storeProtectedData(
                    value,
                    key,
                    accessControl,
                    accessGroup: protectedWriteAccessGroup
                )
            }
        )
        let logicalAccount = dataAccount(key)
        try clearPendingPlainDataMarkersAfterProtectedWrite(
            logicalAccount: logicalAccount,
            protectedWriteAccessGroup: protectedWriteAccessGroup,
            plainWriteAccessGroup: plainWriteGroup,
            defaultAccessGroup: defaultAccessGroup
        )
    }

    /// Removes the protected data item at one account of the secure data service (KeychainItemOwner
    /// .classifyProtectedDataSlot; staged selects the rules of a staged account). An item that is not this key's data
    /// is kept, or the call throws duplicateItem when failIfKept is set. A failed lookup throws.
    @discardableResult
    func deleteProtectedDataItem(
        account: String,
        staged: Bool = false,
        failIfKept: Bool = true,
        matchingAccessGroup: String? = nil
    ) throws -> Bool {
        let lookup = slotAttributes(
            service: secureDataService,
            account: account,
            matchingAccessGroup: matchingAccessGroup
        )
        switch KeychainItemOwner.classifyProtectedDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes, staged: staged) {
        case .absent:
            return false
        case .kept:
            if failIfKept { throw KeychainError.duplicateItem }
            return false
        case .unknown(let status):
            throw KeychainError.unhandledError(status: status)
        case .removable:
            break
        }
        guard let rowAttributes = lookup.attributes else {
            throw KeychainError.unhandledError(status: errSecInternalError)
        }
        let query = KeychainItemOwner.deletionQuery(
            service: secureDataService,
            account: account,
            attributes: rowAttributes
        )
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unhandledError(status: status)
        }
        return status == errSecSuccess
    }

    /// The access group whose plain copy may be removed after a verified protected read: the cleanup scope must be one
    /// access group and the protected row that was read must belong to it. Otherwise nil, and nothing is removed.
    static func verifiedCleanupGroup(_ scope: PlainLegacyCleanupScope, verifiedAccessGroup: String?) -> String? {
        guard scope.scoped, let group = scope.accessGroup else { return nil }
        let matches = KeychainItemOwner.protectedCredentialAccessGroupMatches(
            itemGroup: verifiedAccessGroup,
            writeGroup: group,
            defaultAccessGroup: resolveDefaultProtectedCredentialAccessGroup()
        )
        return matches ? group : nil
    }

    /// True when a protected data copy exists, so the plain read must fail. Read-only, see
    /// isPlainCredentialsReadBlockedByProtected.
    func isPlainDataReadBlockedByProtected(_ key: String) throws -> Bool {
        switch try plainDataLegacyReadOutcome(key) {
        case .allowPlainRead:
            return false
        case .rejectPlainReadDeleteLegacyIfPresent, .rejectPlainReadWithoutDeletingPlain:
            return true
        case .rejectPlainReadKeepLegacy(let error):
            throw error
        }
    }

    /// Called after getSecureData returned the protected value, which proves that the protected copy in
    /// verifiedAccessGroup is readable. Only the plain copy of that same access group is removed, see
    /// removeLegacyCredentialsAfterVerifiedProtectedRead. A failed cleanup is logged and retried on the next verified read.
    func removeLegacyDataAfterVerifiedProtectedRead(_ key: String, verifiedAccessGroup: String?) {
        do {
            guard case .rejectPlainReadDeleteLegacyIfPresent(let scope) = try plainDataLegacyReadOutcome(key),
                  Self.verifiedCleanupGroup(scope, verifiedAccessGroup: verifiedAccessGroup) != nil else {
                return
            }
            try deletePlainDataRowsScopedForProtectedRead(key, scope: scope)
        } catch {
            CAPLog.print("NativeBiometric: plain data cleanup after protected read failed: \(error.localizedDescription)")
        }
    }

    /// When a protected copy exists, removes the plain copy. Returns true if the plain read must fail.
    /// Only call this after the protected copy was read successfully.
    func removeLegacyDataIfProtected(_ key: String) throws -> Bool {
        switch try plainDataLegacyReadOutcome(key) {
        case .allowPlainRead:
            return false
        case .rejectPlainReadDeleteLegacyIfPresent(let scope):
            try? deletePlainDataRowsScopedForProtectedRead(key, scope: scope)
            return true
        case .rejectPlainReadWithoutDeletingPlain:
            return true
        case .rejectPlainReadKeepLegacy(let error):
            throw error
        }
    }

    private func deletePlainDataRowsScopedForProtectedRead(_ key: String, scope: PlainLegacyCleanupScope) throws {
        guard scope.scoped, let group = scope.accessGroup else { return }
        switch try plainDataLegacyReadOutcome(key) {
        case .rejectPlainReadDeleteLegacyIfPresent(let current):
            guard current.scoped, current.accessGroup == group else { return }
        default:
            return
        }
        guard let stalePlainSnapshot = try plainRemovableDataRowInAccessGroup(key: key, matchingAccessGroup: group) else {
            return
        }
        try testBeforeScopedPlainDataLegacyDeleteHook?()
        switch try plainDataLegacyReadOutcome(key) {
        case .rejectPlainReadDeleteLegacyIfPresent(let current):
            guard current.scoped, current.accessGroup == group else { return }
        default:
            return
        }
        guard try checkProtectedOwnedDataExist(key, matchingAccessGroup: group, scopedToAccessGroup: true) else { return }
        let logicalAccount = dataAccount(key)
        switch KeychainPendingPlainReplacement.markerPhase(account: logicalAccount, kind: .data, accessGroup: group) {
        case .absent:
            break
        case .committed, .uncommitted, .unreadable:
            return
        }
        guard let currentPlainRow = try plainRemovableDataRowInAccessGroup(key: key, matchingAccessGroup: group),
              plainGenericDataRowHasSameIdentity(stalePlainSnapshot, currentPlainRow),
              stalePlainSnapshot.value == currentPlainRow.value else {
            return
        }
        try deletePlainDataRow(stalePlainSnapshot)
    }

    /// True when only a staged protected copy remains at the canonical account and the plain row is stale.
    private func stagedProtectedDataWithoutCanonicalData(
        _ key: String,
        matchingAccessGroup: String?,
        scopedToAccessGroup: Bool
    ) throws -> Bool {
        guard try stagedProtectedDataExists(key, matchingAccessGroup: matchingAccessGroup, scopedToAccessGroup: scopedToAccessGroup)
        else { return false }
        let slot = dataAccount(key)
        let canonical = slotAttributes(
            service: secureDataService,
            account: slot,
            matchingAccessGroup: scopedToAccessGroup ? matchingAccessGroup : nil
        )
        if canonical.status == errSecSuccess,
           let attributes = canonical.attributes,
           KeychainItemOwner.isCanonicalDataItem(attributes: attributes) {
            return false
        }
        if canonical.status != errSecSuccess && canonical.status != errSecItemNotFound {
            throw KeychainError.unhandledError(status: canonical.status)
        }
        return true
    }

    private func stagedProtectedDataExists(
        _ key: String,
        matchingAccessGroup: String?,
        scopedToAccessGroup: Bool
    ) throws -> Bool {
        for account in KeychainItemOwner.stagedAccounts(for: dataAccount(key)) {
            let lookup = slotAttributes(
                service: secureDataService,
                account: account,
                matchingAccessGroup: scopedToAccessGroup ? matchingAccessGroup : nil
            )
            switch KeychainItemOwner.classifyProtectedDataSlot(
                lookupStatus: lookup.status,
                attributes: lookup.attributes,
                staged: true
            ) {
            case .removable:
                return true
            case .absent, .kept:
                continue
            case .unknown(let status):
                throw KeychainError.unhandledError(status: status)
            }
        }
        return false
    }

    /// Removes data-tagged protected copies for a plain write. Untagged legacy data without credential eligibility is
    /// removed. Ambiguous untagged protected items (passcode accessibility, no owner tag) are kept.
    private func deleteProtectedDataReplacingWithPlainWrite(_ key: String) throws {
        let plainWriteGroup = try plainDataRowForUndo(key)?.accessGroup
            ?? Self.resolveDefaultProtectedCredentialAccessGroup()
        let scopeProtectedCleanup = plainWriteGroup != nil
        var removed = false
        do {
            removed = try deleteTaggedProtectedDataItem(
                account: dataAccount(key),
                tag: KeychainItemOwner.dataTag,
                matchingAccessGroup: plainWriteGroup,
                scopedToAccessGroup: scopeProtectedCleanup
            )
            let slot = dataAccount(key)
            let lookup = slotAttributes(
                service: secureDataService,
                account: slot,
                matchingAccessGroup: scopeProtectedCleanup ? plainWriteGroup : nil
            )
            switch lookup.status {
            case errSecSuccess:
                guard let attributes = lookup.attributes else {
                    throw KeychainError.unhandledError(status: errSecInternalError)
                }
                if scopeProtectedCleanup,
                   !KeychainItemOwner.protectedCredentialAccessGroupMatches(
                    itemGroup: attributes[kSecAttrAccessGroup as String] as? String,
                    writeGroup: plainWriteGroup,
                    defaultAccessGroup: Self.resolveDefaultProtectedCredentialAccessGroup()
                   ) {
                    break
                }
                if !KeychainItemOwner.isOwnerTagged(attributes: attributes),
                   !KeychainItemOwner.isEligibleCredentialItem(attributes: attributes) {
                    let query = KeychainItemOwner.deletionQuery(
                        service: secureDataService,
                        account: slot,
                        attributes: attributes
                    )
                    let deleteStatus = SecItemDelete(query as CFDictionary)
                    guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
                        throw KeychainError.unhandledError(status: deleteStatus)
                    }
                    removed = removed || deleteStatus == errSecSuccess
                }
            case errSecItemNotFound:
                break
            default:
                throw KeychainError.unhandledError(status: lookup.status)
            }
            for stagedAccount in KeychainItemOwner.stagedAccounts(for: dataAccount(key)) {
                let stagedRemoved = try deleteTaggedProtectedDataItem(
                    account: stagedAccount,
                    tag: KeychainItemOwner.stagedDataTag,
                    matchingAccessGroup: plainWriteGroup,
                    scopedToAccessGroup: scopeProtectedCleanup
                )
                removed = removed || stagedRemoved
            }
        } catch {
            throw removed ? LegacyItemMigration.PartialCleanup(underlying: error) : error
        }
    }

    /// Removes the protected data item of a key, and its staged copy. Only items positively written as data are
    /// removed, because the same service and account can hold protected credentials of a server named like the data
    /// service. Protected data from older versions has no tag, so only an explicit delete or overwrite
    /// (includingUntagged) removes it, and never when it is tagged as credentials. An explicit delete whose lookup
    /// fails throws instead of reporting success. The staged copy only ever carries the staged data tag, so only a row
    /// with that tag is removed at the staged account.
    func deleteProtectedData(_ key: String, includingUntagged: Bool = false) throws {
        var removed = false
        do {
            if includingUntagged {
                removed = try deleteProtectedDataItem(account: dataAccount(key), failIfKept: false)
            } else {
                removed = try deleteTaggedProtectedDataItem(account: dataAccount(key), tag: KeychainItemOwner.dataTag)
            }
            for stagedAccount in KeychainItemOwner.stagedAccounts(for: dataAccount(key)) {
                let stagedRemoved = try deleteTaggedProtectedDataItem(account: stagedAccount, tag: KeychainItemOwner.stagedDataTag)
                removed = removed || stagedRemoved
            }
        } catch {
            // The first item is gone and cannot be restored, so the caller must not report a clean rollback.
            throw removed ? LegacyItemMigration.PartialCleanup(underlying: error) : error
        }
    }

    private func deleteTaggedProtectedDataItem(
        account: String,
        tag: Data,
        matchingAccessGroup: String? = nil,
        scopedToAccessGroup: Bool = false
    ) throws -> Bool {
        var query = KeychainItemOwner.query(service: secureDataService, account: account, tag: tag)
        if scopedToAccessGroup, let matchingAccessGroup {
            query[kSecAttrAccessGroup as String] = matchingAccessGroup
        }
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unhandledError(status: status)
        }
        return status == errSecSuccess
    }

    func checkDataExist(_ key: String) -> Bool {
        let lookup = slotAttributes(service: dataService, account: dataAccount(key))
        switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: lookup.status, attributes: lookup.attributes) {
        case .removable:
            return true
        case .absent, .kept:
            return false
        case .unknown(let status):
            return KeychainExistenceCheck.indicatesItemExists(status: status)
        }
    }

    /// True when protected data of this key exists: its own account holds data of this key (data tagged, or untagged data
    /// of older versions; the staged copy of another key and credentials do not count, as for the read), or a staged copy
    /// of this key exists. A lookup that needs user interaction counts as existing.
    func checkProtectedDataExist(_ key: String) -> Bool {
        let canonical = slotAttributes(service: secureDataService, account: dataAccount(key))
        let canonicalExists: Bool
        if canonical.status == errSecSuccess, let attributes = canonical.attributes {
            canonicalExists = KeychainItemOwner.isCanonicalDataItem(attributes: attributes)
        } else {
            canonicalExists = KeychainExistenceCheck.indicatesItemExists(status: canonical.status)
        }
        return canonicalExists || stagedProtectedDataExists(key)
    }

    /// A staged copy of the key's data, known by its staged data tag.
    private func stagedProtectedDataExists(_ key: String) -> Bool {
        for account in KeychainItemOwner.stagedAccounts(for: dataAccount(key)) {
            if KeychainExistenceCheck.protectedItemExists(
                service: secureDataService,
                account: account,
                generic: KeychainItemOwner.stagedDataTag,
                returnAttributes: true
            ) {
                return true
            }
        }
        return false
    }

    /// True only for protected data positively written as data. Credentials stored under the same service and
    /// account, and protected data from older versions, do not count, so cleanup never acts on them.
    func checkOwnedProtectedDataExist(_ key: String) -> Bool {
        return KeychainExistenceCheck.protectedItemExists(
            service: secureDataService,
            account: dataAccount(key),
            generic: KeychainItemOwner.dataTag,
            returnAttributes: true
        ) || stagedProtectedDataExists(key)
    }

    /// True when a protected data slot may still exist for this key (any lookup result except a conclusive not-found).
    func mayHaveOwnedProtectedData(_ key: String) -> Bool {
        let slot = dataAccount(key)
        let canonical = slotAttributes(service: secureDataService, account: slot)
        if canonical.status != errSecItemNotFound {
            return true
        }
        for stagedAccount in KeychainItemOwner.stagedAccounts(for: slot) {
            let staged = slotAttributes(service: secureDataService, account: stagedAccount)
            if staged.status != errSecItemNotFound {
                return true
            }
        }
        return false
    }

    /// True when a protected credential slot may still exist for this server (any lookup result except not-found).
    func mayHaveProtectedCredentials(_ server: String) throws -> Bool {
        if isReservedKeychainService(server) {
            let accounts = try protectedCredentialAccounts(server, includeAmbiguous: true)
            return !accounts.isEmpty
        }
        let lookup = preferredProtectedCredentialAccount(server)
        return lookup.status != errSecItemNotFound
    }

    /// Removes other plain credential rows for one server after protected cleanup finishes, keeping one username.
    func deletePlainCredentialRows(forServer server: String, exceptUsername: String? = nil) throws {
        try deleteAllPlainCredentialRows(forServer: server, exceptUsername: exceptUsername)
    }

    @objc func isCredentialsSaved(_ call: CAPPluginCall) {
        guard let server = call.getString("server") else {
            call.reject("No server name was provided")
            return
        }

        var obj = JSObject()
        if checkCredentialsExist(server) {
            obj["isSaved"] = true
            call.resolve(obj)
            return
        }
        do {
            obj["isSaved"] = try checkProtectedCredentialsExist(server, includeAmbiguous: true)
            call.resolve(obj)
        } catch {
            call.reject("Failed to check whether credentials are saved", nil, error)
        }
    }

    func checkCredentialsExist(_ server: String) -> Bool {
        let query: [String: Any] = [kSecClass as String: kSecClassInternetPassword,
                                    kSecAttrServer as String: server,
                                    kSecMatchLimit as String: kSecMatchLimitOne]

        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }

    func checkProtectedCredentialsExist(
        _ server: String,
        includeAmbiguous: Bool = false,
        matchingAccessGroup: String? = nil,
        scopedToAccessGroup: Bool = false
    ) throws -> Bool {
        return try !protectedCredentialAccounts(
            server,
            includeAmbiguous: includeAmbiguous,
            matchingAccessGroup: matchingAccessGroup,
            scopedToAccessGroup: scopedToAccessGroup
        ).isEmpty
    }

    /// Accounts of the protected credential items stored under a service. Under a data service name that is the items
    /// tagged as credentials, plus the untagged protected items of older versions when includeAmbiguous is set. Those
    /// can be credentials or data, so implicit cleanup never includes them. Data tagged items are never included.
    func protectedCredentialAccounts(
        _ service: String,
        includeAmbiguous: Bool = false,
        matchingAccessGroup accessGroup: String? = nil,
        scopedToAccessGroup: Bool = false
    ) throws -> [String] {
        try protectedCredentialItems(
            service,
            includeAmbiguous: includeAmbiguous,
            matchingAccessGroup: accessGroup,
            scopedToAccessGroup: scopedToAccessGroup
        )
        .compactMap { $0[kSecAttrAccount as String] as? String }
    }

    func protectedCredentialItems(
        _ service: String,
        includeAmbiguous: Bool = false,
        matchingAccessGroup accessGroup: String? = nil,
        scopedToAccessGroup: Bool = false
    ) throws -> [[String: Any]] {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        let includeLegacyCredentials = includeAmbiguous || service == KeychainPendingPlainReplacement.service
        var items = try KeychainItemOwner.protectedCredentialItems(
            lookupStatus: status,
            items: result as? [[String: Any]],
            reserved: isReservedKeychainService(service),
            includeAmbiguous: includeLegacyCredentials
        )
        if scopedToAccessGroup {
            items = items.filter { item in
                accessGroupMatchesProtectedCredentialScope(
                    itemGroup: item[kSecAttrAccessGroup as String] as? String,
                    writeGroup: accessGroup
                )
            }
        }
        return items
    }

    private func protectedCredentialItemAttributes(
        service: String,
        account: String,
        includeAmbiguous: Bool = true,
        matchingAccessGroup accessGroup: String? = nil,
        scopedToAccessGroup: Bool = false
    ) throws -> [String: Any] {
        if let item = try protectedCredentialItems(
            service,
            includeAmbiguous: includeAmbiguous,
            matchingAccessGroup: accessGroup,
            scopedToAccessGroup: scopedToAccessGroup
        ).first(where: {
            ($0[kSecAttrAccount as String] as? String) == account
        }) {
            return item
        }
        return [kSecAttrAccount as String: account]
    }

    /// The account a protected credential read should use (KeychainItemOwner.preferredCredentialAccount), from an
    /// attribute lookup that shows no prompt. Returns the lookup status, errSecItemNotFound when nothing qualifies.
    func preferredProtectedCredentialAccount(_ service: String) -> (status: OSStatus, account: String?, accessGroup: String?) {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecUseAuthenticationContext as String: context
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return (status, nil, nil) }
        let items = result as? [[String: Any]] ?? []
        guard let selection = KeychainItemOwner.preferredCredentialSelection(
            items: items,
            reserved: isReservedKeychainService(service)
        ) else { return (errSecItemNotFound, nil, nil) }
        return (errSecSuccess, selection.account, selection.accessGroup)
    }

    /// Adds a protected credential item. A staged copy carries the staged credentials tag under any service; a regular
    /// item is tagged as credentials under a data service name.
    func storeProtectedCredentials(
        _ credentials: Credentials,
        _ server: String,
        _ accessControl: Int,
        staged: Bool = false,
        accessGroup: String? = nil
    ) throws {
        guard let passwordData = credentials.password.data(using: .utf8) else {
            throw KeychainError.unexpectedPasswordData
        }

        let flags: SecAccessControlCreateFlags = accessControl == 1 ? .biometryCurrentSet : .biometryAny
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags,
            nil
        ) else {
            throw KeychainError.unhandledError(status: errSecParam)
        }

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: server,
            kSecAttrAccount as String: credentials.username,
            kSecValueData as String: passwordData,
            kSecAttrAccessControl as String: access
        ]
        if staged {
            query[kSecAttrGeneric as String] = KeychainItemOwner.stagedCredentialsTag
        } else if isReservedKeychainService(server) {
            query[kSecAttrGeneric as String] = KeychainItemOwner.credentialsTag
        }
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status != errSecDuplicateItem else { throw KeychainError.duplicateItem }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    /// Writes protected credentials so that they are the only protected credentials of the server in the write access
    /// group, and removes the plain copy, through LegacyItemMigration.replaceLegacy. Rollback is attempted before any
    /// irreversible removal; once a superseded protected item or occupied slot is retired, a later failure (such as
    /// deleting the plain row) leaves the new protected credential in place and reports partial cleanup. When an item
    /// already sits at this exact server and account, it is replaced, unless it is tagged as data: then the write
    /// fails with duplicateItem and nothing is removed. deleteOtherAccount is a test seam for removing one superseded
    /// account.
    // swiftlint:disable:next function_body_length
    func storeProtectedCredentialsReplacingExisting(
        _ credentials: Credentials,
        _ server: String,
        _ accessControl: Int,
        deleteLegacy: ((inout Bool) throws -> Void)? = nil,
        deleteOtherAccount: ((String) throws -> Bool)? = nil
    ) throws {
        ownedStagedCredentialRecoveredInPlace = false
        ownedStagedCredentialRollbackSnapshot = nil
        ownedStagedCredentialStagedWasMutated = false
        ownedStagedCredentialPendingWriteAccount = nil
        let staged = Credentials(username: KeychainItemOwner.stagedAccount(credentials.username), password: credentials.password)
        let plainWriteGroup = try? plainCredentialRowForWrite(server, credentials.username)?.accessGroup
        let defaultAccessGroup = Self.resolveDefaultProtectedCredentialAccessGroup()
        let intendedWriteGroup = plainWriteGroup ?? defaultAccessGroup
        let scopeWritesToGroup = intendedWriteGroup != nil
        let canonicalSlot = Self.slotLookupScopedToProtectedWriteGroup(
            slotAttributes(service: server, account: credentials.username, matchingAccessGroup: intendedWriteGroup),
            writeGroup: intendedWriteGroup,
            defaultAccessGroup: defaultAccessGroup
        )
        let stagedSlot = Self.slotLookupScopedToProtectedWriteGroup(
            slotAttributes(service: server, account: staged.username, matchingAccessGroup: intendedWriteGroup),
            writeGroup: intendedWriteGroup,
            defaultAccessGroup: defaultAccessGroup
        )
        let protectedWriteAccessGroup = Self.resolveProtectedCredentialWriteAccessGroup(
            plainCredentialAccessGroup: plainWriteGroup,
            intendedWriteGroup: intendedWriteGroup,
            canonicalSlot: canonicalSlot,
            stagedSlot: stagedSlot,
            defaultAccessGroup: defaultAccessGroup
        )
        let scopeSuperseded = scopeWritesToGroup || protectedWriteAccessGroup != nil
        let removeOtherAccount = deleteOtherAccount ?? { account in
            let attributes = try self.protectedCredentialItemAttributes(
                service: server,
                account: account,
                matchingAccessGroup: protectedWriteAccessGroup,
                scopedToAccessGroup: scopeSuperseded
            )
            return try self.deleteProtectedCredentialItem(service: server, account: account, attributes: attributes)
        }
        try LegacyItemMigration.replaceLegacy(
            addProtected: {
                do {
                    try self.storeProtectedCredentials(
                        credentials,
                        server,
                        accessControl,
                        accessGroup: protectedWriteAccessGroup
                    )
                    return .added
                } catch KeychainError.duplicateItem {
                    let slot = Self.slotLookupScopedToProtectedWriteGroup(
                        self.slotAttributes(
                            service: server,
                            account: credentials.username,
                            matchingAccessGroup: intendedWriteGroup
                        ),
                        writeGroup: intendedWriteGroup,
                        defaultAccessGroup: defaultAccessGroup
                    )
                    if self.isReservedKeychainService(server) && server == self.secureDataService {
                        switch KeychainItemOwner.classifyCredentialReplacementAtProtectedDataSlot(
                            lookupStatus: slot.status,
                            attributes: slot.attributes
                        ) {
                        case .kept:
                            throw KeychainError.duplicateItem
                        case .unknown(let status):
                            throw KeychainError.unhandledError(status: status)
                        case .absent, .removable:
                            break
                        }
                    } else if self.isReservedKeychainService(server) && server == self.dataService {
                        switch KeychainItemOwner.classifyPlainDataSlot(lookupStatus: slot.status, attributes: slot.attributes) {
                        case .removable:
                            throw KeychainError.duplicateItem
                        case .unknown(let status):
                            throw KeychainError.unhandledError(status: status)
                        case .kept, .absent:
                            break
                        }
                    } else if slot.status == errSecSuccess, let attributes = slot.attributes {
                        if KeychainPendingPlainReplacement.isMarkerItem(attributes: attributes)
                            || KeychainItemOwner.isTagged(attributes: attributes, tag: KeychainItemOwner.dataTag)
                            || KeychainItemOwner.isTagged(attributes: attributes, tag: KeychainItemOwner.stagedDataTag) {
                            throw KeychainError.duplicateItem
                        }
                    } else if slot.status != errSecSuccess && slot.status != errSecItemNotFound {
                        throw KeychainError.unhandledError(status: slot.status)
                    }
                    return .slotOccupied
                }
            },
            removeAddedProtected: {
                let attributes = try self.protectedCredentialItemAttributes(
                    service: server,
                    account: credentials.username,
                    matchingAccessGroup: protectedWriteAccessGroup,
                    scopedToAccessGroup: scopeSuperseded
                )
                _ = try self.deleteProtectedCredentialItem(service: server, account: credentials.username, attributes: attributes)
            },
            deleteLegacy: { removed in
                if let deleteLegacy {
                    try deleteLegacy(&removed)
                } else {
                    try self.deletePlainLegacyFinishingProtectedCredentialWrite(
                        server,
                        matchingAccessGroup: protectedWriteAccessGroup,
                        scopedToAccessGroup: scopeSuperseded,
                        legacyRemoved: &removed
                    )
                }
            },
            supersededProtected: { stagedInUse in
                try self.protectedCredentialAccounts(
                    server,
                    matchingAccessGroup: protectedWriteAccessGroup,
                    scopedToAccessGroup: scopeSuperseded
                ).filter { account in
                    account != credentials.username
                        && !(stagedInUse
                            && (account == staged.username || account == self.ownedStagedCredentialPendingWriteAccount))
                }
            },
            deleteSuperseded: removeOtherAccount,
            addStaged: {
                self.ownedStagedCredentialRecoveredInPlace = try self.storeOrRecoverOwnedStagedProtectedCredentials(
                    staged,
                    server: server,
                    accessControl: accessControl,
                    accessGroup: protectedWriteAccessGroup,
                    intendedWriteGroup: intendedWriteGroup,
                    defaultAccessGroup: defaultAccessGroup
                )
            },
            removeStaged: { isRollback in
                let matchingWriteGroup = intendedWriteGroup ?? protectedWriteAccessGroup
                if isRollback {
                    if let pending = self.ownedStagedCredentialPendingWriteAccount {
                        _ = try self.deleteStagedCredentialItem(
                            service: server,
                            account: pending,
                            failIfKept: false,
                            matchingWriteGroup: matchingWriteGroup,
                            defaultAccessGroup: defaultAccessGroup
                        )
                        self.ownedStagedCredentialPendingWriteAccount = nil
                        return
                    }
                    if let rollback = self.ownedStagedCredentialRollbackSnapshot {
                        let lookup = Self.slotLookupScopedToProtectedWriteGroup(
                            self.slotAttributes(
                                service: server,
                                account: staged.username,
                                matchingAccessGroup: matchingWriteGroup
                            ),
                            writeGroup: matchingWriteGroup,
                            defaultAccessGroup: defaultAccessGroup
                        )
                        if case .removable = KeychainItemOwner.classifyStagedSlot(
                            lookupStatus: lookup.status,
                            attributes: lookup.attributes,
                            tag: KeychainItemOwner.stagedCredentialsTag
                        ), let attributes = lookup.attributes {
                            if try self.updateStagedProtectedCredentialPassword(
                                service: server,
                                account: staged.username,
                                attributes: attributes,
                                password: rollback.password
                            ) {
                                self.ownedStagedCredentialRollbackSnapshot = nil
                                self.ownedStagedCredentialStagedWasMutated = false
                                self.ownedStagedCredentialRecoveredInPlace = true
                                return
                            }
                            _ = try self.deleteStagedCredentialItem(
                                service: server,
                                account: staged.username,
                                failIfKept: false,
                                matchingWriteGroup: matchingWriteGroup,
                                defaultAccessGroup: defaultAccessGroup
                            )
                        }
                        try self.storeProtectedCredentials(
                            rollback,
                            server,
                            accessControl,
                            staged: true,
                            accessGroup: protectedWriteAccessGroup
                        )
                        self.ownedStagedCredentialRollbackSnapshot = nil
                        self.ownedStagedCredentialStagedWasMutated = false
                        return
                    }
                    if self.ownedStagedCredentialRecoveredInPlace || self.ownedStagedCredentialStagedWasMutated {
                        return
                    }
                }
                try self.testPromotionStagedDeletionHook?(staged.username)
                _ = try self.deleteStagedCredentialItem(
                    service: server,
                    account: staged.username,
                    failIfKept: false,
                    matchingWriteGroup: matchingWriteGroup,
                    defaultAccessGroup: defaultAccessGroup
                )
                if let pending = self.ownedStagedCredentialPendingWriteAccount {
                    try self.testPromotionStagedDeletionHook?(pending)
                    _ = try self.deleteStagedCredentialItem(
                        service: server,
                        account: pending,
                        failIfKept: false,
                        matchingWriteGroup: matchingWriteGroup,
                        defaultAccessGroup: defaultAccessGroup
                    )
                    self.ownedStagedCredentialPendingWriteAccount = nil
                }
            },
            deleteOccupiedSlot: {
                let attributes = try self.protectedCredentialItemAttributes(
                    service: server,
                    account: credentials.username,
                    matchingAccessGroup: protectedWriteAccessGroup,
                    scopedToAccessGroup: scopeSuperseded
                )
                return try self.deleteProtectedCredentialItem(service: server, account: credentials.username, attributes: attributes)
            },
            addToSlot: {
                try self.storeProtectedCredentials(
                    credentials,
                    server,
                    accessControl,
                    accessGroup: protectedWriteAccessGroup
                )
            }
        )
        try clearPendingPlainCredentialsMarkersAfterProtectedWrite(
            server: server,
            protectedWriteAccessGroup: protectedWriteAccessGroup,
            plainWriteAccessGroup: plainWriteGroup,
            defaultAccessGroup: defaultAccessGroup
        )
    }

    /// Stores a staged credential copy, or overwrites an owned staged copy left from an interrupted earlier write.
    // swiftlint:disable:next function_body_length
    private func storeOrRecoverOwnedStagedProtectedCredentials(
        _ staged: Credentials,
        server: String,
        accessControl: Int,
        accessGroup: String?,
        intendedWriteGroup: String?,
        defaultAccessGroup: String?
    ) throws -> Bool {
        let writeGroup = intendedWriteGroup ?? accessGroup
        let lookup = Self.slotLookupScopedToProtectedWriteGroup(
            slotAttributes(service: server, account: staged.username, matchingAccessGroup: writeGroup),
            writeGroup: writeGroup,
            defaultAccessGroup: defaultAccessGroup
        )
        switch KeychainItemOwner.classifyStagedSlot(
            lookupStatus: lookup.status,
            attributes: lookup.attributes,
            tag: KeychainItemOwner.stagedCredentialsTag
        ) {
        case .absent:
            try storeProtectedCredentials(
                staged,
                server,
                accessControl,
                staged: true,
                accessGroup: accessGroup
            )
            return false
        case .removable:
            guard let attributes = lookup.attributes else {
                throw KeychainError.unhandledError(status: errSecInternalError)
            }
            guard let canonical = KeychainItemOwner.publicAccount(attributes: attributes) else {
                throw KeychainError.unhandledError(status: errSecInternalError)
            }
            let pendingAccount = KeychainItemOwner.pendingWriteStagedAccount(canonical)
            let pendingLookup = Self.slotLookupScopedToProtectedWriteGroup(
                slotAttributes(service: server, account: pendingAccount, matchingAccessGroup: writeGroup),
                writeGroup: writeGroup,
                defaultAccessGroup: defaultAccessGroup
            )
            switch KeychainItemOwner.classifyStagedSlot(
                lookupStatus: pendingLookup.status,
                attributes: pendingLookup.attributes,
                tag: KeychainItemOwner.stagedCredentialsTag
            ) {
            case .removable:
                // A pending stage retained by an earlier attempt holds the newest committed value (reads prefer it), so
                // it is neither updated in place (that would keep its earlier access policy) nor recorded as this
                // attempt's copy (a rollback would delete it). The staged slot copy is older than that pending stage
                // and never read while it exists, so this attempt replaces it with a new item stored under the
                // requested accessControl. A rollback then removes only that copy, and the retained pending stage is
                // retired as a superseded item once this attempt reaches retirement.
                _ = try deleteStagedCredentialItem(
                    service: server,
                    account: staged.username,
                    failIfKept: true,
                    matchingWriteGroup: writeGroup,
                    defaultAccessGroup: defaultAccessGroup
                )
                try storeProtectedCredentials(
                    staged,
                    server,
                    accessControl,
                    staged: true,
                    accessGroup: accessGroup
                )
                ownedStagedCredentialPendingWriteAccount = nil
                return false
            case .absent:
                try storeProtectedCredentials(
                    Credentials(username: pendingAccount, password: staged.password),
                    server,
                    accessControl,
                    staged: true,
                    accessGroup: accessGroup
                )
                ownedStagedCredentialPendingWriteAccount = pendingAccount
                return true
            case .kept:
                throw KeychainError.duplicateItem
            case .unknown(let status):
                throw KeychainError.unhandledError(status: status)
            }
        case .kept:
            throw KeychainError.duplicateItem
        case .unknown(let status):
            throw KeychainError.unhandledError(status: status)
        }
    }

    /// Removes a staged credential copy: only a row with the staged credentials tag is one. Any other row at that
    /// account is kept, and failIfKept makes the call throw duplicateItem. A failed lookup throws.
    @discardableResult
    private func deleteStagedCredentialItem(
        service: String,
        account: String,
        failIfKept: Bool,
        matchingWriteGroup: String?,
        defaultAccessGroup: String?
    ) throws -> Bool {
        let lookup = Self.slotLookupScopedToProtectedWriteGroup(
            slotAttributes(service: service, account: account, matchingAccessGroup: matchingWriteGroup),
            writeGroup: matchingWriteGroup,
            defaultAccessGroup: defaultAccessGroup
        )
        switch KeychainItemOwner.classifyStagedSlot(
            lookupStatus: lookup.status,
            attributes: lookup.attributes,
            tag: KeychainItemOwner.stagedCredentialsTag
        ) {
        case .absent:
            return false
        case .kept:
            if failIfKept { throw KeychainError.duplicateItem }
            return false
        case .unknown(let status):
            throw KeychainError.unhandledError(status: status)
        case .removable:
            guard let attributes = lookup.attributes else {
                throw KeychainError.unhandledError(status: errSecInternalError)
            }
            return try deleteProtectedCredentialItem(service: service, account: account, attributes: attributes)
        }
    }

    @discardableResult
    private func deleteProtectedCredentialItem(service: String, account: String, attributes: [String: Any]) throws -> Bool {
        let query = KeychainItemOwner.deletionQuery(service: service, account: account, attributes: attributes)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unhandledError(status: status)
        }
        return status == errSecSuccess
    }

    @discardableResult
    private func updateStagedProtectedCredentialPassword(
        service: String,
        account: String,
        attributes: [String: Any],
        password: String
    ) throws -> Bool {
        guard let passwordData = password.data(using: .utf8) else {
            return false
        }
        let query = KeychainItemOwner.deletionQuery(service: service, account: account, attributes: attributes)
        let update: [String: Any] = [kSecValueData as String: passwordData]
        let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            return false
        }
        if status == errSecAuthFailed || status == errSecInteractionNotAllowed {
            return false
        }
        guard status == errSecSuccess else {
            throw KeychainError.unhandledError(status: status)
        }
        return true
    }

    private func stagedCredentialRowRequiresAuthentication(_ attributes: [String: Any]) -> Bool {
        return attributes[kSecAttrAccessControl as String] != nil
    }

    private func protectedCredentialPassword(
        service: String,
        account: String,
        attributes: [String: Any]
    ) throws -> String? {
        var query = KeychainItemOwner.deletionQuery(service: service, account: account, attributes: attributes)
        query[kSecReturnData as String] = true
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if stagedRecoveryPasswordReadInFlight {
            testStagedRecoveryPasswordReadRecorded = true
        }
        if status == errSecItemNotFound {
            return nil
        }
        if status == errSecAuthFailed || status == errSecInteractionNotAllowed {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unhandledError(status: status)
        }
        let data: Data?
        if let direct = item as? Data {
            data = direct
        } else if let payload = item as? [String: Any] {
            data = payload[kSecValueData as String] as? Data
        } else {
            data = nil
        }
        guard let data, let password = String(data: data, encoding: .utf8) else {
            return nil
        }
        return password
    }

    /// True when a protected copy exists, so the plain read must fail. Read-only: an item written with
    /// `.biometryCurrentSet` stays listed after a biometry change while its data can no longer be read, so listing it
    /// is no proof that the migration is complete. The plain copy is only removed after a verified protected read
    /// (see removeLegacyCredentialsAfterVerifiedProtectedRead). A failed lookup throws.
    func isPlainCredentialsReadBlockedByProtected(_ server: String) throws -> Bool {
        switch try plainCredentialsLegacyReadOutcome(server) {
        case .allowPlainRead:
            return false
        case .rejectPlainReadDeleteLegacyIfPresent, .rejectPlainReadWithoutDeletingPlain:
            return true
        case .rejectPlainReadKeepLegacy(let error):
            throw error
        }
    }

    /// Called after getSecureCredentials returned the protected value, which proves that the protected copy in
    /// verifiedAccessGroup is readable. Only the plain copy of that same access group is removed: a protected copy in
    /// another group was not read and may be unreadable, so its plain fallback stays. A failed cleanup is logged and
    /// retried on the next verified read.
    func removeLegacyCredentialsAfterVerifiedProtectedRead(_ server: String, verifiedAccessGroup: String?) {
        do {
            guard case .rejectPlainReadDeleteLegacyIfPresent(let scope) = try plainCredentialsLegacyReadOutcome(server),
                  let group = Self.verifiedCleanupGroup(scope, verifiedAccessGroup: verifiedAccessGroup) else {
                return
            }
            try deletePlainCredentialRows(
                forServer: server,
                exceptUsername: nil,
                matchingAccessGroup: group,
                filterRowsToAccessGroupScope: true
            )
        } catch {
            CAPLog.print("NativeBiometric: plain credential cleanup after protected read failed: \(error.localizedDescription)")
        }
    }

    /// When a protected copy exists, removes the plain copy. Returns true if the plain read must fail.
    /// A failed lookup throws and leaves the plain copy in place, so the read fails without removing it.
    /// Only call this after the protected copy was read successfully.
    func removeLegacyCredentialsIfProtected(_ server: String) throws -> Bool {
        switch try plainCredentialsLegacyReadOutcome(server) {
        case .allowPlainRead:
            return false
        case .rejectPlainReadDeleteLegacyIfPresent(let scope):
            if scope.scoped, let group = scope.accessGroup {
                try? deletePlainCredentialRows(
                    forServer: server,
                    exceptUsername: nil,
                    matchingAccessGroup: group,
                    filterRowsToAccessGroupScope: true
                )
            } else {
                try? deletePlainCredentialRows(forServer: server, exceptUsername: nil, matchingAccessGroup: nil)
            }
            return true
        case .rejectPlainReadWithoutDeletingPlain:
            return true
        case .rejectPlainReadKeepLegacy(let error):
            throw error
        }
    }

    /// Service names that hold non-credential keychain rows. Credential cleanup under these names removes only
    /// credential-tagged items per account, never the whole service (data rows and pending plain markers stay).
    func isReservedKeychainService(_ service: String) -> Bool {
        return service == dataService
            || service == secureDataService
            || service == KeychainPendingPlainReplacement.service
    }

    /// A plain write replaces any earlier protected item for the same server in the plain row access group, so the
    /// latest write is the one that is read.
    func removeProtectedCredentialsReplacedByPlainWrite(_ server: String, matchingAccessGroup accessGroup: String? = nil) throws {
        let writeGroup = accessGroup ?? Self.resolveDefaultProtectedCredentialAccessGroup()
        try deleteProtectedCredentials(
            server,
            matchingAccessGroup: writeGroup,
            scopedToAccessGroup: writeGroup != nil
        )
    }

    /// Implicit cleanups call this without includeAmbiguous, so under a data service name they only remove items tagged
    /// as credentials. An explicit deleteCredentials passes includeAmbiguous to also remove untagged protected items of
    /// older versions, as the previous release did for everything under the service. Data tagged items are never removed.
    func deleteProtectedCredentials(
        _ server: String,
        includeAmbiguous: Bool = false,
        matchingAccessGroup accessGroup: String? = nil,
        scopedToAccessGroup: Bool = false
    ) throws {
        // Under a data service name only protected credential items are removed, one account at a time.
        if isReservedKeychainService(server) {
            var removed = false
            let items = try protectedCredentialItems(
                server,
                includeAmbiguous: includeAmbiguous,
                matchingAccessGroup: accessGroup,
                scopedToAccessGroup: scopedToAccessGroup
            )
            for item in items {
                guard let account = item[kSecAttrAccount as String] as? String else { continue }
                do {
                    let deleted = try deleteProtectedCredentialItem(service: server, account: account, attributes: item)
                    removed = removed || deleted
                } catch {
                    // Earlier accounts are gone and cannot be restored, so the caller must not report a clean rollback.
                    throw removed ? LegacyItemMigration.PartialCleanup(underlying: error) : error
                }
            }
            return
        }
        var removed = false
        let items = try protectedCredentialItems(
            server,
            includeAmbiguous: includeAmbiguous,
            matchingAccessGroup: accessGroup,
            scopedToAccessGroup: scopedToAccessGroup
        )
        for item in items {
            guard let account = item[kSecAttrAccount as String] as? String else { continue }
            do {
                let deleted = try deleteProtectedCredentialItem(service: server, account: account, attributes: item)
                removed = removed || deleted
            } catch {
                throw removed ? LegacyItemMigration.PartialCleanup(underlying: error) : error
            }
        }
    }

    /// Plain credential write that replaces any protected credentials of the server, through
    /// LegacyItemMigration.writePlainReplacingProtected: if removing the protected credentials fails, the exact change is
    /// undone (the one row it updated is restored, or the one row it added is removed), so a rejected call leaves
    /// storage as it was. deleteProtected is a test seam.
    // swiftlint:disable:next function_body_length
    func storePlainCredentialsReplacingProtected(
        _ credentials: Credentials,
        _ server: String,
        deleteProtected: (() throws -> Void)? = nil
    ) throws {
        let username = credentials.username
        let plainWriteAccessGroup = try plainCredentialRowForWrite(server, username)?.accessGroup
        let markerGroup = plainWriteAccessGroup ?? Self.resolveDefaultProtectedCredentialAccessGroup()
        let markerBeforeWrite = plainReplacementMarkerSnapshot(
            account: server,
            kind: .credentials,
            accessGroup: markerGroup
        )
        var createdMarker = false
        if try self.mayHaveProtectedCredentials(server) && markerBeforeWrite == .absent {
            try KeychainPendingPlainReplacement.markBeforePlainReplacement(
                account: server,
                kind: .credentials,
                accessGroup: markerGroup
            )
            createdMarker = true
        }
        let needsMarkerCommit = createdMarker || markerBeforeWrite == .uncommittedBeforePlainUpdate
        let markerSnapshotOnPlainRollback: PlainReplacementMarkerSnapshot =
            markerBeforeWrite == .absent && createdMarker ? .absent : markerBeforeWrite
        do {
            try LegacyItemMigration.writePlainReplacingProtected(
                writePlain: {
                    let usernameMarkerBefore: KeychainPendingPlainReplacement.PendingUsernameMarkerSnapshot
                    if let pendingPlainCredentialUsernameSnapshotReader {
                        usernameMarkerBefore = try pendingPlainCredentialUsernameSnapshotReader(server)
                    } else {
                        usernameMarkerBefore = try KeychainPendingPlainReplacement.pendingPlainCredentialUsernameSnapshot(
                            logicalServer: server,
                            accessGroup: markerGroup
                        )
                    }
                    if let previousRow = try self.plainCredentialRowForWrite(server, username) {
                        try self.updateCredentialRow(previousRow, password: credentials.password)
                        let snapshot = previousRow
                        let undoPlain = { try self.restorePlainCredentialRow(snapshot) }
                        let undo = try self.assignPendingPlainCredentialUsernameAfterPlainWrite(
                            logicalServer: server,
                            username: username,
                            usernameMarkerBefore: usernameMarkerBefore,
                            undoPlain: undoPlain,
                            account: server,
                            kind: .credentials,
                            markerSnapshotOnPlainRollback: markerSnapshotOnPlainRollback,
                            markerAccessGroup: markerGroup
                        )
                        try self.commitPlainReplacementMarkerIfNeeded(
                            needsCommit: needsMarkerCommit,
                            account: server,
                            kind: .credentials,
                            accessGroup: markerGroup,
                            undo: undo
                        )
                        return undo
                    }
                    try self.storeCredentialsInKeychain(credentials, server)
                    let undoPlain = {
                        if let added = try self.plainCredentialRowForWrite(server, username) {
                            try self.deleteCredentialRow(added)
                        } else {
                            try self.deleteCredentialRow(server, username)
                        }
                    }
                    let undo = try self.assignPendingPlainCredentialUsernameAfterPlainWrite(
                        logicalServer: server,
                        username: username,
                        usernameMarkerBefore: usernameMarkerBefore,
                        undoPlain: undoPlain,
                        account: server,
                        kind: .credentials,
                        markerSnapshotOnPlainRollback: markerSnapshotOnPlainRollback,
                        markerAccessGroup: markerGroup
                    )
                    try self.commitPlainReplacementMarkerIfNeeded(
                        needsCommit: needsMarkerCommit,
                        account: server,
                        kind: .credentials,
                        accessGroup: markerGroup,
                        undo: undo
                    )
                    return undo
                },
                deleteProtected: {
                    if let deleteProtected {
                        try deleteProtected()
                    } else {
                        try self.removeProtectedCredentialsReplacedByPlainWrite(
                            server,
                            matchingAccessGroup: plainWriteAccessGroup
                        )
                    }
                    do {
                        if let plainCredentialSiblingDeletion {
                            try plainCredentialSiblingDeletion(server, username)
                        } else {
                            let scopedGroup = try plainWriteAccessGroup
                                ?? self.plainCredentialRowForWrite(server, username)?.accessGroup
                                ?? Self.resolveDefaultProtectedCredentialAccessGroup()
                            try self.deletePlainCredentialRows(
                                forServer: server,
                                exceptUsername: username,
                                matchingAccessGroup: scopedGroup,
                                filterRowsToAccessGroupScope: scopedGroup != nil
                            )
                        }
                        try self.clearPendingPlainCredentialsMarkerAfterReplacement(server, accessGroup: markerGroup)
                    } catch let partial as LegacyItemMigration.PartialCleanup {
                        throw partial
                    } catch {
                        throw LegacyItemMigration.PartialCleanup(underlying: error)
                    }
                }
            )
        } catch let partial as LegacyItemMigration.PartialCleanup {
            throw partial
        } catch let rollback as LegacyItemMigration.RollbackFailed {
            throw rollback
        } catch {
            if createdMarker {
                try KeychainPendingPlainReplacement.clear(account: server, kind: .credentials, accessGroup: markerGroup)
            }
            throw error
        }
    }

    /// The password of the plain credential row of one server and username, nil when there is none.
    func plainCredentialPassword(_ server: String, _ username: String) throws -> String? {
        try plainCredentialRow(server, username)?.password
    }

    /// The plain credential row a read would target for one server and username.
    func plainCredentialRow(_ server: String, _ username: String) throws -> PlainInternetPasswordRow? {
        if let row = try plainCredentialRowFromQuery(
            internetPasswordSearchQuery(
                server: server,
                account: username,
                returnAttributes: true,
                returnData: true,
                returnPersistentRef: true
            )
        ) {
            return row
        }
        return try plainCredentialRowFromQuery(
            internetPasswordUnscopedSearchQuery(server: server, account: username, returnAttributes: true, returnData: true)
        )
    }

    /// The plain credential row a write or undo would target in the default access group only.
    func plainCredentialRowForWrite(_ server: String, _ username: String) throws -> PlainInternetPasswordRow? {
        try plainCredentialRowFromQuery(
            internetPasswordSearchQuery(
                server: server,
                account: username,
                returnAttributes: true,
                returnData: true,
                returnPersistentRef: true
            )
        )
    }

    private func plainCredentialRowFromQuery(_ query: [String: Any]) throws -> PlainInternetPasswordRow? {
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
        if let attributes = item as? [String: Any] {
            return plainInternetPasswordRowFromAttributes(attributes, fallbackServer: query[kSecAttrServer as String] as? String)
        }
        if let data = item as? Data,
           let password = String(data: data, encoding: .utf8),
           let server = query[kSecAttrServer as String] as? String,
           let account = query[kSecAttrAccount as String] as? String {
            return PlainInternetPasswordRow(
                server: server,
                account: account,
                port: nil,
                path: nil,
                accessGroup: Self.defaultInternetPasswordAccessGroup,
                persistentRef: nil,
                password: password
            )
        }
        throw KeychainError.unexpectedPasswordData
    }

    private func plainInternetPasswordDeletionRowFromAttributes(
        _ attributes: [String: Any],
        fallbackServer: String?
    ) -> PlainInternetPasswordRow? {
        guard let server = (attributes[kSecAttrServer as String] as? String) ?? fallbackServer,
              let account = attributes[kSecAttrAccount as String] as? String
        else {
            return nil
        }
        let port = attributes[kSecAttrPort as String] as? Int
        let path = attributes[kSecAttrPath as String] as? String
        let accessGroup = attributes[kSecAttrAccessGroup as String] as? String
        let persistentRef = attributes[kSecValuePersistentRef as String] as? Data
        return PlainInternetPasswordRow(
            server: server,
            account: account,
            port: port,
            path: path,
            accessGroup: accessGroup,
            persistentRef: persistentRef,
            password: ""
        )
    }

    private func plainInternetPasswordRowFromAttributes(
        _ attributes: [String: Any],
        fallbackServer: String?
    ) -> PlainInternetPasswordRow? {
        guard let server = (attributes[kSecAttrServer as String] as? String) ?? fallbackServer,
              let account = attributes[kSecAttrAccount as String] as? String,
              let data = attributes[kSecValueData as String] as? Data,
              let password = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        let port = attributes[kSecAttrPort as String] as? Int
        let path = attributes[kSecAttrPath as String] as? String
        let accessGroup = attributes[kSecAttrAccessGroup as String] as? String
        let persistentRef = attributes[kSecValuePersistentRef as String] as? Data
        return PlainInternetPasswordRow(
            server: server,
            account: account,
            port: port,
            path: path,
            accessGroup: accessGroup,
            persistentRef: persistentRef,
            password: password
        )
    }

    /// Updates the password of one identified plain credential row.
    func updateCredentialRow(_ row: PlainInternetPasswordRow, password: String) throws {
        guard let data = password.data(using: .utf8) else { throw KeychainError.unexpectedPasswordData }
        let status = SecItemUpdate(row.mutationQuery() as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    /// Restores the password captured on one identified plain credential row.
    func restorePlainCredentialRow(_ row: PlainInternetPasswordRow) throws {
        try updateCredentialRow(row, password: row.password)
    }

    /// Removes one plain credential row (server and username).
    func deleteCredentialRow(_ server: String, _ username: String) throws {
        if let row = try plainCredentialRowForWrite(server, username) {
            try deleteCredentialRow(row)
            return
        }
        let query = internetPasswordItemQuery(server: server, account: username)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError.unhandledError(status: status) }
    }

    private func deleteCredentialRow(_ row: PlainInternetPasswordRow) throws {
        let status = SecItemDelete(row.mutationQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError.unhandledError(status: status) }
    }

    func storeCredentialsInKeychain(_ credentials: Credentials, _ server: String) throws {
        guard let passwordData = credentials.password.data(using: .utf8) else {
            throw KeychainError.unexpectedPasswordData
        }

        var query = internetPasswordItemQuery(server: server, account: credentials.username)
        query[kSecValueData as String] = passwordData

        let status = SecItemAdd(query as CFDictionary, nil)

        guard status != errSecDuplicateItem else { throw KeychainError.duplicateItem }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    // Update user Credentials in Keychain
    func updateCredentialsInKeychain(_ credentials: Credentials, _ server: String) throws {
        let query: [String: Any] = [kSecClass as String: kSecClassInternetPassword,
                                    kSecAttrServer as String: server]

        let account = credentials.username
        guard let password = credentials.password.data(using: String.Encoding.utf8) else {
            throw KeychainError.unexpectedPasswordData
        }
        let attributes: [String: Any] = [kSecAttrAccount as String: account,
                                         kSecValueData as String: password]

        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        guard status != errSecItemNotFound else { throw KeychainError.noPassword }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
    }

    // Get user Credentials from Keychain
    func getCredentialsFromKeychain(_ server: String) throws -> Credentials {
        if try isPlainCredentialsReadBlockedByProtected(server) {
            throw KeychainError.noPassword
        }
        let scope = try plainCredentialLegacyProtectedCheckScope(server)
        let markerGroup = scope.scoped ? scope.group : nil
        let preferred = try KeychainPendingPlainReplacement.pendingPlainCredentialUsernameSnapshot(
            logicalServer: server,
            accessGroup: markerGroup
        )
        switch preferred {
        case .username(let name):
            if let password = try plainCredentialPassword(server, name) {
                return Credentials(username: name, password: password)
            }
        case .unreadable(let error):
            throw error
        case .absent:
            break
        }

        if let credentials = try credentialsFromKeychainSearch(internetPasswordSearchQuery(
            server: server,
            returnAttributes: true,
            returnData: true
        )) {
            return credentials
        }
        if let credentials = try credentialsFromKeychainSearch(internetPasswordUnscopedSearchQuery(
            server: server,
            returnAttributes: true,
            returnData: true
        )) {
            return credentials
        }
        throw KeychainError.noPassword
    }

    private func credentialsFromKeychainSearch(_ query: [String: Any]) throws -> Credentials? {
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }

        guard let existingItem = item as? [String: Any],
              let passwordData = existingItem[kSecValueData as String] as? Data,
              let password = String(data: passwordData, encoding: .utf8),
              let username = existingItem[kSecAttrAccount as String] as? String
        else {
            throw KeychainError.unexpectedPasswordData
        }

        return Credentials(username: username, password: password)
    }

    /// Removes staged protected credential copies and pending-write stages for a server. Ordinary internet-password
    /// credentials in any access group are left unchanged.
    func deleteStagedProtectedCredentialCopies(_ server: String) throws {
        let items = try protectedCredentialItems(server, includeAmbiguous: false)
        for item in items {
            guard let account = item[kSecAttrAccount as String] as? String else { continue }
            // Only the staged owner tag identifies a staged copy. An ordinary protected credential whose username
            // happens to look like a staging account name is kept.
            guard KeychainItemOwner.isStagedCredential(attributes: item) else { continue }
            _ = try deleteProtectedCredentialItem(service: server, account: account, attributes: item)
        }
    }

    private func pendingPlainCredentialMarkerAccessGroups(
        protectedWriteAccessGroup: String?,
        plainWriteAccessGroup: String?,
        defaultAccessGroup: String?
    ) -> Set<String> {
        var groups = Set<String>()
        if let protectedWriteAccessGroup {
            groups.insert(protectedWriteAccessGroup)
        }
        if let plainWriteAccessGroup {
            groups.insert(plainWriteAccessGroup)
        }
        if let defaultAccessGroup {
            groups.insert(defaultAccessGroup)
        }
        return groups
    }

    private func clearPendingPlainCredentialsMarkersAfterProtectedWrite(
        server: String,
        protectedWriteAccessGroup: String?,
        plainWriteAccessGroup: String?,
        defaultAccessGroup: String?
    ) throws {
        let groups = pendingPlainCredentialMarkerAccessGroups(
            protectedWriteAccessGroup: protectedWriteAccessGroup,
            plainWriteAccessGroup: plainWriteAccessGroup,
            defaultAccessGroup: defaultAccessGroup
        )
        for group in groups {
            try clearPendingPlainCredentialsMarkerAfterReplacement(server, accessGroup: group)
        }
        if groups.isEmpty {
            try clearPendingPlainCredentialsMarkerAfterReplacement(server, accessGroup: nil)
        }
    }

    private func pendingPlainDataMarkerAccessGroups(forDataKey dataKey: String) throws -> Set<String> {
        var groups = pendingPlainCredentialMarkerAccessGroups(
            protectedWriteAccessGroup: nil,
            plainWriteAccessGroup: try plainDataRowForUndo(dataKey)?.accessGroup,
            defaultAccessGroup: Self.resolveDefaultProtectedCredentialAccessGroup()
        )
        if let protectedGroup = try protectedDataRowAccessGroup(forKey: dataKey) {
            groups.insert(protectedGroup)
        }
        return groups
    }

    private func protectedDataRowAccessGroup(forKey key: String) throws -> String? {
        let account = dataAccount(key)
        let lookup = slotAttributes(service: secureDataService, account: account, matchingAccessGroup: nil)
        return lookup.attributes?[kSecAttrAccessGroup as String] as? String
    }

    private func clearPendingPlainDataMarkersAfterProtectedWrite(
        logicalAccount: String,
        protectedWriteAccessGroup: String?,
        plainWriteAccessGroup: String?,
        defaultAccessGroup: String?
    ) throws {
        try clearPendingPlainDataMarkers(
            logicalAccount,
            in: pendingPlainCredentialMarkerAccessGroups(
                protectedWriteAccessGroup: protectedWriteAccessGroup,
                plainWriteAccessGroup: plainWriteAccessGroup,
                defaultAccessGroup: defaultAccessGroup
            )
        )
    }

    private func clearPendingPlainDataMarkers(_ logicalAccount: String, in groups: Set<String>) throws {
        for group in groups {
            try clearPendingPlainDataMarkerAfterReplacement(logicalAccount, accessGroup: group)
        }
        if groups.isEmpty {
            try clearPendingPlainDataMarkerAfterReplacement(logicalAccount, accessGroup: nil)
        }
    }

    private func clearAllPendingPlainCredentialsMarkers(forServer server: String) throws {
        var groups = Set<String>()
        if let defaultGroup = Self.resolveDefaultProtectedCredentialAccessGroup() {
            groups.insert(defaultGroup)
        }
        if let rowGroup = try anyPlainCredentialRowAccessGroup(forServer: server) {
            groups.insert(rowGroup)
        }
        for group in groups {
            try clearPendingPlainCredentialsMarkerAfterReplacement(server, accessGroup: group)
        }
        try clearPendingPlainCredentialsMarkerAfterReplacement(server, accessGroup: nil)
    }

    // Delete user Credentials from Keychain
    func deleteCredentialsFromKeychain(_ server: String) throws {
        try deleteAllPlainCredentialRows(forServer: server, exceptUsername: nil)
    }

    private func deleteScopedPlainCredentialRowsForMigration(
        forServer server: String,
        exceptUsername: String?,
        legacyRemoved: inout Bool
    ) throws {
        let scope = try plainCredentialLegacyProtectedCheckScope(server)
        if scope.scoped, let group = scope.group {
            try deletePlainCredentialRows(
                forServer: server,
                exceptUsername: exceptUsername,
                matchingAccessGroup: group,
                filterRowsToAccessGroupScope: true,
                legacyRemoved: &legacyRemoved
            )
            return
        }
        try deletePlainCredentialRows(
            forServer: server,
            exceptUsername: exceptUsername,
            matchingAccessGroup: nil,
            legacyRemoved: &legacyRemoved
        )
    }

    private func deleteAllPlainCredentialRows(forServer server: String, exceptUsername: String?) throws {
        var unused = false
        try deletePlainCredentialRows(
            forServer: server,
            exceptUsername: exceptUsername,
            matchingAccessGroup: nil,
            legacyRemoved: &unused
        )
    }

    func deletePlainCredentialRows(
        forServer server: String,
        exceptUsername: String?,
        matchingAccessGroup: String?,
        filterRowsToAccessGroupScope: Bool = false
    ) throws {
        var unused = false
        try deletePlainCredentialRows(
            forServer: server,
            exceptUsername: exceptUsername,
            matchingAccessGroup: matchingAccessGroup,
            filterRowsToAccessGroupScope: filterRowsToAccessGroupScope,
            legacyRemoved: &unused
        )
    }

    func deletePlainCredentialRows(
        forServer server: String,
        exceptUsername: String?,
        matchingAccessGroup: String?,
        filterRowsToAccessGroupScope: Bool = false,
        legacyRemoved: inout Bool
    ) throws {
        let scopedQuery = internetPasswordSearchQuery(
            server: server,
            matchLimit: kSecMatchLimitAll,
            returnAttributes: true,
            returnPersistentRef: true
        )
        var unscopedQuery = internetPasswordUnscopedSearchQuery(
            server: server,
            matchLimit: kSecMatchLimitAll,
            returnAttributes: true
        )
        unscopedQuery[kSecReturnPersistentRef as String] = true
        let queries: [[String: Any]] = [scopedQuery, unscopedQuery]
        let defaultAccessGroup = Self.resolveDefaultProtectedCredentialAccessGroup()
        var seenPersistentRefs = Set<Data>()
        var deletedCount = 0
        for query in queries {
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess else { throw KeychainError.unhandledError(status: status) }
            guard let items = item as? [[String: Any]] else { continue }
            for attributes in items {
                guard let account = attributes[kSecAttrAccount as String] as? String else { continue }
                if let exceptUsername, account == exceptUsername { continue }
                if filterRowsToAccessGroupScope, let matchingAccessGroup {
                    let itemGroup = attributes[kSecAttrAccessGroup as String] as? String
                    if !KeychainItemOwner.protectedCredentialAccessGroupMatches(
                        itemGroup: itemGroup,
                        writeGroup: matchingAccessGroup,
                        defaultAccessGroup: defaultAccessGroup
                    ) {
                        continue
                    }
                }
                if let ref = attributes[kSecValuePersistentRef as String] as? Data {
                    if seenPersistentRefs.contains(ref) { continue }
                    seenPersistentRefs.insert(ref)
                }
                guard let row = plainInternetPasswordDeletionRowFromAttributes(attributes, fallbackServer: server) else { continue }
                let status = SecItemDelete(row.mutationQuery() as CFDictionary)
                guard status == errSecSuccess || status == errSecItemNotFound else {
                    throw KeychainError.unhandledError(status: status)
                }
                if status == errSecSuccess {
                    legacyRemoved = true
                    deletedCount += 1
                    try testPlainCredentialRowDeletionHook?(deletedCount)
                }
            }
        }
    }

    /**
     * Convert Auth Error Codes to plugin expected Biometric Auth Errors (in README.md)
     * This way both iOS and Android return the same error codes for the soame authentication failure reasons.
     * !!IMPORTANT!!: Whenever this if modified, check if similar function in Android AuthActitivy.java needs to be modified as well.
     * @see https://developer.apple.com/documentation/localauthentication/laerror/code
     */
    func convertToPluginErrorCode(_ errorCode: Int) -> Int {
        switch errorCode {
        case LAError.biometryNotAvailable.rawValue:
            return 1

        case LAError.biometryLockout.rawValue:
            return 2

        case LAError.biometryNotEnrolled.rawValue:
            return 3

        case LAError.authenticationFailed.rawValue:
            return 10

        case LAError.appCancel.rawValue:
            return 11

        case LAError.invalidContext.rawValue:
            return 12

        case LAError.notInteractive.rawValue:
            return 13

        case LAError.passcodeNotSet.rawValue:
            return 14

        case LAError.systemCancel.rawValue:
            return 15

        case LAError.userCancel.rawValue:
            return 16

        case LAError.userFallback.rawValue:
            return 17

        default:
            return 0
        }
    }

    @objc func getPluginVersion(_ call: CAPPluginCall) {
        call.resolve(["version": self.pluginVersion])
    }
}

// swiftlint:enable type_body_length cyclomatic_complexity

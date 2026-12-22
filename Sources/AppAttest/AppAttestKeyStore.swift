import Foundation
import Security

public struct AppAttestKey: Codable, Sendable {
    public var keyId: String
    public var registered = false
    public var pendingAttestation: Data?
    public var pendingChallenge: String?
    public var pendingChallengeId: String?
    public var pendingEndpointId: String?
    public var pendingBuild: String?
    public var rejectedBuild: String?
    public var rejectedPolicyId: String?
    /// Fallback deadline when the client cannot compare installation or policy metadata.
    public var rejectionExpiresAt: Date?

    // Keep the reason for a replacement through a pending upload and process restart.
    struct PolicyRetry: Codable, Sendable {
        let previous: String
        let advertised: String
        var build: String?
        var retryAfter: Date?
    }
    var policyRetry: PolicyRetry?

    // Only two known, different executable identifiers establish a replacement.
    // The final component of the stored build is the APFS identifier or "unknown".
    static func sameInstallation(_ recorded: String?, _ current: String) -> Bool {
        guard let recorded else { return false }
        if recorded == current { return true }
        guard recorded.hasSuffix("/unknown") || current.hasSuffix("/unknown"),
              let lhs = recorded.lastIndex(of: "/"), let rhs = current.lastIndex(of: "/") else { return false }
        return recorded[..<lhs] == current[..<rhs]
    }

    func deniesEnrollment(build: String, policyId: String?, now: Date) -> Bool {
        guard let rejectedBuild, Self.sameInstallation(rejectedBuild, build) else { return false }
        if let rejectedPolicyId, let policyId, rejectedPolicyId != policyId {
            // One immediate attempt can confirm a rollback. If that attempt was denied,
            // pause only this pair of revisions, leaving genuinely new policies eligible.
            guard let retry = policyRetry, let retryAfter = retry.retryAfter else { return false }
            return now < retryAfter && (policyId == retry.advertised || policyId == retry.previous)
        }
        if rejectedPolicyId == nil || policyId == nil ||
            rejectedBuild.hasSuffix("/unknown") || build.hasSuffix("/unknown") {
            // Older records without a deadline get one opportunity to refresh.
            return rejectionExpiresAt.map { now < $0 } ?? false
        }
        return true
    }

    func replacement(keyId: String, build: String, policyId: String?) -> AppAttestKey {
        var fresh = AppAttestKey(keyId: keyId)
        if Self.sameInstallation(rejectedBuild, build), let previous = rejectedPolicyId,
           let policyId, previous != policyId {
            fresh.policyRetry = PolicyRetry(previous: previous, advertised: policyId, build: build)
        } else {
            fresh.policyRetry = retry(for: build)
        }
        return fresh
    }

    mutating func beginEnrollment(build: String) {
        // Scope legacy records before pendingBuild is replaced by the new proof's build.
        policyRetry = retry(for: build)
        pendingBuild = build
    }

    private func retry(for build: String) -> PolicyRetry? {
        guard var retry = policyRetry,
              let recordedBuild = retry.build ?? pendingBuild ?? rejectedBuild,
              Self.sameInstallation(recordedBuild, build) else { return nil }
        retry.build = recordedBuild
        return retry
    }

    func denied(by policyId: String?, now: Date) -> AppAttestKey {
        var denied = AppAttestKey(keyId: keyId)
        denied.rejectedBuild = pendingBuild
        denied.rejectedPolicyId = policyId
        // A later challenge or launch may lack metadata available at rejection time.
        denied.rejectionExpiresAt = now.addingTimeInterval(24 * 60 * 60)
        if let pendingBuild, var retry = retry(for: pendingBuild),
           policyId == retry.previous || policyId == retry.advertised {
            retry.retryAfter = now.addingTimeInterval(60 * 60)
            denied.policyRetry = retry
        }
        return denied
    }

    public init(keyId: String) { self.keyId = keyId }
}

public protocol AppAttestKeyStore: Sendable {
    func load(namespace: String) async throws -> AppAttestKey?
    func save(_ key: AppAttestKey?, namespace: String) async throws
}

public actor KeychainAppAttestKeyStore: AppAttestKeyStore {
    public static let shared = KeychainAppAttestKeyStore()

    public init() {}

    private func query(namespace: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "AppAttest.Identity.v1",
         kSecAttrAccount as String: namespace]
    }

    public func load(namespace: String) throws -> AppAttestKey? {
        var query = query(namespace: namespace)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw AppAttestError.keychain(status)
        }
        return try JSONDecoder().decode(AppAttestKey.self, from: data)
    }

    public func save(_ key: AppAttestKey?, namespace: String) throws {
        let query = query(namespace: namespace)
        guard let key else {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw AppAttestError.keychain(status)
            }
            return
        }
        let data = try JSONEncoder().encode(key)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = query
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let added = SecItemAdd(item as CFDictionary, nil)
            guard added == errSecSuccess else { throw AppAttestError.keychain(added) }
        } else if status != errSecSuccess {
            throw AppAttestError.keychain(status)
        }
    }
}

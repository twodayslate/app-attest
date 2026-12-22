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
    public var rejectionExpiresAt: Date?

    func deniesEnrollment(build: String, policyId: String?, now: Date) -> Bool {
        guard rejectedBuild == build else { return false }
        if let rejectionExpiresAt, now >= rejectionExpiresAt { return false }
        if let rejectedPolicyId, let policyId { return rejectedPolicyId == policyId }
        return true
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

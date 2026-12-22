import Foundation
import CryptoKit
#if canImport(DeviceCheck)
import DeviceCheck
#endif

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
private actor IdentityRequestQueue {
    static let shared = IdentityRequestQueue()
    private var active: Set<String> = []
    private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]

    func acquire(_ namespace: String) async {
        if active.insert(namespace).inserted { return }
        await withCheckedContinuation { waiters[namespace, default: []].append($0) }
    }

    func release(_ namespace: String) {
        if var pending = waiters[namespace], !pending.isEmpty {
            let next = pending.removeFirst()
            waiters[namespace] = pending.isEmpty ? nil : pending
            next.resume()
        } else { active.remove(namespace) }
    }
}

/// A persistent app/key identity shared by trusted clients using the same App Attest backend.
@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
public actor AppAttestIdentity {
    public nonisolated let appId: String
    public nonisolated let scope: String
    private let namespace: String
    private let build: String

    // A differently signed distribution can replace the executable without changing
    // either version number. This local hint only controls when to retry enrollment.
    private static let executableId = try? Bundle.main.executableURL?
        .resourceValues(forKeys: [.fileContentIdentifierKey]).fileContentIdentifier

    private let service: any AppAttestService
    private let keyStore: any AppAttestKeyStore
    private var endpoints: [String: AppAttestEndpoint] = [:]

    /// Use the same scope for gateway and APNW; use distinct scopes for independent backends/environments.
    public init(appId: String, scope: String, service: any AppAttestService = SystemAppAttestService(),
                keyStore: any AppAttestKeyStore = KeychainAppAttestKeyStore.shared) throws {
        let bundle = Bundle.main
        let version = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        let number = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let build = "\(version)/\(number)/\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"
        try self.init(appId: appId, scope: scope, service: service, keyStore: keyStore,
                      build: build, executableId: Self.executableId)
    }

    init(appId: String, scope: String, service: any AppAttestService,
         keyStore: any AppAttestKeyStore, build: String, executableId: Int64? = nil) throws {
        self.build = build + "/" + (executableId.map(String.init) ?? "unknown")
        guard !appId.isEmpty, appId.utf8.allSatisfy({
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || [45, 46, 95].contains($0)
        }) else { throw AppAttestError.invalidAppId }
        guard !scope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, scope.utf8.count <= 2048 else {
            throw AppAttestError.invalidScope
        }
        self.appId = appId
        self.scope = scope
        self.namespace = "v1:\(scope.utf8.count):\(scope):\(appId)"
        self.service = service
        self.keyStore = keyStore
    }

    /// Holds the identity's process-wide queue through enrollment, signing, and the send closure.
    /// Return from send after response headers for streaming responses. Send failures are never retried.
    public func withAssertion<Result: Sendable>(
        using endpoint: AppAttestEndpoint,
        failurePolicy: AppAttestFailurePolicy = .fail,
        payload: @Sendable (String) throws -> Data,
        send: @Sendable (AppAttestAssertion?) async throws -> Result
    ) async throws -> Result {
        endpoints[endpoint.id] = endpoint
        await IdentityRequestQueue.shared.acquire(namespace)
        do {
            try Task.checkCancellation()
            let assertion: AppAttestAssertion?
            do { assertion = try await prepare(using: endpoint, payload: payload) }
            catch {
                if error is CancellationError { throw error }
                try Task.checkCancellation()
                guard failurePolicy == .allowUnauthenticated else { throw error }
                assertion = nil
            }
            try Task.checkCancellation()
            let result = try await send(assertion)
            await IdentityRequestQueue.shared.release(namespace)
            return result
        } catch {
            await IdentityRequestQueue.shared.release(namespace)
            throw error
        }
    }

    private func prepare(using endpoint: AppAttestEndpoint,
                         payload: @Sendable (String) throws -> Data) async throws -> AppAttestAssertion {
        guard await service.isSupported() else { throw AppAttestError.unsupported }
        for attempt in 0..<2 {
            do {
                var key: AppAttestKey
                if let saved = try await keyStore.load(namespace: namespace) { key = saved }
                else {
                    key = AppAttestKey(keyId: try await service.generateKey())
                    try await keyStore.save(key, namespace: namespace)
                }
                var challenge = try await endpoint.challenge(keyId: key.keyId, purpose: key.registered ? .assertion : .attestation)
                if !challenge.registered {
                    if key.deniesEnrollment(build: build, policyId: challenge.buildPolicyId, now: Date()) {
                        throw AppAttestError.server(status: 403, code: "build_not_allowed")
                    }
                    if key.registered || key.rejectedBuild != nil {
                        // Keep the old denial if key generation fails. Save the retry context
                        // with its new key before starting another enrollment.
                        let fresh = key.replacement(keyId: try await service.generateKey(), build: build,
                                                    policyId: challenge.buildPolicyId)
                        try await keyStore.save(fresh, namespace: namespace)
                        continue
                    }
                    if key.pendingAttestation == nil {
                        key.beginEnrollment(build: build)
                        key.pendingAttestation = try await service.attestKey(key.keyId, clientDataHash: hash(Data(challenge.challenge.utf8)))
                        key.pendingChallenge = challenge.challenge
                        key.pendingChallengeId = challenge.id
                        key.pendingEndpointId = endpoint.id
                        try await keyStore.save(key, namespace: namespace)
                    }
                    guard let proof = key.pendingAttestation, let pendingChallenge = key.pendingChallenge,
                          let pendingEndpointId = key.pendingEndpointId else { throw AppAttestError.invalidServerResponse }
                    // Challenges are audience scoped: finish a pending proof through its original endpoint.
                    guard let enrollmentEndpoint = endpoints[pendingEndpointId] else {
                        throw AppAttestError.pendingEnrollmentEndpointUnavailable(pendingEndpointId)
                    }
                    do {
                        try await enrollmentEndpoint.attest(keyId: key.keyId, challenge: AppAttestChallenge(challenge: pendingChallenge, registered: false, id: key.pendingChallengeId), attestation: proof)
                    } catch let denial as AppAttestBuildRejection {
                        // A legacy or previous build's proof says nothing about this installation.
                        // The consumed proof can't be retried. Allow one fresh enrollment.
                        if !AppAttestKey.sameInstallation(key.pendingBuild, build) {
                            try await keyStore.save(nil, namespace: namespace)
                            if attempt == 0 { continue }
                        } else {
                            let rejected = key.denied(by: denial.buildPolicyId, now: Date())
                            try await keyStore.save(rejected, namespace: namespace)
                        }
                        throw AppAttestError.server(status: 403, code: "build_not_allowed")
                    } catch AppAttestError.server(let status, let code)
                        where attempt == 0 && status == 401 && ["invalid_challenge", "invalid_attestation"].contains(code ?? "") {
                        // A rejection can race a committed enrollment whose response was lost.
                        // Reconcile before replacing an already attested hardware key.
                        let reconciled = try await enrollmentEndpoint.challenge(keyId: key.keyId, purpose: .assertion)
                        if !reconciled.registered {
                            let fresh = key.replacement(keyId: try await service.generateKey(), build: build,
                                                        policyId: nil)
                            try await keyStore.save(fresh, namespace: namespace)
                            continue
                        }
                    }
                }
                if !key.registered {
                    key = AppAttestKey(keyId: key.keyId)
                    key.registered = true
                    try await keyStore.save(key, namespace: namespace)
                    challenge = try await endpoint.challenge(keyId: key.keyId, purpose: .assertion)
                    guard challenge.registered else { throw AppAttestError.invalidServerResponse }
                }
                let assertion = try await service.generateAssertion(key.keyId, clientDataHash: hash(try payload(challenge.challenge)))
                return AppAttestAssertion(keyId: key.keyId, challenge: challenge.challenge, assertion: assertion, challengeId: challenge.id)
            } catch {
                if attempt == 0 && invalidKey(error) {
                    if let key = try await keyStore.load(namespace: namespace) {
                        let fresh = key.replacement(keyId: try await service.generateKey(), build: build,
                                                    policyId: nil)
                        try await keyStore.save(fresh, namespace: namespace)
                    }
                    continue
                }
                throw error
            }
        }
        throw AppAttestError.invalidServerResponse
    }

    private func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    private func invalidKey(_ error: Error) -> Bool {
        if error as? AppAttestError == .invalidKey { return true }
        #if canImport(DeviceCheck)
        if let error = error as? DCError, error.code == .invalidKey { return true }
        #endif
        return false
    }
}

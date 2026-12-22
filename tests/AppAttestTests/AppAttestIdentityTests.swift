import XCTest
import CryptoKit
@testable import AppAttest

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
private actor Device: AppAttestService {
    var supported = true
    var generated = 0, attested = 0, asserted = 0
    var invalidNextAssertion = false
    var invalidNextAttestation = false
    var hashes: [Data] = []
    func isSupported() -> Bool { supported }
    func setSupported(_ value: Bool) { supported = value }
    func invalidateNextAssertion() { invalidNextAssertion = true }
    func invalidateNextAttestation() { invalidNextAttestation = true }
    func generateKey() -> String {
        generated += 1
        return Data(repeating: UInt8(generated), count: 32).base64EncodedString()
    }
    func attestKey(_ keyId: String, clientDataHash: Data) throws -> Data {
        attested += 1
        if invalidNextAttestation { invalidNextAttestation = false; throw AppAttestError.invalidKey }
        return Data("attestation".utf8)
    }
    func generateAssertion(_ keyId: String, clientDataHash: Data) throws -> Data {
        asserted += 1
        if invalidNextAssertion { invalidNextAssertion = false; throw AppAttestError.invalidKey }
        hashes.append(clientDataHash)
        return Data("assertion".utf8)
    }
    func counts() -> [Int] { [generated, attested, asserted] }
    func assertionHashes() -> [Data] { hashes }
}

private actor MemoryStore: AppAttestKeyStore {
    var keys: [String: AppAttestKey] = [:]
    func roundTrip() throws {
        keys = try JSONDecoder().decode([String: AppAttestKey].self, from: JSONEncoder().encode(keys))
    }
    func load(namespace: String) -> AppAttestKey? { keys[namespace] }
    func save(_ key: AppAttestKey?, namespace: String) { keys[namespace] = key }
    func removeRetryBuild() {
        for (namespace, var key) in keys {
            key.policyRetry?.build = nil
            keys[namespace] = key
        }
    }
}

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
private actor Backend {
    var registered: Set<String> = []
    var challenges: [String: String] = [:]
    var challengeIDs: [String: String] = [:]
    var enrollments: [String] = []
    var count = 0
    var buildPolicyId: String?
    var denyBuild = false
    func setPolicy(_ id: String?, deny: Bool) {
        buildPolicyId = id
        denyBuild = deny
    }
    var failBeforeEnrollment = false
    var loseEnrollmentResponse = false
    var rejectCommittedEnrollment = false
    var active = 0, maxActive = 0, sendCount = 0
    var failSend = false

    func challenge(keyId: String, purpose: AppAttestChallengePurpose, audience: String) -> AppAttestChallenge {
        count += 1
        let value = "\(audience)-\(count)"
        challenges[value] = "\(audience):\(keyId):\(purpose.rawValue)"
        challengeIDs[value] = "id-\(count)"
        return AppAttestChallenge(challenge: value, registered: registered.contains(keyId), id: "id-\(count)",
                                  buildPolicyId: purpose == .attestation ? buildPolicyId : nil)
    }
    func attest(keyId: String, challenge: AppAttestChallenge, audience: String) throws {
        enrollments.append(audience)
        if failBeforeEnrollment { failBeforeEnrollment = false; throw URLError(.notConnectedToInternet) }
        guard challenges[challenge.challenge] == "\(audience):\(keyId):attestation",
              challengeIDs[challenge.challenge] == challenge.id else {
            throw AppAttestError.server(status: 401, code: "invalid_challenge")
        }
        if denyBuild {
            challenges[challenge.challenge] = nil
            if let buildPolicyId { throw AppAttestBuildRejection(buildPolicyId: buildPolicyId) }
            throw AppAttestError.server(status: 403, code: "build_not_allowed")
        }
        registered.insert(keyId)
        if rejectCommittedEnrollment { rejectCommittedEnrollment = false; throw AppAttestError.server(status: 401, code: "invalid_challenge") }
        if loseEnrollmentResponse { loseEnrollmentResponse = false; throw URLError(.networkConnectionLost) }
    }
    func send(_ proof: AppAttestAssertion?) async throws -> String {
        if let proof { XCTAssertEqual(proof.challengeId, challengeIDs[proof.challenge]) }
        sendCount += 1
        active += 1
        maxActive = max(maxActive, active)
        do { try await Task.sleep(nanoseconds: 2_000_000) }
        catch { active -= 1; throw error }
        active -= 1
        if failSend { failSend = false; throw URLError(.networkConnectionLost) }
        return proof?.keyId ?? "unsigned"
    }
    func configure(failBefore: Bool = false, loseResponse: Bool = false, failSend: Bool = false, rejectCommitted: Bool = false) {
        failBeforeEnrollment = failBefore
        loseEnrollmentResponse = loseResponse
        self.failSend = failSend
        rejectCommittedEnrollment = rejectCommitted
    }
    func reset() { registered = [] }
    func expireChallenges() { challenges = [:]; challengeIDs = [:] }
    func enrolledAudiences() -> [String] { enrollments }
    func maximumConcurrentSends() -> Int { maxActive }
    func sends() -> Int { sendCount }
}

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
final class AppAttestIdentityTests: XCTestCase {
    private func endpoint(_ backend: Backend, _ audience: String) -> AppAttestEndpoint {
        AppAttestEndpoint(id: "https://\(audience).example/auth", challenge: { keyId, purpose in
            await backend.challenge(keyId: keyId, purpose: purpose, audience: audience)
        }, attest: { keyId, challenge, _ in
            try await backend.attest(keyId: keyId, challenge: challenge, audience: audience)
        })
    }
    private func send(_ identity: AppAttestIdentity, _ endpoint: AppAttestEndpoint, _ backend: Backend,
                      policy: AppAttestFailurePolicy = .fail) async throws -> String {
        try await identity.withAssertion(using: endpoint, failurePolicy: policy,
                                        payload: { Data("test-v1\n\($0)".utf8) },
                                        send: { try await backend.send($0) })
    }

    func testBuildDenialPersistsAcrossRelaunchAndAudiencesUntilPolicyChanges() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        await backend.setPolicy("a", deny: true)
        for audience in ["gateway", "gateway", "apnw"] {
            let identity = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store)
            do {
                _ = try await send(identity, endpoint(backend, audience), backend)
                XCTFail("Rejected build sent a request")
            } catch let error as AppAttestError {
                XCTAssertEqual(error, .server(status: 403, code: "build_not_allowed"))
            }
        }
        let saved = await store.keys.values.first
        let record = try XCTUnwrap(saved)
        XCTAssertNil(record.pendingAttestation)
        XCTAssertNil(record.pendingChallenge)
        XCTAssertEqual(record.rejectedPolicyId, "a")
        let counts = await device.counts(), uploads = await backend.enrolledAudiences(), sends = await backend.sends()
        XCTAssertEqual(counts, [1, 1, 0])
        XCTAssertEqual(uploads, ["gateway"])
        XCTAssertEqual(sends, 0)

        let identity = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store)
        await backend.setPolicy("b", deny: false)
        _ = try await send(identity, endpoint(backend, "apnw"), backend)
        let updated = await device.counts()
        XCTAssertEqual(updated, [2, 2, 1])
    }

    func testBuildChangeRecoversEvenWithoutPolicyId() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        await backend.setPolicy(nil, deny: true)
        let original = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store, build: "41")
        for _ in 0..<2 {
            let result = try await send(original, endpoint(backend, "gateway"), backend, policy: .allowUnauthenticated)
            XCTAssertEqual(result, "unsigned")
        }
        let rejected = await device.counts()
        XCTAssertEqual(rejected, [1, 1, 0])
        await backend.setPolicy(nil, deny: false)
        let updated = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store, build: "42")
        _ = try await send(updated, endpoint(backend, "gateway"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [2, 2, 1])
    }

    func testLegacyPendingProofCanRecoverOnCurrentBuild() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        let keyId = await device.generateKey()
        let pending = await backend.challenge(keyId: keyId, purpose: .attestation, audience: "gateway")
        let service = endpoint(backend, "gateway")
        // The previous release saved no pendingBuild. Its proof is still live at launch.
        let legacy: [String: Any] = [
            "keyId": keyId, "registered": false, "pendingChallenge": pending.challenge,
            "pendingChallengeId": try XCTUnwrap(pending.id), "pendingEndpointId": service.id,
            "pendingAttestation": Data("old proof".utf8).base64EncodedString(),
        ]
        let key = try JSONDecoder().decode(AppAttestKey.self, from: JSONSerialization.data(withJSONObject: legacy))
        await store.save(key, namespace: "v1:4:prod:one")
        await backend.setPolicy("only-42", deny: false)
        let adapter = AppAttestEndpoint(id: service.id, challenge: { key, purpose in
            try await service.challenge(keyId: key, purpose: purpose)
        }, attest: { key, challenge, proof in
            if proof == Data("old proof".utf8) {
                throw AppAttestBuildRejection(buildPolicyId: "only-42")
            }
            try await service.attest(keyId: key, challenge: challenge, attestation: proof)
        })
        let client = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store, build: "42")
        let enrolled = try await send(client, adapter, backend)
        XCTAssertNotEqual(enrolled, keyId)
        let counts = await device.counts(), sends = await backend.sends()
        XCTAssertEqual(counts, [2, 1, 1])
        XCTAssertEqual(sends, 1)
    }

    func testPreviousBuildAndCurrentBuildDeniedOnlyReplaceOnce() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        let original = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store, build: "41")
        await backend.configure(failBefore: true)
        do {
            _ = try await send(original, endpoint(backend, "gateway"), backend)
            XCTFail("Expected interrupted enrollment")
        } catch let error as URLError { XCTAssertEqual(error.code, .notConnectedToInternet) }
        await backend.setPolicy("strict", deny: true)
        for _ in 0..<3 {
            let client = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store, build: "42")
            do {
                _ = try await send(client, endpoint(backend, "gateway"), backend)
                XCTFail("Expected denial")
            } catch AppAttestError.server(status: 403, code: "build_not_allowed") {}
        }
        let counts = await device.counts(), sends = await backend.sends()
        XCTAssertEqual(counts, [2, 2, 0])
        XCTAssertEqual(sends, 0)
    }

    func testDenialUsesVerificationPolicyAcrossRollbackAndRelaunch() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        await backend.setPolicy("A", deny: false)
        let first = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store)
        let rollout = AppAttestEndpoint(id: "gateway", challenge: { key, purpose in
            await backend.challenge(keyId: key, purpose: purpose, audience: "gateway")
        }, attest: { key, challenge, _ in
            await backend.setPolicy("B", deny: true)
            try await backend.attest(keyId: key, challenge: challenge, audience: "gateway")
        })
        do {
            _ = try await send(first, rollout, backend)
            XCTFail("Expected policy B to reject enrollment")
        } catch AppAttestError.server(status: 403, code: "build_not_allowed") {}
        let rejected = await store.keys.values.first
        XCTAssertEqual(rejected?.rejectedPolicyId, "B")
        await backend.setPolicy("A", deny: false)
        let next = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store)
        _ = try await send(next, endpoint(backend, "apnw"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [2, 2, 1])
    }

    func testSameVersionDistributionChangeReconsidersDenialButPreservesRegisteredKey() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        func client(_ executableId: Int64) throws -> AppAttestIdentity {
            try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                  build: "1.0/42/26.1.0", executableId: executableId)
        }
        await backend.setPolicy("app-store-only", deny: true)
        for _ in 0..<2 {
            do {
                _ = try await send(client(1), endpoint(backend, "gateway"), backend)
                XCTFail("Expected a TestFlight denial")
            } catch AppAttestError.server(status: 403, code: "build_not_allowed") {}
        }
        let denied = await store.keys.values.first
        let saved = try XCTUnwrap(denied)
        XCTAssertTrue(saved.deniesEnrollment(build: try XCTUnwrap(saved.rejectedBuild),
                                             policyId: "app-store-only", now: .distantFuture))
        await backend.setPolicy("app-store-only", deny: false)
        let key = try await send(client(2), endpoint(backend, "gateway"), backend)
        let retained = try await send(client(3), endpoint(backend, "apnw"), backend)
        XCTAssertEqual(key, retained)
        let counts = await device.counts()
        XCTAssertEqual(counts, [2, 2, 2])
    }

    func testIncompleteDenialMetadataAllowsBoundedRecovery() async throws {
        for missingRevision in [true, false] {
            let device = Device(), store = MemoryStore(), backend = Backend()
            let client = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                               build: "42", executableId: missingRevision ? 1 : nil)
            await backend.setPolicy(missingRevision ? nil : "store-only", deny: true)
            for _ in 0..<3 {
                do {
                    _ = try await send(client, endpoint(backend, "gateway"), backend)
                    XCTFail("Expected a denial")
                } catch AppAttestError.server(status: 403, code: "build_not_allowed") {}
            }
            let entries = await store.keys
            let (namespace, saved) = try XCTUnwrap(entries.first)
            let expiry = try XCTUnwrap(saved.rejectionExpiresAt)
            XCTAssertEqual(expiry.timeIntervalSinceNow, 86_400, accuracy: 10)
            var expired = saved
            expired.rejectionExpiresAt = .distantPast
            await store.save(expired, namespace: namespace)
            await backend.setPolicy(missingRevision ? nil : "store-only", deny: false)
            _ = try await send(client, endpoint(backend, "gateway"), backend)
            let counts = await device.counts()
            XCTAssertEqual(counts, [2, 2, 1])
        }
    }

    private func expectBuildDenial(_ client: AppAttestIdentity, _ service: AppAttestEndpoint,
                                   _ backend: Backend) async throws {
        do {
            _ = try await send(client, service, backend)
            XCTFail("Expected a build policy denial")
        } catch AppAttestError.server(status: 403, code: "build_not_allowed") {}
    }

    func testRollbackToChallengesWithoutRevisionUsesOriginalDeadline() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        func client() throws -> AppAttestIdentity {
            try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                  build: "42", executableId: 55)
        }
        await backend.setPolicy("strict", deny: true)
        try await expectBuildDenial(client(), endpoint(backend, "gateway"), backend)
        let entries = await store.keys
        let (namespace, saved) = try XCTUnwrap(entries.first)
        let expiry = try XCTUnwrap(saved.rejectionExpiresAt)
        let build = try XCTUnwrap(saved.rejectedBuild)
        XCTAssertTrue(saved.deniesEnrollment(build: build, policyId: nil, now: expiry.addingTimeInterval(-1)))
        XCTAssertFalse(saved.deniesEnrollment(build: build, policyId: nil, now: expiry))
        XCTAssertTrue(saved.deniesEnrollment(build: build, policyId: "strict", now: expiry))

        await backend.setPolicy(nil, deny: false)
        try await expectBuildDenial(client(), endpoint(backend, "apnw"), backend)
        let afterCheck = await store.load(namespace: namespace)
        XCTAssertEqual(afterCheck?.rejectionExpiresAt, expiry)
        var expired = saved
        expired.rejectionExpiresAt = .distantPast
        await store.save(expired, namespace: namespace)
        _ = try await send(client(), endpoint(backend, "apnw"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [2, 2, 1])
    }

    func testIntermittentExecutableMetadataDoesNotReplaceDeniedKeys() async throws {
        for identifiers: [Int64?] in [[123, nil, 123, nil], [nil, 123, nil, 123]] {
            let device = Device(), store = MemoryStore(), backend = Backend()
            await backend.setPolicy("strict", deny: true)
            for id in identifiers {
                let client = try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                                   build: "42", executableId: id)
                try await expectBuildDenial(client, endpoint(backend, "gateway"), backend)
            }
            let counts = await device.counts(), uploads = await backend.enrolledAudiences()
            XCTAssertEqual(counts, [1, 1, 0])
            XCTAssertEqual(uploads, ["gateway"])
        }
    }

    func testPendingProofPreservesKnownExecutableWhenMetadataDisappears() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        func client(_ id: Int64?) throws -> AppAttestIdentity {
            try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                  build: "42", executableId: id)
        }
        let service = endpoint(backend, "gateway")
        await backend.configure(failBefore: true)
        do {
            _ = try await send(client(123), service, backend)
            XCTFail("Expected an interrupted upload")
        } catch let error as URLError { XCTAssertEqual(error.code, .notConnectedToInternet) }
        await backend.setPolicy("strict", deny: true)
        try await expectBuildDenial(client(nil), service, backend)
        try await expectBuildDenial(client(123), service, backend)
        let denied = await device.counts()
        XCTAssertEqual(denied, [1, 1, 0])
        await backend.setPolicy("strict", deny: false)
        _ = try await send(client(456), service, backend)
        let recovered = await device.counts()
        XCTAssertEqual(recovered, [2, 2, 1])
    }

    func testRepeatedChallengeAndVerifierDisagreementBacksOffAcrossRelaunch() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        let skew = AppAttestEndpoint(id: "gateway", challenge: { key, purpose in
            await backend.setPolicy("A", deny: false)
            return await backend.challenge(keyId: key, purpose: purpose, audience: "gateway")
        }, attest: { key, challenge, _ in
            await backend.setPolicy("B", deny: true)
            try await backend.attest(keyId: key, challenge: challenge, audience: "gateway")
        })
        func client() throws -> AppAttestIdentity {
            try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                  build: "42", executableId: 55)
        }
        for _ in 0..<4 {
            try await expectBuildDenial(client(), skew, backend)
            try await store.roundTrip()
        }
        let counts = await device.counts(), uploads = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [2, 2, 0])
        XCTAssertEqual(uploads, ["gateway", "gateway"])
        let entries = await store.keys
        let saved = try XCTUnwrap(entries.values.first)
        let build = try XCTUnwrap(saved.rejectedBuild)
        let retry = try XCTUnwrap(saved.policyRetry?.retryAfter)
        XCTAssertTrue(saved.deniesEnrollment(build: build, policyId: "A", now: retry.addingTimeInterval(-1)))
        XCTAssertFalse(saved.deniesEnrollment(build: build, policyId: "A", now: retry))
        XCTAssertTrue(saved.deniesEnrollment(build: build, policyId: "B", now: retry))
        XCTAssertFalse(saved.deniesEnrollment(build: "42/56", policyId: "A", now: Date()))
        await backend.setPolicy("C", deny: false)
        _ = try await send(client(), endpoint(backend, "apnw"), backend)
        let recovered = await device.counts()
        XCTAssertEqual(recovered, [3, 3, 1])
    }

    func testPolicyRetrySurvivesAnInterruptedUploadAndAlternatingRevisions() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        func client() throws -> AppAttestIdentity {
            try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                  build: "42", executableId: 55)
        }
        let service = endpoint(backend, "gateway")
        await backend.setPolicy("A", deny: true)
        try await expectBuildDenial(client(), service, backend)
        await backend.setPolicy("B", deny: true)
        await backend.configure(failBefore: true)
        do {
            _ = try await send(client(), service, backend)
            XCTFail("Expected an interrupted upload")
        } catch let error as URLError { XCTAssertEqual(error.code, .notConnectedToInternet) }
        try await store.roundTrip()
        try await expectBuildDenial(client(), service, backend)
        for revision in ["A", "B", "A"] {
            await backend.setPolicy(revision, deny: true)
            try await expectBuildDenial(client(), endpoint(backend, "apnw"), backend)
        }
        let counts = await device.counts()
        XCTAssertEqual(counts, [2, 2, 0])
        let entries = await store.keys
        let (namespace, saved) = try XCTUnwrap(entries.first)
        var expired = saved
        expired.policyRetry?.retryAfter = .distantPast
        await store.save(expired, namespace: namespace)
        await backend.setPolicy("A", deny: false)
        _ = try await send(client(), service, backend)
        let recovered = await device.counts()
        XCTAssertEqual(recovered, [3, 3, 1])
    }

    func testLegacyDenialWithoutDeadlineCanRecoverWhenMetadataDisappears() throws {
        let data = Data(#"{"keyId":"old","registered":false,"rejectedBuild":"42/55","rejectedPolicyId":"A"}"#.utf8)
        let saved = try JSONDecoder().decode(AppAttestKey.self, from: data)
        XCTAssertTrue(saved.deniesEnrollment(build: "42/55", policyId: "A", now: Date()))
        XCTAssertFalse(saved.deniesEnrollment(build: "42/55", policyId: nil, now: Date()))
        XCTAssertFalse(saved.deniesEnrollment(build: "42/unknown", policyId: "A", now: Date()))
    }

    func testPolicyRetrySurvivesAnExpiredPendingChallenge() async throws {
        for legacy in [false, true] {
            let device = Device(), store = MemoryStore(), backend = Backend()
            let skew = AppAttestEndpoint(id: "gateway", challenge: { key, purpose in
                await backend.setPolicy("A", deny: false)
                return await backend.challenge(keyId: key, purpose: purpose, audience: "gateway")
            }, attest: { key, challenge, _ in
                await backend.setPolicy("B", deny: true)
                try await backend.attest(keyId: key, challenge: challenge, audience: "gateway")
            })
            func client() throws -> AppAttestIdentity {
                try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                      build: "42", executableId: 55)
            }
            try await expectBuildDenial(client(), skew, backend)
            await backend.configure(failBefore: true)
            do {
                _ = try await send(client(), skew, backend)
                XCTFail("Expected an interrupted upload")
            } catch let error as URLError { XCTAssertEqual(error.code, .notConnectedToInternet) }
            if legacy { await store.removeRetryBuild() }
            try await store.roundTrip()
            await backend.expireChallenges()
            try await expectBuildDenial(client(), skew, backend)
            let counts = await device.counts()
            XCTAssertEqual(counts, [3, 3, 0])
            try await store.roundTrip()
            for _ in 0..<3 { try await expectBuildDenial(client(), skew, backend) }
            let afterDenial = await device.counts(), sends = await backend.sends()
            XCTAssertEqual(afterDenial, counts)
            XCTAssertEqual(sends, 0)
            await backend.setPolicy("C", deny: false)
            _ = try await send(client(), endpoint(backend, "apnw"), backend)
            let recovered = await device.counts()
            XCTAssertEqual(recovered, [4, 4, 1])
        }
    }

    func testAnUpdateBeforeCreatingTheRetryProofDoesNotInheritTheCooldown() async throws {
        for legacy in [false, true] {
            let device = Device(), store = MemoryStore(), backend = Backend()
            func client(_ build: String) throws -> AppAttestIdentity {
                try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                      build: build, executableId: 55)
            }
            let service = endpoint(backend, "gateway")
            await backend.setPolicy("A", deny: true)
            try await expectBuildDenial(client("42"), service, backend)
            let entries = await store.keys
            let deniedKeyId = try XCTUnwrap(entries.values.first?.keyId)
            await backend.setPolicy("B", deny: true)
            let interrupted = AppAttestEndpoint(id: service.id, challenge: { key, purpose in
                guard key == deniedKeyId else { throw URLError(.notConnectedToInternet) }
                return await backend.challenge(keyId: key, purpose: purpose, audience: "gateway")
            }, attest: { _, _, _ in XCTFail("No upload expected before receiving a challenge") })
            do {
                _ = try await send(client("42"), interrupted, backend)
                XCTFail("Expected an interrupted challenge request")
            } catch let error as URLError { XCTAssertEqual(error.code, .notConnectedToInternet) }
            if legacy { await store.removeRetryBuild() }
            try await store.roundTrip()
            let interruptedCounts = await device.counts()
            XCTAssertEqual(interruptedCounts, [2, 1, 0])
            // B rejects the updated build, but A has never evaluated this installation.
            try await expectBuildDenial(client("43"), service, backend)
            try await store.roundTrip()
            await backend.setPolicy("A", deny: false)
            _ = try await send(client("43"), service, backend)
            let recovered = await device.counts()
            XCTAssertEqual(recovered, [3, 3, 1])
        }
    }

    func testPolicyRetrySurvivesAnInvalidHardwareKey() async throws {
        let device = Device(), store = MemoryStore(), backend = Backend()
        func client() throws -> AppAttestIdentity {
            try AppAttestIdentity(appId: "one", scope: "prod", service: device, keyStore: store,
                                  build: "42", executableId: 55)
        }
        let service = endpoint(backend, "gateway")
        await backend.setPolicy("A", deny: true)
        try await expectBuildDenial(client(), service, backend)
        let entries = await store.keys
        let deniedKeyId = try XCTUnwrap(entries.values.first?.keyId)
        await backend.setPolicy("B", deny: true)
        let interrupted = AppAttestEndpoint(id: service.id, challenge: { key, purpose in
            guard key == deniedKeyId else { throw URLError(.notConnectedToInternet) }
            return await backend.challenge(keyId: key, purpose: purpose, audience: "gateway")
        }, attest: { _, _, _ in XCTFail("No upload expected before receiving a challenge") })
        do {
            _ = try await send(client(), interrupted, backend)
            XCTFail("Expected an interrupted challenge request")
        } catch is URLError {}
        try await store.roundTrip()
        await device.invalidateNextAttestation()
        try await expectBuildDenial(client(), service, backend)
        try await store.roundTrip()
        await backend.setPolicy("A", deny: false)
        try await expectBuildDenial(client(), service, backend)
        let counts = await device.counts(), sends = await backend.sends()
        XCTAssertEqual(counts, [3, 3, 0])
        XCTAssertEqual(sends, 0)
    }

    func testOneEnrollmentAcrossGatewayAndAPNWWithDifferentChallenges() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway"), apnw = endpoint(backend, "apnw")
        let first = try await send(identity, gateway, backend)
        let second = try await send(identity, apnw, backend)
        XCTAssertEqual(first, second)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(enrollments, ["gateway"])
        let hashes = await device.assertionHashes()
        XCTAssertEqual(hashes[0], Data(SHA256.hash(data: Data("test-v1\ngateway-2".utf8))))
        XCTAssertEqual(hashes[1], Data(SHA256.hash(data: Data("test-v1\napnw-3".utf8))))
    }

    func testIdentityStateSurvivesClientRecreation() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let first = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        _ = try await send(first, endpoint(backend, "gateway"), backend)
        let second = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        _ = try await send(second, endpoint(backend, "apnw"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 2])
    }

    func testAppAndBackendScopesRemainIsolated() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        var keys: [String] = []
        for (appId, scope) in [("one", "production"), ("two", "production"), ("one", "development")] {
            let identity = try AppAttestIdentity(appId: appId, scope: scope, service: device, keyStore: store)
            keys.append(try await send(identity, endpoint(backend, "gateway"), backend))
        }
        XCTAssertEqual(Set(keys).count, 3)
        let counts = await device.counts()
        XCTAssertEqual(counts, [3, 3, 3])
    }

    func testConcurrentOriginsAndIdentityInstancesSerializeThroughTransmission() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let first = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        let second = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        let gateway = endpoint(backend, "gateway"), apnw = endpoint(backend, "apnw")
        async let one = first.withAssertion(using: gateway, payload: { Data($0.utf8) }, send: { try await backend.send($0) })
        async let two = second.withAssertion(using: apnw, payload: { Data($0.utf8) }, send: { try await backend.send($0) })
        let keys = try await [one, two]
        XCTAssertEqual(keys[0], keys[1])
        let counts = await device.counts(), concurrency = await backend.maximumConcurrentSends()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(concurrency, 1)
    }

    func testPendingEnrollmentResumesThroughItsOriginalAudience() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(failBefore: true)
        do {
            _ = try await send(identity, endpoint(backend, "gateway"), backend)
            XCTFail("Expected interrupted enrollment")
        } catch let error as URLError { XCTAssertEqual(error.code, .notConnectedToInternet) }
        _ = try await send(identity, endpoint(backend, "apnw"), backend)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [1, 1, 1])
        XCTAssertEqual(enrollments, ["gateway", "gateway"])
    }

    func testLostEnrollmentResponseRecoversThroughAnotherAudience() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(loseResponse: true)
        do {
            _ = try await send(identity, endpoint(backend, "gateway"), backend)
            XCTFail("Expected lost response")
        } catch let error as URLError { XCTAssertEqual(error.code, .networkConnectionLost) }
        _ = try await send(identity, endpoint(backend, "apnw"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 1])
    }

    func testRejectedCommittedEnrollmentIsReconciledWithoutReplacingTheKey() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(rejectCommitted: true)
        _ = try await send(identity, endpoint(backend, "gateway"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 1])
    }

    func testExpiredPendingEnrollmentIsReplacedOnlyAfterCheckingServerRegistration() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(failBefore: true)
        do { _ = try await send(identity, endpoint(backend, "gateway"), backend); XCTFail("Expected network error") }
        catch is URLError {}
        await backend.expireChallenges()
        _ = try await send(identity, endpoint(backend, "apnw"), backend)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [2, 2, 1])
        XCTAssertEqual(enrollments, ["gateway", "gateway", "apnw"])
    }

    func testPendingEnrollmentSurvivesRelaunchWithoutSendingProofToAnotherAudience() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let first = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        await backend.configure(failBefore: true)
        do { _ = try await send(first, endpoint(backend, "gateway"), backend); XCTFail("Expected network error") }
        catch is URLError {}
        let relaunched = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        do { _ = try await send(relaunched, endpoint(backend, "apnw"), backend); XCTFail("Expected original endpoint requirement") }
        catch let error as AppAttestError {
            XCTAssertEqual(error, .pendingEnrollmentEndpointUnavailable("https://gateway.example/auth"))
        }
        _ = try await send(relaunched, endpoint(backend, "gateway"), backend)
        _ = try await send(relaunched, endpoint(backend, "apnw"), backend)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(enrollments, ["gateway", "gateway"])
    }

    func testServerKeyLossAndInvalidDeviceKeysRecover() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway")
        _ = try await send(identity, gateway, backend)
        await backend.reset()
        _ = try await send(identity, gateway, backend)
        await device.invalidateNextAssertion()
        _ = try await send(identity, gateway, backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [3, 3, 4])
    }

    func testFallbackDoesNotRetryFailedSignedSendsAndReleasesTheQueue() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway")
        await backend.configure(failSend: true)
        do { _ = try await send(identity, gateway, backend, policy: .allowUnauthenticated); XCTFail("Expected send failure") }
        catch let error as URLError { XCTAssertEqual(error.code, .networkConnectionLost) }
        let sentAfterFailure = await backend.sends()
        XCTAssertEqual(sentAfterFailure, 1)
        _ = try await send(identity, gateway, backend)
        let sentAfterRecovery = await backend.sends()
        XCTAssertEqual(sentAfterRecovery, 2)
    }

    func testUnsupportedDevicesHonorFallbackAndStrictPolicies() async throws {
        let device = Device(), backend = Backend()
        await device.setSupported(false)
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway")
        let result = try await send(identity, gateway, backend, policy: .allowUnauthenticated)
        XCTAssertEqual(result, "unsigned")
        do { _ = try await send(identity, gateway, backend); XCTFail("Expected unsupported-device error") }
        catch let error as AppAttestError { XCTAssertEqual(error, .unsupported) }
        let sends = await backend.sends(), counts = await device.counts()
        XCTAssertEqual(sends, 1)
        XCTAssertEqual(counts, [0, 0, 0])
    }
}

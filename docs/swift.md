# Shared Swift identity

This repository also provides the `AppAttest` Swift package. Its
`AppAttestIdentity` owns a persistent Apple key and enrollment state. Service
clients supply their public challenge/enrollment routes and exact request
payload; the private Worker remains accessible only through service bindings.

Pass the same identity to GatewayClient and APNWProvisioningClient:

```swift
import SwiftGateway
import APNW

let identity = try AppAttestIdentity(
    appId: "chain_of_custody",
    scope: "twodayslate.production"
)
let gateway = try GatewayClient(
    gateway: URL(string: "https://gateway.example.com")!,
    appId: identity.appId,
    identity: identity
)
let notifications = try APNWProvisioningClient(
    baseURL: URL(string: "https://apnw.example.com")!,
    identity: identity,
    environment: .production
)
```

Both services must bind to the same shared Worker/database and the app registry
must permit both `gateway` and `apnw` audiences. Whichever service enrolls first
registers the key once. Each service still issues its own single-use challenge
and validates the payload for its operation. APNW also applies its distribution
and signed fraud-receipt policy before provisioning a channel.

Use a stable scope for one trusted backend and environment. Development and
production need different scopes and separate Worker databases. Logical app IDs
also separate key state. Sharing applies within one app installation; keys are
not shared between different apps or devices. GatewayClient's default identity
remains scoped to its gateway origin unless an identity is supplied explicitly.

## Persistence and ordering

The default Keychain store uses
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. It stores the Apple key ID,
enrollment status, and any pending enrollment proof. The hardware private key
stays with Apple's App Attest service. Recreating clients with the same scope
and app ID reuses the stored key.

The identity serializes enrollment, assertion generation, and transmission per
scope/app ID within the process, including separate identity instances. For a
streaming response, return from the send closure after response headers arrive.
This preserves global assertion-counter ordering across service audiences.
Use the main app for App Attest; this queue does not coordinate separate
processes or extensions.

A lost enrollment response does not immediately replace the key. Pending
proofs retain their original endpoint and optional challenge ID, and are retried
through that endpoint. After relaunch, if another service is used first while
enrollment is still pending, the identity throws
`pendingEnrollmentEndpointUnavailable`; use the original client to resume.
Server registration loss, an expired pending challenge, or Apple's invalid-key
error triggers bounded key recovery. Ordinary network failures preserve state.

A 403 `build_not_allowed` clears the consumed proof. If the proof came from a
previous installation or an older client that didn't record the build, the
identity allows one fresh enrollment. For a current proof, it saves the denial
and checks registration on subsequent requests. The default failure policy
propagates a denial without sending a protected request.

An app or OS version change permits fresh enrollment. The local APFS content
identifier can also detect executable replacements, such as switching from
TestFlight to the App Store with unchanged version numbers. Both identifiers
must be available and different to establish a replacement. The identifier
stays on the device and has no role in server verification. Registered keys
remain usable across updates.

When a challenge advertises a different policy revision, the identity allows
one immediate enrollment attempt. If either of those two revisions rejects it,
the client waits an hour before trying the alternate revision again. This limit
survives relaunches and interrupted uploads. A third revision can be tried
immediately. A challenge matching the rejecting revision stays blocked while
the installation and policy are known to match.

The retry history belongs to the installation that started the attempt. If the
app or OS changes before a pending key creates its proof, the new installation
does not inherit that history. Replacing an expired pending challenge or an
invalid hardware key retains the history for the same installation, so a later
denial still starts the one-hour cooldown. Older stored records use the build
of their pending proof or denial when available. Without that evidence, the
client allows one fresh attempt.

If the executable identifier or either policy revision is unavailable, the
client can retry after 24 hours from the denial. Registration checks do not
restart the timer. Older records without a deadline allow one fresh attempt
when the comparison is incomplete.

## Other service adapters

`AppAttestEndpoint` takes a stable endpoint ID and asynchronous challenge and
attestation closures. Challenge adapters return the exact UTF-8 challenge used
by the shared Worker and may attach a service-specific challenge ID.
Forward the optional `buildPolicyId` from enrollment challenges. For a 403
`build_not_allowed`, throw `AppAttestBuildRejection(buildPolicyId: revision)`
using the revision on the **denial response**. The policy may have changed
since the challenge. Legacy `AppAttestError.server(status: 403, code: "build_not_allowed")`
errors still work with the 24-hour fallback. The caller receives the same
`AppAttestError.server` in either case.

```swift
let result = try await identity.withAssertion(
    using: endpoint,
    payload: { challenge in /* exact canonical bytes */ Data(challenge.utf8) },
    send: { proof in
        // Attach proof.keyId, proof.challenge, proof.assertion and, if needed,
        // proof.challengeId to the service request. Return its response.
        try await sendRequest(proof)
    }
)
```

The identity hashes the payload with SHA-256 before asking Apple to generate
the assertion. The server must bind those same bytes to its operation. See the
gateway and APNW adapters for their complete wire formats.

The default failure policy is `.fail`. `.allowUnauthenticated` calls the send
closure with `nil` only when preparation fails; it never retries a failed signed
send. Cancellation always propagates. APNW uses `.fail`; gateway's rollout
policy permits unsigned traffic while its server policy remains in observation.
Unsupported devices and simulators cannot produce App Attest proofs. Gateway
developer credentials remain a separate, app-scoped development option.

## Verification

Run `swift test -Xswiftc -strict-concurrency=complete` on macOS. Tests inject
`AppAttestService` and `AppAttestKeyStore` implementations and cover sharing,
ordering, persistence, audience-specific recovery, and failure policies. A
signed host app on a supported physical device is still required to verify
live Apple enrollment and entitlements.

# App Attest

Shared Apple App Attest verification for Cloudflare Workers. Gateway and APNW
can call the same private Worker through service bindings. The service owns app
identities, developer credentials, enrollment, challenges, and assertion counters.
Each caller owns its request format, service permissions, and rollout policy.

Uses `node-app-attest` for Apple's certificate chain and assertion verification.
Requires Node 24+ for development and the Workers `nodejs_compat` flag at runtime.

## Configuration

Set `APP_ATTEST_APPS` to a JSON object keyed by your logical app identifiers:

```json
{
  "app-one": {
    "appleAppIds": ["TEAM123456.com.example.one"],
    "audiences": ["gateway", "apnw"]
  },
  "app-two": {
    "appleAppIds": ["TEAM123456.com.example.two"],
    "audiences": ["gateway"]
  }
}
```

An Apple App ID is the App ID prefix followed by the bundle identifier. Register
every platform identity belonging to that logical app. Development attestations
are rejected by default; set `allowDevelopmentEnvironment: true` on an app in a
separate development deployment when needed. Physical devices are required for
App Attest. Developer credentials support simulators and local development.

Store `APP_ATTEST_DEVELOPER_KEYS` as a Worker secret containing JSON:

```json
{"app-one":["<random credential with at least 32 characters>"]}
```

Keys authenticate only that app, within its allowed audiences. An array permits
rotation. Remove old keys after clients migrate. Keep credentials out of release
binaries. Omitting this secret disables developer authentication. App registrations
can be a variable or secret; malformed configuration returns HTTP 503.

### Apple verification policy

For native macOS, put the App ID prefix and **signing identifier** in
`appleAppIds`, and list that same identity in `macOSAppIds`. Use distinct
identities for platforms that require different policies. The server requires
Apple's SIP and Full Security ACL for each listed Mac identity. An iOS
certificate can also contain the ACL extension, with a different value.

The receipt identifies the app by team ID and bundle ID. If that differs from
the registered identity, add a `receiptAppIds` entry keyed by the full registered
identity. The Worker checks the receipt against that exact value. Unmapped
identities use their registered value. The mapping only affects receipt checks.

This example uses a separate Mac signing identifier and requires both Apple
build properties.

```json
{
  "app-one": {
    "appleAppIds": ["TEAM123456.com.example.one", "TEAM123456.com.example.one.mac"],
    "macOSAppIds": ["TEAM123456.com.example.one.mac"],
    "receiptAppIds": {
      "TEAM123456.com.example.one.mac": "TEAM123456.com.example.one"
    },
    "audiences": ["gateway", "apnw"],
    "authenticatorExtensions": {
      "required": true,
      "allowedValidationCategories": [2, 4, 6],
      "allowedBundleVersions": ["41", "42"]
    }
  }
}
```

The default accepts older clients without the optional extensions. When present,
a version must be nonempty and a distribution category must be TestFlight (2),
App Store (4), enterprise/ad hoc (5) or Developer ID (6). Development attestations
also allow a development signature (3). A configured list replaces the default
and requires its field. `required` requires both. If any bundle version in the
allowlist is blank, the Worker returns HTTP 503, including on health checks.

The Worker checks the build at enrollment and on each signed assertion. It keeps
the enrollment build as historical evidence. After an update, an allowed build
can use the existing key and counter even if the original build has left the
allowlist. Keep older builds on the list for as long as they should be able to
send requests.

The Worker verifies the credential chain and validity dates, then independently
checks the signed CMS receipt against Apple's G3 root, the attested certificate,
App ID, challenge hash, environment when present, type, creation time and expiry.
It saves the verified receipt in D1 with the enrollment. Subsequent fraud metric
refreshes are outside this service. See [Apple's receipt verification guide](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk).

## Deploy

1. Run `npm ci`.
2. Create a dedicated D1 database with `npx wrangler d1 create app_attest` and
   replace the production database ID in `wrangler.toml`.
3. Configure production `APP_ATTEST_APPS` in `wrangler.toml`. The production
   registry includes Chain of Custody (`C6L3992RFB.com.twodayslate.coc`) for the
   `gateway` and `apnw` audiences. Development attestations remain disabled.
   Optional `APP_ATTEST_DEVELOPER_KEYS` belong in a Worker secret, set with
   `npx wrangler secret put APP_ATTEST_DEVELOPER_KEYS --env production`.
4. Run `npm run deploy`; it applies production D1 migrations before uploading.
   Deploy callers after this Worker exists.

Cloudflare Workers Builds owns automatic production deployment. Connect
`twodayslate/app-attest` to Worker `app-attest` with production branch `main`,
root `/`, build command `npm run typecheck && npm test`, and deploy command
`npm run deploy`. Disable Preview builds so branches cannot deploy with the
production database. Use Node 24 or later and a build token with Workers
deployment and D1 edit permissions. GitHub Actions runs validation only; no
Cloudflare credentials need to be stored in GitHub for this repository.

Apply migrations through `0003_verified_receipts.sql` before sending traffic.
Existing keys keep their counters. The migration leaves historical evidence
unverified. It cannot reconstruct a fresh receipt or a missing platform policy.

The production Worker is named `app-attest`; development is
`app-attest-development`. Create/configure a separate development database and
secrets when using the development deployment. There are no public routes,
workers.dev endpoint, or preview URLs. Keep this Worker accessible only through
bindings in your Cloudflare account. Service bindings, not client-supplied
headers, establish the caller trust boundary.

For local work, put JSON values in `.dev.vars`, apply the local D1 migration,
and run this Worker alongside your caller with Wrangler's multi-Worker dev mode.
For example, from the gateway checkout:

```sh
npx wrangler dev -c wrangler.toml -c ../app-attest/wrangler.toml
```

The gateway's development binding targets `app-attest-development`. Local tests
run isolated Workers and D1 databases without Cloudflare or Apple credentials.

## Call from another Worker

Add a binding to the caller's Wrangler configuration:

```toml
[[services]]
binding = "APP_ATTEST"
service = "app-attest"
```

Repeat under `[[env.production.services]]` if the caller uses a named production
environment; service bindings are not inherited. Set the appropriate development
service name in local configuration.

```ts
const response = await env.APP_ATTEST.fetch("https://app-attest/v1/verify", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    appId,
    audience: "apnw", // Trusted server constant, never taken from client input.
    keyId,
    challenge,
    assertion,
    payload: canonicalRequestPayload,
  }),
});
const identity = await response.json();
// Require response.ok, identity.ok === true, the expected appId/audience,
// and the expected authentication method before granting access.
```

Use `audience: "gateway"` for gateway. APNW can bind to the same service and use
its own request format and permissions. No gateway-specific host, routing header,
or service policy is required by this Worker. The gateway exposes enrollment
endpoints to Swift clients and constructs their canonical request payload itself.
Swift clients do not need the shared Worker's address or audience.

The binding API is HTTP JSON so callers do not need a runtime SDK. TypeScript
interfaces are exported as `@twodayslate/app-attest/types` when installed from
this repository. `./worker` exports the source for integration test builds.

## Binding API, version 1

All operations use POST, JSON, and return `Cache-Control: no-store`. Common input
is `{appId, audience}`. Callers must supply the audience themselves and check the
app's local permissions before proxying or performing protected actions.

| Path | Additional input | Success |
| --- | --- | --- |
| `/v1/challenge` | `keyId`, `purpose` (`attestation` or `assertion`) | `{ok:true, challenge, registered, keyStatus, expiresIn:300}` |
| `/v1/attest` | `keyId`, `challenge`, base64 `attestation` | `{ok:true}` |
| `/v1/verify` | `keyId`, `challenge`, base64 `assertion`, UTF-8 `payload` | `{ok:true, appId, audience, method:"app_attest", appleAppId, environment}` |
| `/v1/verify` | `developerKey` instead of proof fields | `{ok:true, appId, audience, method:"developer_key"}` |
| `/v1/key` | `keyId` | `{ok:true, appId, audience, appleAppId, environment, publicKey, signCount, evidence}` |
| `/v1/health` | none | `{ok:true}` after configuration and D1 readiness checks |

Proof verification also returns `signCount`. For binary client data, supply
canonical base64 `payloadBase64` instead of `payload`. The Worker verifies those
exact bytes without a UTF-8 conversion. Supplying both forms is rejected.

`/v1/key` exposes the public key and original enrollment evidence only through
the private binding, within the app's allowed audiences. Evidence contains
`attestation` and `client_data_hash` as base64 plus the trusted enrollment time
`attested_at` in Unix milliseconds. A service such as APNW can apply its own
distribution and fraud policy to an enrollment made through gateway. Evidence is
stored atomically with enrollment. Do not log it or expose it through a public
wrapper.

`/v1/health` is private and checks service configuration and the required
database tables and columns without authenticating an app.

`keyId` is Apple's canonical base64 identifier for a 32-byte key. The device
passes SHA-256 of the challenge's UTF-8 bytes to `attestKey`. For assertions it
passes SHA-256 of the exact payload's UTF-8 bytes to `generateAssertion`.

The caller constructs `payload` from the actual request, never from a client
claim about what was signed. Include a format version, app, challenge, method,
path/query, authorization-relevant headers, and a digest of the exact body.
Return challenges to the client, let the client reproduce that same format, and
send its assertion together with the server-constructed payload to `/v1/verify`.
For `payload`, use LF-separated lines beginning with version, app ID and
challenge, or a JSON object with a top-level `challenge` and matching `appId` if
supplied. For binary `payloadBase64`, put the UTF-8 challenge first, followed by
the request digest. Base64 of either supported text format is also accepted.
Supply only one payload field. The Worker checks the challenge against the
signed data. The caller remains responsible for including the actual request.

Text payloads are limited to 64,000 UTF-16 code units, whether sent directly or
as base64. Binary payloads are limited to 64,000 decoded bytes. The full JSON
request must fit within 128,000 UTF-16 code units, including any base64 expansion.
Attestation and assertion blobs each have a separate limit of 48,000 base64
characters. All base64 fields use canonical encoding.

Failures are `{ok:false, code}` with HTTP 400 for malformed input, 401 for failed
authentication, 403 for an excluded build, 413 for oversized input, and 503 for configuration/storage/service
failures. Examples include `unknown_app`, `audience_not_allowed`, `unknown_key`,
`invalid_challenge`, `invalid_attestation`, `invalid_assertion`,
`invalid_developer_key`, and `invalid_counter`. Any non-success must remain a
failure in an enforced caller; never interpret a 503 as verified identity.

A verified enrollment or assertion can return HTTP 403 `build_not_allowed`.
The key and verified evidence remain registered. The response includes
`registered: true` and the rejecting `buildPolicyId`. Forward these fields.
A policy-denied enrollment commits atomically before the denial is returned.
Every protected operation still requires an allowed current signed proof.
Attestation challenges also return `buildPolicyId`, an opaque revision shared
across audiences. Policy can change between challenge and verification. Record
the revision on the **denial** and compare it with future challenges. The
revision grants no access.

## State and rollout

Challenges last five minutes and are bound to app, audience, key, and purpose.
Consumption is atomic. Enrollment is shared across audiences for the same
app/key; counters advance atomically across all callers. Re-enrollment never
resets an existing counter. Serializing signing and sending requests per key
avoids legitimate concurrent assertions arriving out of counter order. Separate
keys per caller are also supported.

Removing an Apple identity or disabling development attestations immediately
makes matching stored keys unusable. Removing an audience revokes that app's
access to that caller. Database records are not automatically deleted by these
configuration changes.

The service always reports verification truth. Backwards compatibility belongs
to the caller: keep its policy in observation mode, collect migration metrics,
then enforce per service or globally when apps have migrated. Legacy clients need
not contact this Worker. Developer credentials do not prove device authenticity.

### Enrollment recovery

Keep the key ID, original audience, challenge and attestation together until
enrollment is confirmed. D1 commits registration, evidence, verified receipt and
challenge consumption atomically. A failed write rolls back the operation and
leaves the original proof retryable until its five-minute expiry.

After an ambiguous result, check shared registration before replacing a key.
Finish pending enrollment through its original audience. A lost response can be
recovered through either service once the shared registration exists.

A build policy denial preserves authentic enrollment. Use the existing key for
future assertions and enforce current policy on every protected operation.
`registered` reports whether the shared record exists. `keyStatus` distinguishes
`unknown`, `registered`, and `revoked`. Revocation denies use without causing
an automatic replacement.

Service-specific receipt freshness is separate. APNW returns
`serviceStatus: "receipt_expired"` while leaving shared registration intact.
Its Swift client reports `enrollmentRenewalRequired`. If fresh evidence requires
a new key, explicitly reset the shared identity and enroll once through either
service. Both services then reuse the replacement. Ordinary policy changes and
app updates need no new hardware key.

Never automatically replay a protected business operation. The on-device
implementation lives in [AppServices](https://github.com/twodayslate/app-services-swift),
which includes the identity shared by Gateway and APNW. See its
[identity and recovery documentation](https://github.com/twodayslate/app-services-swift/blob/main/docs/app-attest.md)
for persistence and reset behavior. This repository contains only the Worker
service. Clients and services integrate through the versioned `/v1` HTTP API;
Swift package releases do not need to track Worker commits. Keep `/v1` request
and response semantics backwards compatible, and introduce a new API version
for breaking changes.

## Validation

```sh
npm run typecheck
npm test
```

The test command compiles a strict NodeNext consumer of both package exports, runs
the bundled Worker in Workerd with local D1, and checks policy and receipt
handling in Node. Tests cover production and development attestations,
receipt signatures and freshness, distinct signing and receipt identities,
certificate dates, Apple assertion flags, app upgrades, challenge binding, scope,
atomic counters, concurrent enrollment, verifier and D1 outages, and retries.
Live enrollment still requires a signed host app with the App Attest capability
on a supported physical Apple device.

References: [Apple server verification](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server),
[Cloudflare service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/).

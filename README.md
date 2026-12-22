# App Attest

Shared Apple App Attest verification for Cloudflare Workers. Gateway and APNW
can call the same private Worker through service bindings. The service owns app
identities, developer credentials, enrollment, challenges, and assertion counters.
Each caller owns its request format, service permissions, and rollout policy.

Uses `node-app-attest` for Apple's certificate chain and assertion verification.
Requires Node 24+ for development and the Workers `nodejs_compat` flag at runtime.

## Configuration

The repository also provides the `AppAttest` Swift package for one persistent
identity shared by gateway and APNW. See [Swift identity and recovery](docs/swift.md).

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

## Deploy

1. Run `npm ci`.
2. Create a dedicated D1 database with `npx wrangler d1 create app_attest` and
   replace the production database ID in `wrangler.toml`.
3. Set production `APP_ATTEST_APPS` and, optionally, `APP_ATTEST_DEVELOPER_KEYS`
   using `npx wrangler secret put NAME --env production` (enter JSON at the prompt).
4. Apply `npx wrangler d1 migrations apply app_attest --remote --env production`.
5. Run `npm run deploy`. Deploy callers after this Worker exists.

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
The Swift package does not need the shared Worker's address or audience.

The binding API is HTTP JSON so callers do not need a runtime SDK. TypeScript
interfaces are exported as `@twodayslate/app-attest/types` when installed from
this repository. `./worker` exports the source for integration test builds.

## Binding API, version 1

All operations use POST, JSON, and return `Cache-Control: no-store`. Common input
is `{appId, audience}`. Callers must supply the audience themselves and check the
app's local permissions before proxying or performing protected actions.

| Path | Additional input | Success |
| --- | --- | --- |
| `/v1/challenge` | `keyId`, `purpose` (`attestation` or `assertion`) | `{ok:true, challenge, registered, expiresIn:300}` |
| `/v1/attest` | `keyId`, `challenge`, base64 `attestation` | `{ok:true}` |
| `/v1/verify` | `keyId`, `challenge`, base64 `assertion`, UTF-8 `payload` | `{ok:true, appId, audience, method:"app_attest", appleAppId, environment}` |
| `/v1/verify` | `developerKey` instead of proof fields | `{ok:true, appId, audience, method:"developer_key"}` |
| `/v1/key` | `keyId` | `{ok:true, appId, audience, appleAppId, environment, publicKey, signCount, evidence}` |
| `/v1/migrate-key` | `keyId`, `appleAppId`, PEM `publicKey`, `environment`, `signCount` | `{ok:true}` |
| `/v1/health` | none | `{ok:true}` after configuration and D1 readiness checks |

Proof verification also returns `signCount`. For binary client data, supply
canonical base64 `payloadBase64` instead of `payload`. The Worker verifies those
exact bytes without a UTF-8 conversion. Supplying both forms is rejected.

`/v1/key` exposes the public key and original enrollment evidence only through
the private binding, within the app's allowed audiences. Evidence contains
`attestation` and `client_data_hash` as base64 plus the trusted enrollment time
`attested_at` in Unix milliseconds. A service such as APNW can apply its own
distribution and fraud policy to an enrollment made through gateway. Evidence is
stored atomically with enrollment; preexisting/imported keys may have `null`
evidence. Do not log it or expose it through a public wrapper.

`/v1/migrate-key` is available only to audiences explicitly listed in the app's
optional `migrationAudiences` array, such as `["apnw"]`. A caller must provide
material from its previously verified server-side records, never an HTTP client.
Only a P-256 public key and an allowed Apple identity/environment are accepted.
Imports never lower the counter or replace existing identity/key material.
Omit this permission for fresh deployments, and retain it while dormant legacy
installations still need migration. `/v1/health` is private and checks service
configuration and database access without authenticating an app.

`keyId` is Apple's canonical base64 identifier for a 32-byte key. The device
passes SHA-256 of the challenge's UTF-8 bytes to `attestKey`. For assertions it
passes SHA-256 of the exact payload's UTF-8 bytes to `generateAssertion`.

The caller constructs `payload` from the actual request, never from a client
claim about what was signed. Include a format version, app, challenge, method,
path/query, authorization-relevant headers, and a digest of the exact body.
Return challenges to the client, let the client reproduce that same format, and
send its assertion together with the server-constructed payload to `/v1/verify`.
Payload strings are limited to 64,000 UTF-16 code units; JSON request bodies to
128,000. Attestation/assertion blobs use canonical base64, limited to 48,000
characters. Decode failures are rejected.

Failures are `{ok:false, code}` with HTTP 400 for malformed input, 401 for failed
authentication, 413 for oversized input, and 503 for configuration/storage/service
failures. Examples include `unknown_app`, `audience_not_allowed`, `unknown_key`,
`invalid_challenge`, `invalid_attestation`, `invalid_assertion`,
`invalid_developer_key`, and `invalid_counter`. Any non-success must remain a
failure in an enforced caller; never interpret a 503 as verified identity.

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

## Validation

```sh
npm run typecheck
npm test
```

Tests run the bundled Worker in Workerd with real D1 operations. They cover the
public Apple production attestation fixture, exact payload verification, app and
audience scope, expiration, replay rejection, atomic counters, developer keys,
and configuration failures. Live enrollment still requires a signed host app
with the App Attest capability on a supported physical Apple device.

References: [Apple server verification](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server),
[Cloudflare service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/).

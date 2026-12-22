import { createHash, timingSafeEqual } from "node:crypto";
import { readConfig } from "./config.js";
import { attest, assertRequest, textBindsChallenge, decodeBase64 } from "./apple.js";
import { AuthStore } from "./store.js";
import { buildPolicyId } from "./policy.js";
import { InvalidProof } from "./proof.js";
import type { AppRegistration, Env, Failure, VerificationCode } from "./types.js";

function json(value: object, status = 200): Response {
  return Response.json(value, { status, headers: { "Cache-Control": "no-store" } });
}

function failure(code: VerificationCode, status = 401): Response {
  return json({ ok: false, code } satisfies Failure, status);
}

function validDeveloperKey(value: string, keys: string[]): boolean {
  if (!value || value.length > 4096) return false;
  const hash = createHash("sha256").update(value).digest();
  let valid = false;
  for (const key of keys) {
    const matches = timingSafeEqual(hash, createHash("sha256").update(key).digest());
    valid = matches || valid;
  }
  return valid;
}

// The key survives app updates. Build policy applies to the signed proof in
// attest() or assertRequest(), never to the build recorded when the key enrolled.
function accepted(key: Awaited<ReturnType<AuthStore["key"]>>, app: AppRegistration): boolean {
  return key !== null && app.appleAppIds.includes(key.apple_app_id) &&
    (key.environment === "production" || app.allowDevelopmentEnvironment === true) &&
    (!app.macOSAppIds?.includes(key.apple_app_id) || key.mac_policy_verified === 1);
}

const maxRequestChars = 128_000;
const maxPayloadLength = 64_000;

function readPayload(body: Record<string, unknown>, challenge: string) {
  if (body.payloadBase64 === undefined) {
    if (typeof body.payload !== "string" || body.payload.length > maxPayloadLength) throw new Error("Invalid payload");
    return { bytes: Buffer.from(body.payload, "utf8"), text: body.payload };
  }
  if (body.payload !== undefined || typeof body.payloadBase64 !== "string") throw new Error("Invalid payload");

  // The JSON limit bounds the encoded transport. Apply the payload limit to
  // decoded bytes for binary data, or to UTF-16 code units for either text transport.
  const bytes = decodeBase64(body.payloadBase64, maxRequestChars);
  const prefix = Buffer.from(challenge);
  if (prefix.length && bytes.subarray(0, prefix.length).equals(prefix)) {
    if (bytes.length > maxPayloadLength) throw new Error("Invalid binary payload");
    return { bytes, text: null };
  }
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  if (text.length > maxPayloadLength) throw new Error("Invalid text payload");
  return { bytes, text };
}

async function handle(request: Request, env: Env): Promise<Response> {
  const operation = new URL(request.url).pathname;
  if (request.method !== "POST" || !["/v1/challenge", "/v1/attest", "/v1/verify", "/v1/key", "/v1/health"].includes(operation)) {
    return new Response("Not found", { status: 404 });
  }
  let config;
  try { config = readConfig(env); }
  catch { return failure("auth_configuration_invalid", 503); }

  if (operation === "/v1/health") {
    await env.DB.batch([
      env.DB.prepare("SELECT app_id,key_id,apple_app_id,public_key,environment,sign_count FROM app_attest_keys LIMIT 0"),
      env.DB.prepare("SELECT challenge,app_id,audience,key_id,purpose,expires_at FROM app_attest_challenges LIMIT 0"),
      env.DB.prepare(`SELECT app_id,key_id,attestation,client_data_hash,attested_at,receipt,
        validation_category,bundle_version,mac_policy_verified FROM app_attest_evidence LIMIT 0`),
    ]);
    return json({ ok: true });
  }

  let body: Record<string, unknown>;
  try {
    const text = await request.text();
    if (text.length > maxRequestChars) return failure("invalid_request", 413);
    body = JSON.parse(text);
    if (!body || typeof body !== "object" || Array.isArray(body) || typeof body.appId !== "string" ||
      typeof body.audience !== "string") throw new Error("Invalid request");
  } catch { return failure("invalid_request", 400); }

  const appId = body.appId as string;
  const audience = body.audience as string;
  const app = Object.hasOwn(config.apps, appId) ? config.apps[appId] : undefined;
  if (!app) return failure("unknown_app");
  if (!app.audiences.includes(audience)) return failure("audience_not_allowed");
  const store = new AuthStore(env.DB);

  if (operation === "/v1/verify" && body.developerKey !== undefined) {
    if (typeof body.developerKey !== "string") return failure("invalid_request", 400);
    return validDeveloperKey(body.developerKey, config.developerKeys[appId] ?? [])
      ? json({ ok: true, appId, audience, method: "developer_key" }) : failure("invalid_developer_key");
  }

  if (operation === "/v1/verify" && body.keyId === undefined && body.assertion === undefined && body.challenge === undefined) {
    return failure("missing");
  }
  const keyId = body.keyId;
  try {
    if (typeof keyId !== "string" || decodeBase64(keyId).length !== 32) throw new Error("Invalid key ID");
  } catch { return failure(operation === "/v1/verify" ? "invalid_assertion" : "invalid_request", 400); }

  // An enrollment only needs a live challenge. The conditional key insert handles conflicts.
  const key = operation === "/v1/attest" ? null : await store.key(appId, keyId as string);
  if (operation === "/v1/key") {
    if (!accepted(key, app) || !key) return failure("unknown_key");
    return json({ ok: true, appId, audience, appleAppId: key.apple_app_id, environment: key.environment,
      publicKey: key.public_key, signCount: key.sign_count, evidence: await store.evidence(appId, keyId as string) });
  }
  if (operation === "/v1/challenge") {
    if (body.purpose !== "attestation" && body.purpose !== "assertion") return failure("invalid_request", 400);
    return json({
      ok: true, challenge: await store.challenge(appId, audience, keyId as string, body.purpose),
      registered: key !== null, keyStatus: key === null ? "unknown" : accepted(key, app) ? "registered" : "revoked",
      expiresIn: 300,
      ...(body.purpose === "attestation" && { buildPolicyId: buildPolicyId(app.authenticatorExtensions) }),
    });
  }

  if (typeof body.challenge !== "string" || body.challenge.length > 100) return failure("invalid_request", 400);
  if (operation === "/v1/attest") {
    if (typeof body.attestation !== "string") return failure("invalid_request", 400);
    if (!await store.canEnroll(body.challenge, appId, audience, keyId as string)) return failure("invalid_challenge");
    let verified;
    try { verified = await attest(app, keyId as string, body.challenge, body.attestation); }
    catch (error) {
      if (!(error instanceof InvalidProof)) throw error;
      const consumed = await store.consume(body.challenge, appId, audience, keyId as string, "attestation");
      if (!consumed) return failure("invalid_challenge");
      return failure("invalid_attestation");
    }
    const result = await store.enroll(body.challenge, appId, audience, body.attestation, verified);
    if (result !== "ok") return failure(result);
    return verified.buildAllowed ? json({ ok: true }) : json({
      ok: false, code: "build_not_allowed", registered: true,
      buildPolicyId: buildPolicyId(app.authenticatorExtensions),
    } satisfies Failure, 403);
  }

  if (!key || !accepted(key, app)) return failure("unknown_key");
  let payload;
  try { payload = readPayload(body, body.challenge); }
  catch { return failure("invalid_assertion", 400); }
  if (typeof body.assertion !== "string") {
    return failure("invalid_assertion", 400);
  }
  if (!await store.consume(body.challenge, appId, audience, keyId as string, "assertion")) return failure("invalid_challenge");
  let verified;
  try {
    // readPayload has already matched the challenge prefix for binary data.
    if (payload.text !== null && !textBindsChallenge(payload.text, appId, body.challenge)) return failure("invalid_assertion");
    verified = assertRequest(app, key, body.assertion, payload.bytes);
  } catch { return failure("invalid_assertion"); }
  const counter = verified.signCount;
  if (!Number.isSafeInteger(counter) || counter <= key.sign_count || !await store.advance(appId, keyId as string, counter)) {
    return failure("invalid_counter");
  }
  if (!verified.buildAllowed) return json({
    ok: false, code: "build_not_allowed", registered: true,
    buildPolicyId: buildPolicyId(app.authenticatorExtensions),
  } satisfies Failure, 403);
  return json({ ok: true, appId, audience, method: "app_attest", appleAppId: key.apple_app_id, environment: key.environment, signCount: counter });
}

// No public routes or workers.dev endpoint are configured. Call only through a service binding.
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try { return await handle(request, env); }
    catch { return failure("verification_unavailable", 503); }
  },
};

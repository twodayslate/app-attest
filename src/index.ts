import { createHash, createPublicKey, timingSafeEqual } from "node:crypto";
import { readConfig } from "./config";
import { attest, assertRequest, decodeBase64 } from "./apple";
import { AuthStore } from "./store";
import type { AppRegistration, Env, Failure, VerificationCode } from "./types";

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

function accepted(key: Awaited<ReturnType<AuthStore["key"]>>, app: AppRegistration): boolean {
  return key !== null && app.appleAppIds.includes(key.apple_app_id) &&
    (key.environment === "production" || app.allowDevelopmentEnvironment === true);
}

async function handle(request: Request, env: Env): Promise<Response> {
  const operation = new URL(request.url).pathname;
  if (request.method !== "POST" || !["/v1/challenge", "/v1/attest", "/v1/verify", "/v1/key", "/v1/migrate-key", "/v1/health"].includes(operation)) {
    return new Response("Not found", { status: 404 });
  }
  let config;
  try { config = readConfig(env); }
  catch { return failure("auth_configuration_invalid", 503); }
  if (operation === "/v1/health") {
    await env.DB.prepare("SELECT 1").first();
    return json({ ok: true });
  }

  let body: Record<string, unknown>;
  try {
    const text = await request.text();
    if (text.length > 128_000) return failure("invalid_request", 413);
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

  const key = await store.key(appId, keyId as string);
  if (operation === "/v1/key") {
    if (!accepted(key, app) || !key) return failure("unknown_key");
    return json({ ok: true, appId, audience, appleAppId: key.apple_app_id, environment: key.environment,
      publicKey: key.public_key, signCount: key.sign_count, evidence: await store.evidence(appId, keyId as string) });
  }
  if (operation === "/v1/migrate-key") {
    if (!app.migrationAudiences?.includes(audience)) return failure("audience_not_allowed");
    if (typeof body.appleAppId !== "string" || !app.appleAppIds.includes(body.appleAppId) ||
      (body.environment !== "production" && !(body.environment === "development" && app.allowDevelopmentEnvironment)) ||
      typeof body.signCount !== "number" || !Number.isInteger(body.signCount) || body.signCount < 0 || body.signCount > 0xffffffff ||
      typeof body.publicKey !== "string" || body.publicKey.length > 4096) return failure("invalid_request", 400);
    let publicKey;
    try {
      const parsed = createPublicKey(body.publicKey);
      if (parsed.asymmetricKeyType !== "ec" || parsed.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("Invalid key");
      publicKey = parsed.export({ format: "pem", type: "spki" }).toString();
    } catch { return failure("invalid_request", 400); }
    if (!await store.migrate(appId, keyId as string, body.appleAppId, publicKey, body.environment as string, body.signCount)) {
      return failure("invalid_attestation");
    }
    return json({ ok: true });
  }
  if (operation === "/v1/challenge") {
    if (body.purpose !== "attestation" && body.purpose !== "assertion") return failure("invalid_request", 400);
    return json({
      ok: true, challenge: await store.challenge(appId, audience, keyId as string, body.purpose),
      registered: accepted(key, app), expiresIn: 300,
    });
  }

  if (typeof body.challenge !== "string" || body.challenge.length > 100) return failure("invalid_request", 400);
  if (operation === "/v1/attest") {
    if (typeof body.attestation !== "string") return failure("invalid_request", 400);
    if (!await store.consume(body.challenge, appId, audience, keyId as string, "attestation")) return failure("invalid_challenge");
    let verified;
    try { verified = await attest(app, keyId as string, body.challenge, body.attestation); }
    catch { return failure("invalid_attestation"); }
    if (!await store.register(appId, keyId as string, verified.appleAppId, verified.publicKey, verified.environment,
      body.attestation, createHash("sha256").update(body.challenge).digest("base64"))) return failure("invalid_attestation");
    return json({ ok: true });
  }

  if (!key || !accepted(key, app)) return failure("unknown_key");
  let payload: Buffer;
  try {
    if (body.payloadBase64 !== undefined) {
      if (body.payload !== undefined || typeof body.payloadBase64 !== "string") throw new Error("Invalid payload");
      payload = decodeBase64(body.payloadBase64);
    } else {
      if (typeof body.payload !== "string" || body.payload.length > 64_000) throw new Error("Invalid payload");
      payload = Buffer.from(body.payload, "utf8");
    }
  } catch { return failure("invalid_assertion", 400); }
  if (typeof body.assertion !== "string") {
    return failure("invalid_assertion", 400);
  }
  if (!await store.consume(body.challenge, appId, audience, keyId as string, "assertion")) return failure("invalid_challenge");
  let counter;
  try { counter = await assertRequest(key, body.assertion, payload); }
  catch { return failure("invalid_assertion"); }
  if (!Number.isSafeInteger(counter) || counter <= key.sign_count || !await store.advance(appId, keyId as string, counter)) {
    return failure("invalid_counter");
  }
  return json({ ok: true, appId, audience, method: "app_attest", appleAppId: key.apple_app_id, environment: key.environment, signCount: counter });
}

// No public routes or workers.dev endpoint are configured. Call only through a service binding.
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try { return await handle(request, env); }
    catch { return failure("verification_unavailable", 503); }
  },
};

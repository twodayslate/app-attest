import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { test } from "node:test";
import { encode } from "cbor2";
import { Miniflare, Log, LogLevel, convertV4MiniflareOptions } from "miniflare";

const developerKey = "test-developer-key-with-at-least-32-characters";
const apps = {
  one: { appleAppIds: ["TEAM123456.com.example.one"], audiences: ["gateway", "apnw"] },
  two: { appleAppIds: ["OTHER12345.com.example.two"], audiences: ["gateway"] },
};
const keyId = Buffer.alloc(32, 1).toString("base64");

async function withWorker(run, bindings = {}) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    scriptPath: ".wrangler/test-build/index.js", modules: true,
    compatibilityDate: "2026-12-01", compatibilityFlags: ["nodejs_compat"],
    d1Databases: ["DB"], log: new Log(LogLevel.ERROR),
    bindings: {
      APP_ATTEST_APPS: JSON.stringify(apps),
      APP_ATTEST_DEVELOPER_KEYS: JSON.stringify({ one: [developerKey] }), ...bindings,
    },
  }));
  try {
    const db = await mf.getD1Database("DB");
    for (const file of (await readdir("migrations")).sort()) {
      for (const sql of (await readFile(`migrations/${file}`, "utf8")).split(";")) {
        if (sql.trim()) await db.prepare(sql).run();
      }
    }
    await run(mf, db);
  } finally { await mf.dispose(); }
}
const post = (mf, operation, body) => mf.dispatchFetch(`https://app-attest/v1/${operation}`, {
  method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ appId: "one", audience: "gateway", keyId, ...body }),
});
const code = async (response) => (await response.json()).code;

// Keys and signatures below are generated solely for functional tests of our service.
test("developer credentials are app scoped and limited to configured audiences", async () => {
  await withWorker(async (mf) => {
    const valid = await post(mf, "verify", { developerKey });
    assert.equal(valid.status, 200);
    assert.equal(valid.headers.get("cache-control"), "no-store");
    assert.deepEqual(await valid.json(), { ok: true, appId: "one", audience: "gateway", method: "developer_key" });
    assert.equal((await post(mf, "verify", { audience: "apnw", developerKey })).status, 200);
    assert.equal(await code(await post(mf, "verify", { appId: "two", developerKey })), "invalid_developer_key");
    assert.equal(await code(await post(mf, "verify", { audience: "other", developerKey })), "audience_not_allowed");
    assert.equal(await code(await post(mf, "verify", { appId: "__proto__", developerKey })), "unknown_app");
  });
});

test("invalid configuration and malformed requests return explicit failures", async () => {
  await withWorker(async (mf) => {
    assert.equal((await post(mf, "verify", { developerKey })).status, 503);
  }, { APP_ATTEST_APPS: "invalid-json" });
  await withWorker(async (mf) => {
    assert.equal((await post(mf, "challenge", { keyId: "invalid", purpose: "assertion" })).status, 400);
    assert.equal((await mf.dispatchFetch("https://app-attest/v1/verify")).status, 404);
    assert.equal((await mf.dispatchFetch("https://app-attest/v1/verify", { method: "POST", body: "null" })).status, 400);
    assert.equal(await code(await post(mf, "verify", { keyId: undefined })), "missing");
  });
});

test("challenges are single use, expire, and are scoped to audience, app, key, and purpose", async () => {
  await withWorker(async (mf, db) => {
    const { challenge, registered } = await (await post(mf, "challenge", { purpose: "attestation" })).json();
    assert.equal(registered, false);
    const proof = { challenge, attestation: "AA==" };
    assert.equal(await code(await post(mf, "attest", { ...proof, audience: "apnw" })), "invalid_challenge");
    assert.equal(await code(await post(mf, "attest", { ...proof, appId: "two" })), "invalid_challenge");
    assert.equal(await code(await post(mf, "attest", { ...proof, keyId: Buffer.alloc(32, 2).toString("base64") })), "invalid_challenge");
    const codes = await Promise.all([post(mf, "attest", proof), post(mf, "attest", proof)].map(async (response) => code(await response)));
    assert.deepEqual(codes.sort(), ["invalid_attestation", "invalid_challenge"]);
    const fresh = await (await post(mf, "challenge", { purpose: "assertion" })).json();
    assert.equal(await code(await post(mf, "attest", { ...proof, challenge: fresh.challenge })), "invalid_challenge");
    const expiring = await (await post(mf, "challenge", { purpose: "attestation" })).json();
    await db.prepare("UPDATE app_attest_challenges SET expires_at = 0").run();
    assert.equal(await code(await post(mf, "attest", { ...proof, challenge: expiring.challenge })), "invalid_challenge");
  });
});

test("Apple's production attestation fixture enrolls and re-enrollment preserves its counter", async () => {
  const fixture = JSON.parse(await readFile("tests/fixtures/apple-attestation-production.json", "utf8"));
  const challenge = Buffer.from(fixture.challenge, "base64").toString("utf8");
  await withWorker(async (mf, db) => {
    async function enroll() {
      await db.prepare("INSERT INTO app_attest_challenges VALUES (?1, 'one', 'gateway', ?2, 'attestation', ?3)")
        .bind(challenge, fixture.keyId, Date.now() + 60_000).run();
      const response = await post(mf, "attest", { keyId: fixture.keyId, challenge, attestation: fixture.attestation });
      assert.equal(response.status, 200, await response.text());
    }
    await enroll();
    await db.prepare("UPDATE app_attest_keys SET sign_count = 7").run();
    await enroll();
    const key = await db.prepare("SELECT * FROM app_attest_keys").first();
    assert.equal(key.sign_count, 7);
    assert.match(key.public_key, /BEGIN PUBLIC KEY/);
    const response = await post(mf, "challenge", { keyId: fixture.keyId, audience: "apnw", purpose: "assertion" });
    assert.equal((await response.json()).registered, true);
    const shared = await (await post(mf, "key", { keyId: fixture.keyId, audience: "apnw" })).json();
    assert.equal(shared.signCount, 7);
    assert.equal(shared.publicKey, key.public_key);
    assert.equal(shared.evidence.attestation, fixture.attestation);
    assert.equal(shared.evidence.client_data_hash, createHash("sha256").update(challenge).digest("base64"));
    assert.ok(shared.evidence.attested_at > 0);
  }, { APP_ATTEST_APPS: JSON.stringify({ one: { appleAppIds: ["V8H6LQ9448.io.uebelacker.AppAttestExample"], audiences: ["gateway", "apnw"] } }) });
});

test("assertions verify exact payload bytes and use atomic counters shared across audiences", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
  await withWorker(async (mf, db) => {
    await db.prepare("INSERT INTO app_attest_keys VALUES ('one', ?1, ?2, ?3, 'production', 0, CURRENT_TIMESTAMP)")
      .bind(keyId, apps.one.appleAppIds[0], publicKey.export({ format: "pem", type: "spki" })).run();
    async function proof(counter, audience = "gateway", binary = false) {
      const { challenge } = await (await post(mf, "challenge", { purpose: "assertion", audience })).json();
      const payload = binary ? Buffer.concat([Buffer.from(challenge), Buffer.from([0, 255, 128, 1])]) : `test-v1\none\n${challenge}\nPOST\n/hello\n🌍`;
      const authenticatorData = Buffer.concat([sha256(apps.one.appleAppIds[0]), Buffer.alloc(5)]);
      authenticatorData.writeUInt32BE(counter, 33);
      const nonce = sha256(Buffer.concat([authenticatorData, sha256(payload)]));
      const assertion = Buffer.from(encode({
        signature: new Uint8Array(sign("sha256", nonce, privateKey)), authenticatorData: new Uint8Array(authenticatorData),
      })).toString("base64");
      return { challenge, ...(binary ? { payloadBase64: payload.toString("base64") } : { payload }), assertion, audience };
    }
    const original = await proof(1);
    assert.equal((await post(mf, "verify", original)).status, 200);
    assert.equal(await code(await post(mf, "verify", original)), "invalid_challenge");
    const changed = await proof(2);
    assert.equal(await code(await post(mf, "verify", { ...changed, payload: "changed" })), "invalid_assertion");
    const apnw = await proof(2, "apnw");
    assert.equal(await code(await post(mf, "verify", { ...apnw, audience: "gateway" })), "invalid_challenge");
    assert.equal((await post(mf, "verify", apnw)).status, 200);
    const binary = await proof(3, "apnw", true);
    assert.equal((await post(mf, "verify", { ...binary, payload: "ambiguous" })).status, 400);
    const verified = await post(mf, "verify", binary);
    assert.equal(verified.status, 200);
    assert.equal((await verified.json()).signCount, 3);
    const concurrent = await Promise.all([proof(4), proof(4, "apnw")]);
    const statuses = await Promise.all(concurrent.map(async (body) => (await post(mf, "verify", body)).status));
    assert.deepEqual(statuses.sort(), [200, 401]);
    assert.equal((await db.prepare("SELECT sign_count FROM app_attest_keys").first()).sign_count, 4);
  });
});

test("legacy key migration is explicitly audience scoped and never lowers counters or replaces keys", async () => {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const value = { appleAppId: apps.one.appleAppIds[0], environment: "production", signCount: 9,
    publicKey: publicKey.export({ format: "pem", type: "spki" }) };
  await withWorker(async (mf) => {
    assert.equal(await code(await post(mf, "migrate-key", value)), "audience_not_allowed");
    assert.equal((await post(mf, "migrate-key", { ...value, audience: "apnw" })).status, 200);
    assert.equal((await post(mf, "migrate-key", { ...value, audience: "apnw", signCount: 2 })).status, 200);
    const lookup = await (await post(mf, "key", {})).json();
    assert.equal(lookup.signCount, 9);
    assert.equal(lookup.evidence, null);
    const other = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    assert.equal(await code(await post(mf, "migrate-key", { ...value, audience: "apnw", publicKey: other.publicKey.export({ format: "pem", type: "spki" }) })), "invalid_attestation");
    assert.equal((await post(mf, "migrate-key", { ...value, audience: "apnw", signCount: -1 })).status, 400);
    assert.equal((await post(mf, "migrate-key", { ...value, audience: "apnw", environment: "development" })).status, 400);
    assert.equal((await post(mf, "key", { audience: "other" })).status, 401);
  }, { APP_ATTEST_APPS: JSON.stringify({ ...apps, one: { ...apps.one, migrationAudiences: ["apnw"] } }) });
});

test("private health checks require valid configuration and a reachable database", async () => {
  await withWorker(async (mf) => {
    const response = await post(mf, "health", {});
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
  });
  await withWorker(async (mf) => {
    assert.equal((await post(mf, "health", {})).status, 503);
  }, { APP_ATTEST_APPS: "invalid" });
});

test("development attestations require opt-in and existing registrations can be revoked", async () => {
  for (const allowDevelopmentEnvironment of [false, true]) {
    await withWorker(async (mf, db) => {
      await db.prepare("INSERT INTO app_attest_keys VALUES ('one', ?1, ?2, 'unused', 'development', 0, CURRENT_TIMESTAMP)")
        .bind(keyId, apps.one.appleAppIds[0]).run();
      const response = await post(mf, "challenge", { purpose: "assertion" });
      const challenge = await response.json();
      assert.equal(challenge.registered, allowDevelopmentEnvironment);
      if (!allowDevelopmentEnvironment) {
        assert.equal(await code(await post(mf, "verify", { challenge: challenge.challenge, assertion: "AA==", payload: "test" })), "unknown_key");
      }
    }, { APP_ATTEST_APPS: JSON.stringify({ ...apps, one: { ...apps.one, allowDevelopmentEnvironment } }) });
  }
  await withWorker(async (mf, db) => {
    await db.prepare("INSERT INTO app_attest_keys VALUES ('one', ?1, 'REMOVED.com.example.old', 'unused', 'production', 0, CURRENT_TIMESTAMP)").bind(keyId).run();
    assert.equal((await (await post(mf, "challenge", { purpose: "assertion" })).json()).registered, false);
  });
});

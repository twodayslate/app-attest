import assert from "node:assert/strict";
import crypto, { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { test } from "node:test";
import worker from "../.wrangler/test-modules/src/index.js";
import { Sequence } from "asn1js";
import { decode, encode } from "cbor2";
import { ContentInfo } from "pkijs";
import { Miniflare, Log, LogLevel, convertV4MiniflareOptions } from "miniflare";

const developerKey = "test-developer-key-with-at-least-32-characters";
const apps = {
  one: { appleAppIds: ["TEAM123456.com.example.one"], audiences: ["gateway", "apnw"] },
  two: { appleAppIds: ["OTHER12345.com.example.two"], audiences: ["gateway"] },
};
const keyId = Buffer.alloc(32, 1).toString("base64");

const fixtureTime = Date.parse("2024-02-07T21:09:00Z");

async function withWorker(run, bindings = {}, now, setup = "", migrations) {
  const bundle = await readFile(".wrangler/test-build/index.js", "utf8");
  // Historical fixtures require the issuance clock. This shim exists only in this test isolate.
  const clock = now === undefined ? "" : `Date.now = () => ${now};`;
  const script = [clock, setup, bundle].join("\n");
  const mf = new Miniflare(convertV4MiniflareOptions({
    script, modules: true,
    compatibilityDate: "2026-12-01", compatibilityFlags: ["nodejs_compat"],
    d1Databases: ["DB"], log: new Log(LogLevel.ERROR),
    bindings: {
      APP_ATTEST_APPS: JSON.stringify(apps),
      APP_ATTEST_DEVELOPER_KEYS: JSON.stringify({ one: [developerKey] }), ...bindings,
    },
  }));
  try {
    const db = await mf.getD1Database("DB");
    for (const file of migrations ?? (await readdir("migrations")).sort()) {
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

const fixtureAppId = "V8H6LQ9448.io.uebelacker.AppAttestExample";
const fixtureBindings = (options = {}) => ({
  APP_ATTEST_APPS: JSON.stringify({ one: {
    appleAppIds: [apps.one.appleAppIds[0], fixtureAppId], audiences: ["gateway", "apnw"], ...options,
  } }),
});

async function seedEnrollment(db, time, name = "production") {
  const fixture = JSON.parse(await readFile(`tests/fixtures/apple-attestation-${name}.json`, "utf8"));
  const challenge = Buffer.from(fixture.challenge, "base64").toString("utf8");
  await db.prepare("INSERT INTO app_attest_challenges VALUES (?1, 'one', 'gateway', ?2, 'attestation', ?3)")
    .bind(challenge, fixture.keyId, time + 60_000).run();
  return { keyId: fixture.keyId, challenge, attestation: fixture.attestation };
}

test("invalid macOS identities and malformed extension policies fail configuration", async () => {
  for (const options of [
    { macOSAppIds: ["OTHER.example.mac"] },
    { receiptAppIds: { "UNKNOWN.com.app": fixtureAppId } },
    { receiptAppIds: { [fixtureAppId]: "malformed" } },
    { authenticatorExtensions: { allowedValidationCategories: [0] } },
    { authenticatorExtensions: { allowedBundleVersions: [] } },
    { authenticatorExtensions: { allowedBundleVersions: [" "] } },
    { authenticatorExtensions: { allowedBundleVersions: ["42", "\t\n"] } },
    { authenticatorExtensions: { required: "true" } },
  ]) {
    await withWorker(async (mf) => {
      const health = await post(mf, "health", {});
      assert.equal(health.status, 503);
      assert.equal(await code(health), "auth_configuration_invalid");
      const response = await post(mf, "challenge", { purpose: "attestation" });
      assert.equal(response.status, 503);
      assert.equal(await code(response), "auth_configuration_invalid");
    }, fixtureBindings(options));
  }
});

test("verified Apple enrollment stores the receipt and preserves counters on re-enrollment", async () => {
  await withWorker(async (mf, db) => {
    const proof = await seedEnrollment(db, fixtureTime);
    const response = await post(mf, "attest", proof);
    assert.equal(response.status, 200, await response.text());
    const evidence = await db.prepare("SELECT * FROM app_attest_evidence").first();
    assert.equal(evidence.attestation, proof.attestation);
    assert.equal(evidence.client_data_hash, createHash("sha256").update(proof.challenge).digest("base64"));
    assert.deepEqual(Buffer.from(evidence.receipt), Buffer.from(decode(Buffer.from(proof.attestation, "base64")).attStmt.receipt));
    await db.prepare("UPDATE app_attest_keys SET sign_count = 7").run();
    assert.equal((await post(mf, "attest", await seedEnrollment(db, fixtureTime))).status, 200);
    const key = await db.prepare("SELECT * FROM app_attest_keys").first();
    assert.equal(key.sign_count, 7);
    assert.match(key.public_key, /BEGIN PUBLIC KEY/);
    const status = await post(mf, "challenge", { keyId: proof.keyId, audience: "apnw", purpose: "assertion" });
    assert.equal((await status.json()).registered, true);
    const shared = await (await post(mf, "key", { keyId: proof.keyId, audience: "apnw" })).json();
    assert.equal(shared.signCount, 7);
    assert.equal(shared.publicKey, key.public_key);
    assert.equal(shared.evidence.attestation, proof.attestation);
    assert.equal(shared.evidence.client_data_hash, createHash("sha256").update(proof.challenge).digest("base64"));
    assert.ok(shared.evidence.attested_at > 0);
  }, fixtureBindings(), fixtureTime);
});

test("a native certificate API outage leaves the same enrollment proof retryable", async (t) => {
  await withWorker(async (mf, db) => {
    const proof = await seedEnrollment(db, fixtureTime);
    // Node lets us fault the native constructor used by node-app-attest without
    // changing the Worker bundle. Retry in Workerd using the same D1 database.
    const request = new Request("https://app-attest/v1/attest", {
      method: "POST", body: JSON.stringify({ appId: "one", audience: "gateway", ...proof }),
    });
    const clock = t.mock.method(Date, "now", () => fixtureTime);
    const outage = t.mock.method(crypto, "X509Certificate", function () {
      throw new Error("Temporary certificate API outage");
    });
    syncBuiltinESMExports();
    try {
      const failed = await worker.fetch(request, { DB: db, ...fixtureBindings() });
      assert.equal(outage.mock.callCount(), 1);
      assert.equal(failed.status, 503);
      assert.equal(await code(failed), "verification_unavailable");
    } finally {
      clock.mock.restore();
      outage.mock.restore();
      syncBuiltinESMExports();
    }
    assert.equal(await db.prepare("SELECT * FROM app_attest_keys").first(), null);
    assert.equal(await db.prepare("SELECT * FROM app_attest_evidence").first(), null);
    assert.equal((await db.prepare("SELECT challenge FROM app_attest_challenges").first()).challenge, proof.challenge);
    assert.equal((await post(mf, "attest", proof)).status, 200);
    assert.equal(await code(await post(mf, "attest", proof)), "invalid_challenge");
  }, fixtureBindings(), fixtureTime);
});

// A Buffer input makes cbor2 decode byte strings as Buffers, which it then
// encodes as maps. Check the unmodified round trip before changing one field.
function changeStatement(proof, change) {
  const bytes = Buffer.from(proof.attestation, "base64");
  const decoded = decode(Uint8Array.from(bytes));
  assert.deepEqual(Buffer.from(encode(decoded)), bytes);
  change(decoded.attStmt);
  return { ...proof, attestation: Buffer.from(encode(decoded)).toString("base64") };
}

for (const [field, change] of [
  ["certificate chain", (statement) => { statement.x5c.pop(); }],
  ["credential certificate", (statement) => { statement.x5c[0] = Uint8Array.of(1, 2, 3); }],
  ["receipt ContentInfo", (statement) => { statement.receipt = new Uint8Array(new Sequence().toBER()); }],
  ["receipt SignedData", (statement) => {
    const container = new ContentInfo({ contentType: ContentInfo.SIGNED_DATA, content: new Sequence() });
    statement.receipt = new Uint8Array(container.toSchema().toBER());
  }],
]) {
  test(`malformed ${field} consumes the enrollment challenge`, async () => {
    await withWorker(async (mf, db) => {
      const proof = await seedEnrollment(db, fixtureTime);
      const response = await post(mf, "attest", changeStatement(proof, change));
      assert.equal(response.status, 401);
      assert.equal(await code(response), "invalid_attestation");
      assert.equal(await code(await post(mf, "attest", proof)), "invalid_challenge");
      assert.equal(await db.prepare("SELECT * FROM app_attest_keys").first(), null);
      assert.equal(await db.prepare("SELECT * FROM app_attest_evidence").first(), null);
    }, fixtureBindings(), fixtureTime);
  });
}

test("an unexpected receipt verifier error leaves the same enrollment proof retryable", async () => {
  // Fail first on the certificate chain (ASN.1 SEQUENCE), then the CMS
  // signed attributes (SET). The third attempt runs without an outage.
  const outage = `
    const originalVerify = crypto.subtle.verify.bind(crypto.subtle);
    const outageStages = [0x30, 0x31];
    crypto.subtle.verify = async (algorithm, key, signature, data) => {
      const bytes = new Uint8Array(data);
      if (outageStages.length && bytes[0] === outageStages[0]) {
        outageStages.shift();
        throw new Error("Temporary WebCrypto outage");
      }
      return originalVerify(algorithm, key, signature, data);
    };
  `;
  await withWorker(async (mf, db) => {
    const proof = await seedEnrollment(db, fixtureTime);
    for (const stage of ["certificate chain", "signed attributes"]) {
      const failed = await post(mf, "attest", proof);
      assert.equal(failed.status, 503, stage);
      assert.equal(await code(failed), "verification_unavailable");
      assert.equal(await db.prepare("SELECT * FROM app_attest_keys").first(), null);
      assert.equal(await db.prepare("SELECT * FROM app_attest_evidence").first(), null);
      assert.equal((await db.prepare("SELECT challenge FROM app_attest_challenges").first()).challenge, proof.challenge);
    }
    assert.equal((await post(mf, "attest", proof)).status, 200);
    assert.equal(await code(await post(mf, "attest", proof)), "invalid_challenge");
  }, fixtureBindings(), fixtureTime, outage);
});

test("a definitive credential rejection consumes the enrollment challenge", async () => {
  await withWorker(async (mf, db) => {
    const proof = await seedEnrollment(db, fixtureTime);
    const { challenge } = await (await post(mf, "challenge", { keyId: proof.keyId, purpose: "attestation" })).json();
    const mismatched = { ...proof, challenge };
    assert.equal(await code(await post(mf, "attest", mismatched)), "invalid_attestation");
    assert.equal(await code(await post(mf, "attest", mismatched)), "invalid_challenge");
  }, fixtureBindings(), fixtureTime);
});

test("enrollment rolls back on D1 failures and the identical proof can be retried", async () => {
  await withWorker(async (mf, db) => {
    const proof = await seedEnrollment(db, fixtureTime);
    for (const operation of ["INSERT ON app_attest_keys", "INSERT ON app_attest_evidence", "DELETE ON app_attest_challenges"]) {
      await db.prepare(`CREATE TRIGGER outage BEFORE ${operation} BEGIN SELECT RAISE(ABORT, 'offline'); END`).run();
      const failed = await post(mf, "attest", proof);
      assert.equal(failed.status, 503);
      assert.equal(await code(failed), "verification_unavailable");
      await db.prepare("DROP TRIGGER outage").run();
      assert.equal(await db.prepare("SELECT * FROM app_attest_keys").first(), null);
      assert.equal(await db.prepare("SELECT * FROM app_attest_evidence").first(), null);
      assert.equal((await db.prepare("SELECT challenge FROM app_attest_challenges").first()).challenge, proof.challenge);
    }
    const results = await Promise.all([post(mf, "attest", proof), post(mf, "attest", proof)]);
    assert.deepEqual(results.map((r) => r.status).sort(), [200, 401]);
    assert.equal(await code(results.find((r) => !r.ok)), "invalid_challenge");
    assert.equal(await db.prepare("SELECT * FROM app_attest_challenges").first(), null);
    // A client that missed the successful response can resume with the same key.
    const resumed = await post(mf, "challenge", { keyId: proof.keyId, purpose: "attestation" });
    assert.equal((await resumed.json()).registered, true);
  }, fixtureBindings(), fixtureTime);
});

test("enrollment rejects out-of-window certificates, stale receipts and missing required evidence", async () => {
  for (const [now, options] of [
    [Date.now(), {}],
    [fixtureTime + 300_000, {}],
    [fixtureTime, { macOSAppIds: [fixtureAppId] }],
    [fixtureTime, { receiptAppIds: { [fixtureAppId]: "OTHER.com.app" } }],
    [fixtureTime + 300_000, { authenticatorExtensions: { required: true } }],
  ]) {
    await withWorker(async (mf, db) => {
      const proof = await seedEnrollment(db, now);
      assert.equal(await code(await post(mf, "attest", proof)), "invalid_attestation");
      assert.equal(await code(await post(mf, "attest", proof)), "invalid_challenge");
      assert.equal(await db.prepare("SELECT * FROM app_attest_keys").first(), null);
      assert.equal(await db.prepare("SELECT * FROM app_attest_evidence").first(), null);
    }, fixtureBindings(options), now);
  }
});

test("build denial retains verified enrollment and consumes the challenge", async () => {
  for (const authenticatorExtensions of [
    { required: true }, { allowedBundleVersions: ["42"] }, { allowedValidationCategories: [4] },
  ]) {
    await withWorker(async (mf, db) => {
      const proof = await seedEnrollment(db, fixtureTime);
      const denied = await post(mf, "attest", proof);
      assert.equal(denied.status, 403);
      const rejection = await denied.json();
      assert.equal(rejection.code, "build_not_allowed");
      assert.equal(rejection.ok, false);
      assert.match(rejection.buildPolicyId, /^[a-f0-9]{64}$/);
      assert.equal(await code(await post(mf, "attest", proof)), "invalid_challenge");
      assert.ok(await db.prepare("SELECT * FROM app_attest_keys").first());
      assert.ok(await db.prepare("SELECT * FROM app_attest_evidence").first());
      const next = await post(mf, "challenge", { keyId: proof.keyId, purpose: "attestation" });
      const status = await next.json();
      assert.equal(status.registered, true);
      assert.equal(status.keyStatus, "registered");
      assert.equal(rejection.registered, true);
      const shared = await post(mf, "key", { keyId: proof.keyId, audience: "apnw" });
      assert.equal(shared.status, 200);
      assert.equal(status.buildPolicyId, rejection.buildPolicyId);
    }, fixtureBindings({ authenticatorExtensions }), fixtureTime);
  }
});

test("build denial identifies the policy at verification even when challenge policy rolls back", async (t) => {
  await withWorker(async (mf, db) => {
    const proof = await seedEnrollment(db, fixtureTime);
    const challenge = { keyId: proof.keyId, purpose: "attestation" };
    const current = async () => (await (await post(mf, "challenge", challenge)).json()).buildPolicyId;
    const original = await current();
    // Use the same D1 database across two Worker configurations.
    const strict = { DB: db, ...fixtureBindings({ authenticatorExtensions: { required: true } }) };
    const request = (route, data) => new Request(`https://app-attest/v1/${route}`, {
      method: "POST", body: JSON.stringify({ appId: "one", audience: "gateway", ...data }),
    });
    const clock = t.mock.method(Date, "now", () => fixtureTime);
    try {
      const denied = await worker.fetch(request("attest", proof), strict);
      assert.equal(denied.status, 403);
      const { buildPolicyId } = await denied.json();
      const active = await worker.fetch(request("challenge", challenge), strict);
      assert.equal(buildPolicyId, (await active.json()).buildPolicyId);
      assert.notEqual(buildPolicyId, original);
    } finally { clock.mock.restore(); }
    assert.equal(await current(), original);
  }, fixtureBindings(), fixtureTime);
});

test("enrollment policy IDs survive audience and ordering changes and reflect policy changes", async () => {
  const ids = [];
  for (const authenticatorExtensions of [
    { allowedBundleVersions: ["41", "42"] }, { allowedBundleVersions: ["42", "41"] },
    { allowedBundleVersions: ["42"] }, {},
  ]) {
    await withWorker(async (mf) => {
      const challenge = async (audience, purpose) => (await post(mf, "challenge", { audience, purpose })).json();
      const { buildPolicyId } = await challenge("gateway", "attestation");
      assert.match(buildPolicyId, /^[a-f0-9]{64}$/);
      assert.equal((await challenge("apnw", "attestation")).buildPolicyId, buildPolicyId);
      assert.equal((await challenge("gateway", "assertion")).buildPolicyId, undefined);
      ids.push(buildPolicyId);
    }, fixtureBindings({ authenticatorExtensions }));
  }
  assert.equal(ids[0], ids[1]);
  assert.notEqual(ids[1], ids[2]);
  assert.notEqual(ids[2], ids[3]);
});

test("Apple sandbox receipts enroll only with development enabled", async () => {
  const time = Date.parse("2024-02-04T20:28:00Z");
  for (const allowDevelopmentEnvironment of [false, true]) {
    await withWorker(async (mf, db) => {
      const proof = await seedEnrollment(db, time, "development");
      const response = await post(mf, "attest", proof);
      assert.equal(response.status, allowDevelopmentEnvironment ? 200 : 401, await response.text());
    }, fixtureBindings({ allowDevelopmentEnvironment }), time);
  }
});

async function withSigningKey(run, bindings = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
  await withWorker(async (mf, db) => {
    await db.prepare("INSERT INTO app_attest_keys VALUES ('one', ?1, ?2, ?3, 'production', 0, CURRENT_TIMESTAMP)")
      .bind(keyId, apps.one.appleAppIds[0], publicKey.export({ format: "pem", type: "spki" })).run();
    async function proof(counter, audience = "gateway", extensions, format = "text") {
      const { challenge } = await (await post(mf, "challenge", { purpose: "assertion", audience })).json();
      const payload = typeof format === "function" ? format(challenge) :
        format === "binary" ? Buffer.concat([Buffer.from(challenge), sha256("binding")]) :
        format === "json" ? JSON.stringify({ appId: "one", challenge }) :
        format === "different" ? JSON.stringify({ challenge: "unrelated", comment: challenge }) :
        `test-v1\none\n${challenge}\nPOST\n/hello\n🌍`;
      const authenticatorData = Buffer.concat([sha256(apps.one.appleAppIds[0]), Buffer.alloc(5),
        extensions ? encode(extensions) : Buffer.alloc(0)]);
      authenticatorData[32] = 0x40;
      authenticatorData.writeUInt32BE(counter, 33);
      const nonce = sha256(Buffer.concat([authenticatorData, sha256(payload)]));
      const assertion = Buffer.from(encode({
        signature: new Uint8Array(sign("sha256", nonce, privateKey)), authenticatorData: new Uint8Array(authenticatorData),
      })).toString("base64");
      const signed = Buffer.isBuffer(payload) ? { payloadBase64: payload.toString("base64") } : { payload };
      return { challenge, ...signed, assertion, audience };
    }
    await run(mf, db, proof);
  }, bindings);
}

test("text and base64 carry the same signed payloads through the size limit", async () => {
  await withSigningKey(async (mf, db, proof) => {
    let counter = 0;
    for (const [size, suffix] of [[36_001, ""], [64_000, ""], [64_000, "🌍"], [64_001, ""]]) {
      for (const base64 of [false, true]) {
        const item = await proof(++counter, "gateway", undefined, (challenge) =>
          `test-v1\none\n${challenge}\nPOST\n/`.padEnd(size - suffix.length, "x") + suffix);
        const payload = base64
          ? { ...item, payload: undefined, payloadBase64: Buffer.from(item.payload).toString("base64") }
          : item;
        const response = await post(mf, "verify", payload);
        assert.equal(response.status, size > 64_000 ? 400 : 200, `size=${size} base64=${base64}`);
      }
    }
    for (const size of [64_000, 64_001]) {
      const item = await proof(++counter, "gateway", undefined, (challenge) =>
        Buffer.concat([Buffer.from(challenge), Buffer.alloc(size - challenge.length, 0xff)]));
      assert.equal((await post(mf, "verify", item)).status, size > 64_000 ? 400 : 200);
    }
  });
});

test("an updated app can use its enrolled key while stale and missing builds are rejected", async () => {
  await withSigningKey(async (mf, db, proof) => {
    await db.prepare(`INSERT INTO app_attest_evidence
      (app_id, key_id, attestation, client_data_hash, attested_at, validation_category, bundle_version)
      VALUES ('one', ?1, 'historic', 'historic', ?2, 4, '41')`).bind(keyId, Date.now()).run();
    await db.prepare("UPDATE app_attest_keys SET sign_count = 17").run();
    const status = await post(mf, "challenge", { purpose: "assertion" });
    assert.equal((await status.json()).registered, true);
    let counter = 18;
    for (const evidence of [undefined, { validationCategory: 4, bundleVersion: "41" }]) {
      const stale = await proof(counter++, "gateway", evidence);
      const denied = await post(mf, "verify", stale);
      assert.equal(denied.status, 403);
      assert.equal(await code(denied), "build_not_allowed");
    }
    assert.equal((await db.prepare("SELECT sign_count FROM app_attest_keys").first()).sign_count, 19);
    const current = await proof(20, "gateway", { validationCategory: 4, bundleVersion: "42" });
    assert.equal((await post(mf, "verify", current)).status, 200);
    const key = await db.prepare(`SELECT sign_count, bundle_version FROM app_attest_keys
      JOIN app_attest_evidence USING (app_id, key_id)`).first();
    assert.deepEqual(key, { sign_count: 20, bundle_version: "41" });
  }, fixtureBindings({
    authenticatorExtensions: { required: true, allowedValidationCategories: [4], allowedBundleVersions: ["42"] },
  }));
});

test("assertions verify exact payload bytes and use atomic counters shared across audiences", async () => {
  await withSigningKey(async (mf, db, proof) => {
    const original = await proof(1);
    assert.equal((await post(mf, "verify", original)).status, 200);
    assert.equal(await code(await post(mf, "verify", original)), "invalid_challenge");
    const changed = await proof(2);
    assert.equal(await code(await post(mf, "verify", { ...changed, payload: changed.payload + "changed" })), "invalid_assertion");
    const unrelated = await proof(2, "gateway", undefined, "different");
    assert.equal(await code(await post(mf, "verify", unrelated)), "invalid_assertion");
    const apnw = await proof(2, "apnw", undefined, "binary");
    assert.equal(await code(await post(mf, "verify", { ...apnw, audience: "gateway" })), "invalid_challenge");
    assert.equal((await post(mf, "verify", { ...apnw, payload: "ambiguous" })).status, 400);
    const verified = await post(mf, "verify", apnw);
    assert.equal(verified.status, 200);
    const result = await verified.json();
    assert.equal(result.method, "app_attest");
    assert.equal(result.signCount, 2);
    const encodedText = await proof(3, "apnw");
    const encoded = { ...encodedText, payload: undefined, payloadBase64: Buffer.from(encodedText.payload).toString("base64") };
    assert.equal((await post(mf, "verify", encoded)).status, 200);
    const extension = { apple_bundle_version_01: "42", apple_validation_category_01: Uint8Array.of(4, 0, 0, 0) };
    const wrongCategory = { ...extension, apple_validation_category_01: Uint8Array.of(0, 0, 0, 0) };
    assert.equal(await code(await post(mf, "verify", await proof(4, "gateway", wrongCategory))), "build_not_allowed");
    assert.equal((await post(mf, "verify", await proof(5, "gateway", extension, "json"))).status, 200);
    const concurrent = await Promise.all([proof(6), proof(6, "apnw")]);
    const statuses = await Promise.all(concurrent.map(async (body) => (await post(mf, "verify", body)).status));
    assert.deepEqual(statuses.sort(), [200, 401]);
    assert.equal((await db.prepare("SELECT sign_count FROM app_attest_keys").first()).sign_count, 6);
  });
});

test("private health checks require valid configuration and the complete database schema", async () => {
  await withWorker(async (mf) => {
    const response = await post(mf, "health", {});
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
  });
  await withWorker(async (mf) => {
    assert.equal((await post(mf, "health", {})).status, 503);
  }, { APP_ATTEST_APPS: "invalid" });
  for (const migrations of [[], ["0001_app_attest.sql"], ["0001_app_attest.sql", "0002_enrollment_evidence.sql"]]) {
    await withWorker(async (mf) => {
      const response = await post(mf, "health", {});
      assert.equal(response.status, 503);
      assert.equal(await code(response), "verification_unavailable");
    }, {}, undefined, "", migrations);
  }
});

test("development attestations require opt-in and existing registrations can be revoked", async () => {
  for (const allowDevelopmentEnvironment of [false, true]) {
    await withWorker(async (mf, db) => {
      await db.prepare("INSERT INTO app_attest_keys VALUES ('one', ?1, ?2, 'unused', 'development', 0, CURRENT_TIMESTAMP)")
        .bind(keyId, apps.one.appleAppIds[0]).run();
      const response = await post(mf, "challenge", { purpose: "assertion" });
      const challenge = await response.json();
      assert.equal(challenge.registered, true);
      assert.equal(challenge.keyStatus, allowDevelopmentEnvironment ? "registered" : "revoked");
      if (!allowDevelopmentEnvironment) {
        assert.equal(await code(await post(mf, "verify", { challenge: challenge.challenge, assertion: "AA==", payload: "test" })), "unknown_key");
      }
    }, { APP_ATTEST_APPS: JSON.stringify({ ...apps, one: { ...apps.one, allowDevelopmentEnvironment } }) });
  }
  await withWorker(async (mf, db) => {
    await db.prepare("INSERT INTO app_attest_keys VALUES ('one', ?1, 'REMOVED.com.example.old', 'unused', 'production', 0, CURRENT_TIMESTAMP)").bind(keyId).run();
    assert.equal((await (await post(mf, "challenge", { purpose: "assertion" })).json()).keyStatus, "revoked");
  });
});

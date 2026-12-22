import assert from "node:assert/strict";
import { test } from "node:test";
import { decode, encode } from "cbor2";
import { Constructed, OctetString, Sequence } from "asn1js";
import { createHash } from "node:crypto";
import { allowedExtensions, assertionExtensions, verifyMacPolicy } from "../src/policy.ts";
import { verifyReceipt } from "../src/receipt.ts";
import fixture from "./fixtures/apple-attestation-production.json" with { type: "json" };

test("distribution and version policies apply to both property encodings and legacy clients", () => {
  const policy = { allowedValidationCategories: [4], allowedBundleVersions: ["12", "13"] };
  const extensions = assertionExtensions(Buffer.concat([Buffer.alloc(37), encode({ validationCategory: 4, bundleVersion: "12" })]));
  assert.deepEqual(extensions, { validationCategory: 4, bundleVersion: "12" });
  assert.equal(allowedExtensions(extensions, policy, "production"), true);
  assert.equal(allowedExtensions({ ...extensions, bundleVersion: "11" }, policy, "production"), false);
  assert.equal(allowedExtensions({ ...extensions, validationCategory: 2 }, policy, "production"), false);
  assert.equal(allowedExtensions({}, policy, "production"), false);
  assert.equal(allowedExtensions({}, undefined, "production"), true);
  assert.equal(allowedExtensions({ validationCategory: 4 }, { required: true }, "production"), false);
  assert.equal(allowedExtensions({ validationCategory: 3 }, undefined, "production"), false);
  assert.equal(allowedExtensions({ validationCategory: 3 }, undefined, "development"), true);
  assert.throws(() => assertionExtensions(Buffer.concat([Buffer.alloc(37), encode({ bundleVersion: 12 })])));
});

test("macOS requires Apple's exact ACL blob inside the certificate extension", () => {
  const expected = Buffer.from("MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB", "base64");
  const extension = (bytes) => new Sequence({ value: [
    new Constructed({ idBlock: { tagClass: 3, tagNumber: 3 }, value: [new OctetString({ valueHex: bytes })] }),
  ] }).toBER();
  verifyMacPolicy(extension(expected));
  assert.throws(() => verifyMacPolicy(extension(expected.subarray(1))));
  assert.throws(() => verifyMacPolicy(expected));
});

test("Apple CMS verification checks the signed receipt, identity, challenge, key and freshness independently", async () => {
  const { attStmt } = decode(Buffer.from(fixture.attestation, "base64"));
  const receipt = Buffer.from(attStmt.receipt);
  const context = {
    appleAppId: "V8H6LQ9448.io.uebelacker.AppAttestExample",
    leaf: attStmt.x5c[0],
    clientDataHash: createHash("sha256").update(Buffer.from(fixture.challenge, "base64")).digest(),
    environment: "production", now: Date.parse("2024-02-07T21:08:56.308Z"),
  };
  await verifyReceipt(receipt, context);
  await verifyReceipt(receipt, { ...context, now: context.now + 300_000 });
  for (const change of [
    { appleAppId: "TEAM.com.example.app" }, { leaf: attStmt.x5c[1] }, { clientDataHash: Buffer.alloc(32) },
    { environment: "development" }, { now: context.now - 1 }, { now: context.now + 300_001 },
  ]) await assert.rejects(verifyReceipt(receipt, { ...context, ...change }), /does not match/);
  const damaged = Buffer.from(receipt);
  const index = damaged.indexOf(Buffer.from("ATTEST"));
  assert.ok(index > 0);
  damaged[index] ^= 1;
  await assert.rejects(verifyReceipt(damaged, context), /signature/i);
});

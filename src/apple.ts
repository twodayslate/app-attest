import { createHash, X509Certificate } from "node:crypto";
import { decode } from "cbor2";
import { Certificate } from "pkijs";
import { verifyAttestation, verifyAssertion } from "node-app-attest";
import { allowedExtensions, assertionExtensions, cborOptions, verifyMacPolicy } from "./policy";
import { verifyReceipt } from "./receipt";
import type { AppRegistration } from "./types";
import type { AttestedKey } from "./store";

export function decodeBase64(value: string): Buffer {
  if (!value || value.length > 48_000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error("Invalid base64");
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) throw new Error("Invalid base64");
  return bytes;
}

function identity(appleAppId: string) {
  const separator = appleAppId.indexOf(".");
  return { teamIdentifier: appleAppId.slice(0, separator), bundleIdentifier: appleAppId.slice(separator + 1) };
}

function verifyCertificates(chain: Uint8Array[], now: number, requireMacPolicy: boolean): boolean {
  // node-app-attest pins the App Attestation Root and verifies both signatures.
  const [leaf, issuer] = chain.map((der) => new X509Certificate(der));
  if (leaf.ca || !issuer.ca || leaf.issuer !== issuer.subject) throw new Error("Invalid certificate order");
  for (const cert of [leaf, issuer]) {
    if (!(Date.parse(cert.validFrom) <= now && now <= Date.parse(cert.validTo))) throw new Error("Certificate out of date");
  }

  // iOS certificates can carry the same OID with a different platform policy.
  // Select the macOS requirement using the server registration, never a client flag.
  if (!requireMacPolicy) return false;
  const policies = Certificate.fromBER(leaf.raw).extensions?.filter((item) => item.extnID === "1.2.840.113635.100.8.6") ?? [];
  if (policies.length !== 1) throw new Error("Missing or duplicate macOS key policy");
  verifyMacPolicy(policies[0].extnValue.getValue());
  return true;
}

export async function attest(app: AppRegistration, keyId: string, challenge: string, attestation: string) {
  const bytes = decodeBase64(attestation);
  const { authData, attStmt } = decode<{ authData: Uint8Array; attStmt: { x5c: Uint8Array[] } }>(bytes, cborOptions);
  if (!(authData instanceof Uint8Array) || !(authData[32] & 0x40)) throw new Error("Missing credential data");
  // Use RP ID only to select a candidate. The verifier authenticates it below.
  const appleAppId = app.appleAppIds.find((id) => createHash("sha256").update(id).digest().equals(authData.subarray(0, 32)));
  if (!appleAppId) throw new Error("Unknown Apple identity");
  const result = verifyAttestation({
    attestation: bytes, keyId, challenge, ...identity(appleAppId),
    allowDevelopmentEnvironment: app.allowDevelopmentEnvironment === true,
    authenticatorExtensions: app.authenticatorExtensions,
  });
  if (!allowedExtensions(result, app.authenticatorExtensions, result.environment)) throw new Error("Disallowed app build");
  const now = Date.now();
  const macPolicyVerified = verifyCertificates(attStmt.x5c, now, app.macOSAppIds?.includes(appleAppId) === true);
  const clientDataHash = createHash("sha256").update(challenge).digest();
  await verifyReceipt(result.receipt, {
    appleAppId, leaf: attStmt.x5c[0], clientDataHash, environment: result.environment, now,
  });
  return { ...result, appleAppId, macPolicyVerified, clientDataHash: clientDataHash.toString("base64") };
}

// Callers still construct the payload from the actual request. Check the challenge
// in a defined position, never by searching for a substring anywhere in the body.
export function bindsChallenge(payload: string | Buffer, appId: string, challenge: string): boolean {
  if (!challenge) return false;
  if (typeof payload !== "string") {
    const prefix = Buffer.from(challenge);
    if (payload.subarray(0, prefix.length).equals(prefix)) return true;
    // A caller may also transport the same UTF-8 canonical format as base64.
    return bindsChallenge(new TextDecoder("utf-8", { fatal: true }).decode(payload), appId, challenge);
  }
  if (payload.trimStart().startsWith("{")) {
    const data = JSON.parse(payload);
    return data.challenge === challenge && (data.appId === undefined || data.appId === appId);
  }
  const [version, app, embedded] = payload.split("\n", 3);
  return !!version && app === appId && embedded === challenge;
}

export function assertRequest(app: AppRegistration, key: AttestedKey, assertion: string, payload: Buffer): number {
  const bytes = decodeBase64(assertion);
  const { authenticatorData } = decode<{ authenticatorData: Uint8Array }>(bytes, cborOptions);
  const result = verifyAssertion({
    assertion: bytes, payload, publicKey: key.public_key,
    ...identity(key.apple_app_id), signCount: key.sign_count,
  });
  if (!allowedExtensions(assertionExtensions(authenticatorData), app.authenticatorExtensions, key.environment)) {
    throw new Error("Disallowed app build");
  }
  return result.signCount;
}

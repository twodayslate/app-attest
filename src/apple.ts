import { createHash, X509Certificate } from "node:crypto";
import { decode } from "cbor2";
import { AsnError, Certificate } from "pkijs";
import { verifyAttestation, verifyAssertion } from "node-app-attest";
import { allowedExtensions, assertionExtensions, cborOptions, verifyMacPolicy } from "./policy.js";
import { verifyReceipt } from "./receipt.js";
import { InvalidProof } from "./proof.js";
import type { AppRegistration } from "./types.js";
import type { AttestedKey } from "./store.js";

export function decodeBase64(value: string, maxChars = 48_000): Buffer {
  if (!value || value.length > maxChars || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new InvalidProof("Invalid base64");
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) throw new InvalidProof("Invalid base64");
  return bytes;
}

function identity(appleAppId: string) {
  const separator = appleAppId.indexOf(".");
  return { teamIdentifier: appleAppId.slice(0, separator), bundleIdentifier: appleAppId.slice(separator + 1) };
}

function verifyCertificates(leafDer: Uint8Array, issuerDer: Uint8Array, now: number, requireMacPolicy: boolean): boolean {
  // node-app-attest pins the App Attestation Root and verifies both signatures.
  const leaf = new X509Certificate(leafDer);
  const issuer = new X509Certificate(issuerDer);
  if (leaf.ca || !issuer.ca || leaf.issuer !== issuer.subject) throw new InvalidProof("Invalid certificate order");
  for (const cert of [leaf, issuer]) {
    if (!(Date.parse(cert.validFrom) <= now && now <= Date.parse(cert.validTo))) throw new InvalidProof("Certificate out of date");
  }

  // iOS certificates can carry the same OID with a different platform policy.
  // Select the macOS requirement using the server registration, never a client flag.
  if (!requireMacPolicy) return false;
  const [policy, duplicate] = Certificate.fromBER(leaf.raw).extensions
    ?.filter((item) => item.extnID === "1.2.840.113635.100.8.6") ?? [];
  if (!policy || duplicate) throw new InvalidProof("Missing or duplicate macOS key policy");
  verifyMacPolicy(policy.extnValue.getValue());
  return true;
}

// node-app-attest 2.2.0 reports proof failures as plain Errors. Keep the
// adapter narrow so an unfamiliar runtime or library error remains retryable.
const rejectedAttestations = new Set([
  "invalid attestation", "number of decoded attestations is not 1",
  "no sub CA certificate found", "no client CA certificate found",
  "sub CA certificate is not signed by Apple App Attestation Root CA",
  "client CA certificate is not signed by Apple App Attestation CA 1",
  "nonce does not match", "keyId does not match", "appId does not match",
  "signCount is not 0", "aaguid is not valid", "development environment is not allowed",
  "credentialId does not match", "invalid authenticator data", "invalid authenticator extensions",
  "authenticator extensions are required", "invalid apple_validation_category_01 extension",
  "invalid apple_bundle_version_01 extension", "validation category is not allowed",
  "bundle version is not allowed",
]);

function verifyCredential(params: Parameters<typeof verifyAttestation>[0], chain: Uint8Array[]) {
  try {
    return verifyAttestation(params);
  } catch (error) {
    // The dependency masks every native X509Certificate exception with this
    // message. Only reject the proof if an independent parser confirms bad DER.
    if (error instanceof Error && error.message === "invalid certificate") {
      try {
        for (const der of chain) Certificate.fromBER(der);
      } catch (cause) {
        if (cause instanceof AsnError) throw new InvalidProof("Malformed certificate", { cause });
        throw cause;
      }
    }
    if (error instanceof Error && rejectedAttestations.has(error.message)) {
      throw new InvalidProof(error.message, { cause: error });
    }
    throw error;
  }
}

export async function attest(app: AppRegistration, keyId: string, challenge: string, attestation: string) {
  const bytes = decodeBase64(attestation);
  let decoded: { authData: Uint8Array; attStmt: { x5c: Uint8Array[] } };
  try { decoded = decode(bytes, cborOptions); }
  catch (cause) { throw new InvalidProof("Invalid attestation CBOR", { cause }); }
  if (!(decoded?.authData instanceof Uint8Array) || decoded.authData.length < 55 || !(decoded.authData[32]! & 0x40) ||
      !Array.isArray(decoded.attStmt?.x5c)) throw new InvalidProof("Missing credential data");
  const { authData, attStmt } = decoded;
  const [leaf, issuer] = attStmt.x5c;
  if (!leaf || !issuer) throw new InvalidProof("Missing credential certificate");
  const { authenticatorExtensions, receiptAppIds } = app;
  // Use RP ID only to select a candidate. The verifier authenticates it below.
  const appleAppId = app.appleAppIds.find((id) => createHash("sha256").update(id).digest().equals(authData.subarray(0, 32)));
  if (!appleAppId) throw new InvalidProof("Unknown Apple identity");
  const result = verifyCredential({
    attestation: bytes, keyId, challenge, ...identity(appleAppId),
    allowDevelopmentEnvironment: app.allowDevelopmentEnvironment === true,
    ...(authenticatorExtensions && { authenticatorExtensions }),
  }, attStmt.x5c);
  if (!allowedExtensions(result, authenticatorExtensions, result.environment)) throw new InvalidProof("Disallowed app build");
  const now = Date.now();
  const macPolicyVerified = verifyCertificates(leaf, issuer, now, app.macOSAppIds?.includes(appleAppId) === true);
  const clientDataHash = createHash("sha256").update(challenge).digest();
  await verifyReceipt(result.receipt, {
    appleAppId, leaf, clientDataHash, environment: result.environment, now,
    ...(receiptAppIds && { receiptAppIds }),
  });
  return { ...result, appleAppId, macPolicyVerified, clientDataHash: clientDataHash.toString("base64") };
}

// Callers still construct the payload from the actual request. Check the
// challenge in a defined position in each supported text format.
export function textBindsChallenge(payload: string, appId: string, challenge: string): boolean {
  if (!challenge) return false;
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
    throw new InvalidProof("Disallowed app build");
  }
  return result.signCount;
}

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

export async function attest(app: AppRegistration, keyId: string, challenge: string, attestation: string) {
  const { verifyAttestation } = await import("node-app-attest");
  const bytes = decodeBase64(attestation);
  for (const appleAppId of app.appleAppIds) {
    try {
      const result = await verifyAttestation({
        attestation: bytes, keyId, challenge, ...identity(appleAppId),
        allowDevelopmentEnvironment: app.allowDevelopmentEnvironment === true,
      });
      return { appleAppId, publicKey: result.publicKey, environment: result.environment };
    } catch {
      // Another registered Apple identity can represent a different platform of this app.
    }
  }
  throw new Error("Invalid attestation");
}

export async function assertRequest(key: AttestedKey, assertion: string, payload: Buffer): Promise<number> {
  const { verifyAssertion } = await import("node-app-attest");
  const result = await verifyAssertion({
    assertion: decodeBase64(assertion), payload, publicKey: key.public_key,
    ...identity(key.apple_app_id), signCount: key.sign_count,
  });
  return result.signCount;
}

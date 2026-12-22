import {
  type AsnSchemaType, type AsnType, compareSchema, fromBER, Integer, OctetString, Sequence, Set as ASNSet,
} from "asn1js";
import { AsnError, Certificate, ContentInfo, getCrypto, type ICryptoEngine, SignedData, SignedDataVerifyError } from "pkijs";
import { InvalidProof } from "./proof.js";

// Apple Root CA - G3, retrieved from https://www.apple.com/certificateauthority/AppleRootCA-G3.cer
// SHA-256 63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179.
// This trust anchor is distinct from the App Attestation Root used for x5c.
const appleRoot = Certificate.fromBER(Buffer.from(
  "MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwS" +
  "QXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9u" +
  "IEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcN" +
  "MTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBS" +
  "b290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9y" +
  "aXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49" +
  "AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtf" +
  "TjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517" +
  "IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySr" +
  "MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gA" +
  "MGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4" +
  "at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM" +
  "6BgD56KyKA==", "base64",
));

function attributes(payload: ArrayBuffer): Map<number, Buffer> {
  const { result, offset } = fromBER(payload);
  if (offset !== payload.byteLength || !(result instanceof ASNSet)) throw new InvalidProof("Invalid receipt payload");
  const fields = new Map<number, Buffer>();
  for (const field of result.valueBlock.value) {
    if (!(field instanceof Sequence) || field.valueBlock.value.length !== 3) throw new InvalidProof("Invalid receipt field");
    const [type, version, value] = field.valueBlock.value;
    if (!(type instanceof Integer) || !(version instanceof Integer) || !(value instanceof OctetString)) {
      throw new InvalidProof("Malformed receipt attribute");
    }
    const id = type.valueBlock.valueDec;
    if (fields.has(id)) throw new InvalidProof("Duplicate receipt field");
    fields.set(id, Buffer.from(value.getValue()));
  }
  return fields;
}

function parseCMS<T>(Type: { new (params: { schema: AsnType }): T; schema(): AsnSchemaType }, data: AsnType): T {
  try {
    return new Type({ schema: data });
  } catch (cause) {
    // PKIjs can throw a plain Error for a schema mismatch. Recheck only on
    // failure so unexpected exceptions on well-formed data stay retryable.
    if (cause instanceof AsnError || !compareSchema(data, data, Type.schema()).verified) {
      throw new InvalidProof("Malformed CMS receipt", { cause });
    }
    throw cause;
  }
}

async function verifySignature(signed: SignedData, now: number): Promise<void> {
  // PKIjs swallows exceptions during issuer lookup. Wrap its provider for this
  // enrollment only, keeping thrown errors distinct from a false signature.
  const provider = getCrypto(true);
  const engine: ICryptoEngine = Object.create(provider);
  let verifierFailure: Error | undefined;
  engine.verifyWithPublicKey = async (...args) => {
    try {
      return await provider.verifyWithPublicKey(...args);
    } catch (cause) {
      verifierFailure = new Error("Receipt verifier unavailable", { cause });
      throw verifierFailure;
    }
  };
  try {
    const verified = await signed.verify({
      signer: 0, checkChain: true, trustedCerts: [appleRoot], checkDate: new Date(now),
    }, engine);
    if (!verified) throw new InvalidProof("Invalid receipt signature");
  } catch (error) {
    if (verifierFailure) throw verifierFailure;
    // PKIjs also wraps unexpected WebCrypto exceptions in code 15. Only
    // classify explicit CMS validation failures as definitive rejections.
    if (error instanceof SignedDataVerifyError && (
      [1, 2, 3, 4, 7, 8, 9, 10].includes(error.code) ||
      (error.code === 5 && error.message.startsWith("Validation of signer's certificate failed:")) ||
      (error.code === 15 && error.message === "Error during verification: Message digest doesn't match")
    )) throw new InvalidProof("Invalid receipt signature or chain", { cause: error });
    throw error;
  }
}

interface ReceiptContext {
  appleAppId: string;
  receiptAppIds?: Record<string, string>;
  leaf: Uint8Array;
  clientDataHash: Buffer;
  environment: "development" | "production";
  now: number;
}

// https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk
export async function verifyReceipt(receipt: Buffer, context: ReceiptContext): Promise<void> {
  const { result, offset } = fromBER(receipt);
  if (offset !== receipt.length) throw new InvalidProof("Invalid CMS encoding");
  const container = parseCMS(ContentInfo, result);
  if (container.contentType !== ContentInfo.SIGNED_DATA) throw new InvalidProof("Expected CMS SignedData");
  const signed = parseCMS(SignedData, container.content);
  const { eContent, eContentType } = signed.encapContentInfo;
  if (eContentType !== ContentInfo.DATA || !(eContent instanceof OctetString) ||
      signed.signerInfos.length !== 1) throw new InvalidProof("Invalid receipt content");

  await verifySignature(signed, context.now);
  const fields = attributes(eContent.getValue());
  const created = Date.parse(fields.get(12)?.toString() ?? "");
  const expires = Date.parse(fields.get(21)?.toString() ?? "");
  const environment = fields.get(7)?.toString();
  const expected = context.environment === "development" ? "sandbox" : "production";
  // On macOS the RP can use a signing identifier different from the bundle ID.
  const receiptId = context.receiptAppIds?.[context.appleAppId] ?? context.appleAppId;
  // Field 3 contains the full DER credential certificate, including its public key.
  if (fields.get(6)?.toString() !== "ATTEST" || fields.get(2)?.toString() !== receiptId ||
      !fields.get(3)?.equals(context.leaf) || !fields.get(4)?.equals(context.clientDataHash) ||
      (environment !== undefined && environment !== expected) ||
      !Number.isFinite(created) || created > context.now || context.now - created > 300_000 ||
      !Number.isFinite(expires) || expires <= context.now) {
    throw new InvalidProof("Receipt does not match enrollment or is out of date");
  }
}

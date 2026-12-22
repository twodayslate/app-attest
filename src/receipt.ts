import { fromBER, Integer, OctetString, Sequence, Set as ASNSet } from "asn1js";
import { Certificate, ContentInfo, SignedData } from "pkijs";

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
  if (offset !== payload.byteLength || !(result instanceof ASNSet)) throw new Error("Invalid receipt payload");
  const fields = new Map<number, Buffer>();
  for (const field of result.valueBlock.value) {
    if (!(field instanceof Sequence) || field.valueBlock.value.length !== 3) throw new Error("Invalid receipt field");
    const [type, version, value] = field.valueBlock.value;
    if (!(type instanceof Integer) || !(version instanceof Integer) || !(value instanceof OctetString)) {
      throw new Error("Malformed receipt attribute");
    }
    const id = type.valueBlock.valueDec;
    if (fields.has(id)) throw new Error("Duplicate receipt field");
    fields.set(id, Buffer.from(value.getValue()));
  }
  return fields;
}

interface ReceiptContext {
  appleAppId: string;
  leaf: Uint8Array;
  clientDataHash: Buffer;
  environment: "development" | "production";
  now: number;
}

// https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk
export async function verifyReceipt(receipt: Buffer, context: ReceiptContext): Promise<void> {
  const { result, offset } = fromBER(receipt);
  if (offset !== receipt.length) throw new Error("Invalid CMS encoding");
  const container = new ContentInfo({ schema: result });
  if (container.contentType !== "1.2.840.113549.1.7.2") throw new Error("Expected CMS SignedData");
  const signed = new SignedData({ schema: container.content });
  const { eContent, eContentType } = signed.encapContentInfo;
  if (eContentType !== "1.2.840.113549.1.7.1" || !(eContent instanceof OctetString) ||
      signed.signerInfos.length !== 1) throw new Error("Invalid receipt content");
  const verified = await signed.verify({
    signer: 0, checkChain: true, trustedCerts: [appleRoot], checkDate: new Date(context.now),
  });
  if (!verified) throw new Error("Invalid receipt signature");

  const fields = attributes(eContent.getValue());
  const created = Date.parse(fields.get(12)?.toString() ?? "");
  const expires = Date.parse(fields.get(21)?.toString() ?? "");
  const environment = fields.get(7)?.toString();
  const expected = context.environment === "development" ? "sandbox" : "production";
  // Field 3 contains the full DER credential certificate, including its public key.
  if (fields.get(6)?.toString() !== "ATTEST" || fields.get(2)?.toString() !== context.appleAppId ||
      !fields.get(3)?.equals(context.leaf) || !fields.get(4)?.equals(context.clientDataHash) ||
      (environment !== undefined && environment !== expected) ||
      !Number.isFinite(created) || created > context.now || context.now - created > 300_000 ||
      !Number.isFinite(expires) || expires <= context.now) {
    throw new Error("Receipt does not match enrollment or is out of date");
  }
}

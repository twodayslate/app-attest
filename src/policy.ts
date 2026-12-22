import { createHash } from "node:crypto";
import { decode } from "cbor2";
import { fromBER, OctetString, Sequence, Constructed } from "asn1js";
import { InvalidProof } from "./proof.js";
import type { ExtensionPolicy } from "./types.js";

export const cborOptions = { rejectDuplicateKeys: true, maxDepth: 16 };

export interface ExtensionValues {
  validationCategory?: number;
  bundleVersion?: string;
}

// One identifier across audiences. Reordering an allowlist must not trigger re-enrollment.
export function buildPolicyId(policy?: ExtensionPolicy): string {
  const categories = policy?.allowedValidationCategories;
  const versions = policy?.allowedBundleVersions;
  return createHash("sha256").update(JSON.stringify([
    policy?.required === true,
    categories && [...new Set(categories)].sort(),
    versions && [...new Set(versions)].sort(),
  ])).digest("hex");
}

// The same distribution and version policy applies at enrollment and on each assertion.
// Legacy OS versions may omit these extensions. An allowlist requires its field.
export function allowedExtensions(values: ExtensionValues, policy: ExtensionPolicy | undefined,
                                  environment: "development" | "production"): boolean {
  const { validationCategory, bundleVersion } = values;
  const categories = policy?.allowedValidationCategories;
  const versions = policy?.allowedBundleVersions;
  if (validationCategory === undefined) {
    if (policy?.required || categories) return false;
  } else {
    const allowed = categories ?? (environment === "development" ? [2, 3, 4, 5, 6] : [2, 4, 5, 6]);
    if (!allowed.includes(validationCategory)) return false;
  }
  if (bundleVersion === undefined) return !policy?.required && !versions;
  return bundleVersion.trim().length > 0 && (!versions || versions.includes(bundleVersion));
}

export function assertionExtensions(data: Uint8Array): ExtensionValues {
  // Apple assertions can set AT (0x40) without including credential data.
  // The counter always ends at byte 37. Extensions may follow even with ED clear.
  if (data.length < 37) throw new InvalidProof("Malformed assertion data");
  if (data.length === 37 && !(data[32]! & 0x80)) return {};
  const map = decode(data.subarray(37), { ...cborOptions, preferMap: true });
  if (!(map instanceof Map)) throw new InvalidProof("Invalid assertion extensions");
  if ((map.has("apple_validation_category_01") && map.has("validationCategory")) ||
      (map.has("apple_bundle_version_01") && map.has("bundleVersion"))) {
    throw new InvalidProof("Ambiguous assertion extensions");
  }
  const values: ExtensionValues = {};
  const category = map.has("apple_validation_category_01") ? "apple_validation_category_01" : "validationCategory";
  const version = map.has("apple_bundle_version_01") ? "apple_bundle_version_01" : "bundleVersion";
  if (map.has(category)) {
    const value = map.get(category);
    if (value instanceof Uint8Array && value.length === 4) values.validationCategory = Buffer.from(value).readUInt32LE();
    else if (category === "validationCategory" && Number.isInteger(value)) values.validationCategory = value;
    else throw new InvalidProof("Invalid validation category");
  }
  if (map.has(version)) {
    const value = map.get(version);
    if (typeof value !== "string") throw new InvalidProof("Invalid bundle version");
    values.bundleVersion = value;
  }
  return values;
}

// Apple's fixed macOS policy for SIP and Full Security, OID 1.2.840.113635.100.8.6.
const macPolicy = Buffer.from("MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB", "base64");

export function verifyMacPolicy(encoded: ArrayBuffer): void {
  const { result, offset } = fromBER(encoded);
  if (offset !== encoded.byteLength || !(result instanceof Sequence) || result.valueBlock.value.length !== 1) {
    throw new InvalidProof("Invalid macOS key policy");
  }
  let [item] = result.valueBlock.value;
  if (item instanceof Constructed && item.idBlock.tagClass === 3 && item.valueBlock.value.length === 1) {
    [item] = item.valueBlock.value;
  }
  if (!(item instanceof OctetString) || !macPolicy.equals(new Uint8Array(item.getValue()))) {
    throw new InvalidProof("Unsupported macOS key policy");
  }
}

export interface ExtensionPolicy {
  /** Require both properties even for older clients. Allowlisting a field always requires it. */
  required?: boolean;
  allowedValidationCategories?: number[];
  allowedBundleVersions?: string[];
}

export interface AppRegistration {
  appleAppIds: string[];
  /** Subset of appleAppIds using native macOS signing identifiers. */
  macOSAppIds?: string[];
  /** Expected receipt App ID (team ID + bundle ID) keyed by the full RP identity. */
  receiptAppIds?: Record<string, string>;
  authenticatorExtensions?: ExtensionPolicy;
  audiences: string[];
  allowDevelopmentEnvironment?: boolean;
}

export interface Env {
  DB: D1Database;
  APP_ATTEST_APPS?: string;
  APP_ATTEST_DEVELOPER_KEYS?: string;
}

export interface AppAttestContext {
  appId: string;
  /** A trusted identifier supplied by the calling Worker, never by its HTTP client. */
  audience: string;
}

export interface ChallengeRequest extends AppAttestContext {
  keyId: string;
  purpose: "attestation" | "assertion";
}

export interface AttestationRequest extends AppAttestContext {
  keyId: string;
  challenge: string;
  attestation: string;
}

export interface VerificationRequest extends AppAttestContext {
  developerKey?: string;
  keyId?: string;
  challenge?: string;
  assertion?: string;
  /** The exact client data hashed by the app before calling generateAssertion. */
  payload?: string;
  /** Exact binary client data, mutually exclusive with payload. */
  payloadBase64?: string;
}

export type VerificationCode =
  | "missing" | "unknown_app" | "audience_not_allowed" | "invalid_request"
  | "invalid_developer_key" | "invalid_assertion" | "unknown_key"
  | "invalid_challenge" | "invalid_counter" | "invalid_attestation" | "build_not_allowed"
  | "auth_configuration_invalid" | "verification_unavailable";

export interface Failure {
  ok: false;
  code: VerificationCode;
  /** Revision that denied a verified proof. Present only for build_not_allowed. */
  buildPolicyId?: string;
  /** An authentic key is registered even when the proof's build is denied. */
  registered?: boolean;
}

export interface VerifiedIdentity {
  ok: true;
  appId: string;
  audience: string;
  method: "app_attest" | "developer_key";
  appleAppId?: string;
  environment?: "production" | "development";
  signCount?: number;
}

export interface KeyRequest extends AppAttestContext { keyId: string }

export interface EnrollmentEvidence {
  attestation: string;
  client_data_hash: string;
  attested_at: number;
}

export interface KeyResponse extends AppAttestContext {
  ok: true;
  appleAppId: string;
  publicKey: string;
  environment: "production" | "development";
  signCount: number;
  evidence: EnrollmentEvidence | null;
}

export interface ChallengeResponse {
  ok: true;
  challenge: string;
  registered: boolean;
  keyStatus: "unknown" | "registered" | "revoked";
  expiresIn: number;
  buildPolicyId?: string;
}

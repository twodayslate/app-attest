export interface AppRegistration {
  appleAppIds: string[];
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
}

export type VerificationCode =
  | "missing" | "unknown_app" | "audience_not_allowed" | "invalid_request"
  | "invalid_developer_key" | "invalid_assertion" | "unknown_key"
  | "invalid_challenge" | "invalid_counter" | "invalid_attestation"
  | "auth_configuration_invalid" | "verification_unavailable";

export interface Failure {
  ok: false;
  code: VerificationCode;
}

export interface VerifiedIdentity {
  ok: true;
  appId: string;
  audience: string;
  method: "app_attest" | "developer_key";
  appleAppId?: string;
  environment?: "production" | "development";
}

export interface ChallengeResponse {
  ok: true;
  challenge: string;
  registered: boolean;
  expiresIn: number;
}

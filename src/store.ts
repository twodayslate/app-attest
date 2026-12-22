import type { EnrollmentEvidence } from "./types";
import type { attest } from "./apple";

const liveEnrollment = `challenge = ?1 AND app_id = ?2 AND audience = ?3 AND key_id = ?4
  AND purpose = 'attestation' AND expires_at > ?5`;

export type ChallengePurpose = "attestation" | "assertion";

export interface AttestedKey {
  app_id: string;
  key_id: string;
  apple_app_id: string;
  public_key: string;
  environment: "production" | "development";
  sign_count: number;
  mac_policy_verified: number | null;
  validation_category: number | null;
  bundle_version: string | null;
}

export class AuthStore {
  constructor(private readonly db: D1Database) {}

  async challenge(appId: string, audience: string, keyId: string, purpose: ChallengePurpose): Promise<string> {
    const value = crypto.randomUUID() + crypto.randomUUID();
    const now = Date.now();
    await this.db.batch([
      this.db.prepare("DELETE FROM app_attest_challenges WHERE expires_at <= ?1").bind(now),
      this.db.prepare(`INSERT INTO app_attest_challenges (challenge, app_id, audience, key_id, purpose, expires_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)`).bind(value, appId, audience, keyId, purpose, now + 300_000),
    ]);
    return value;
  }

  async consume(challenge: string, appId: string, audience: string, keyId: string, purpose: ChallengePurpose): Promise<boolean> {
    const row = await this.db.prepare(`DELETE FROM app_attest_challenges
      WHERE challenge = ?1 AND app_id = ?2 AND audience = ?3 AND key_id = ?4 AND purpose = ?5 AND expires_at > ?6 RETURNING challenge`)
      .bind(challenge, appId, audience, keyId, purpose, Date.now()).first();
    return row !== null;
  }

  key(appId: string, keyId: string): Promise<AttestedKey | null> {
    return this.db.prepare(`SELECT k.*, e.mac_policy_verified, e.validation_category, e.bundle_version
      FROM app_attest_keys k LEFT JOIN app_attest_evidence e USING (app_id, key_id)
      WHERE k.app_id = ?1 AND k.key_id = ?2`)
      .bind(appId, keyId).first<AttestedKey>();
  }

  evidence(appId: string, keyId: string): Promise<EnrollmentEvidence | null> {
    return this.db.prepare("SELECT attestation,client_data_hash,attested_at FROM app_attest_evidence WHERE app_id = ?1 AND key_id = ?2")
      .bind(appId, keyId).first<EnrollmentEvidence>();
  }

  async canEnroll(challenge: string, appId: string, audience: string, keyId: string): Promise<boolean> {
    const row = await this.db.prepare(`SELECT 1 FROM app_attest_challenges WHERE ${liveEnrollment}`)
      .bind(challenge, appId, audience, keyId, Date.now()).first();
    return row !== null;
  }

  async enroll(challenge: string, appId: string, audience: string, proof: string,
               verified: Awaited<ReturnType<typeof attest>>) {
    const { keyId, appleAppId, publicKey, environment, clientDataHash, receipt } = verified;
    const scope = [challenge, appId, audience, keyId, Date.now()];
    const identity = [appleAppId, publicKey, environment];

    // The preflight read is only an optimization. Recheck the entire scope inside
    // D1's transaction. A concurrent winner leaves no source rows for either insert.
    const [, evidence, consumed] = await this.db.batch([
      this.db.prepare(`INSERT INTO app_attest_keys
        (app_id, key_id, apple_app_id, public_key, environment, sign_count)
        SELECT app_id, key_id, ?6, ?7, ?8, 0 FROM app_attest_challenges WHERE ${liveEnrollment}
        ON CONFLICT(app_id, key_id) DO NOTHING`).bind(...scope, ...identity),
      this.db.prepare(`INSERT INTO app_attest_evidence
        (app_id, key_id, attested_at, attestation, client_data_hash, receipt,
         validation_category, bundle_version, mac_policy_verified)
        SELECT app_id, key_id, ?5, ?9, ?10, ?11, ?12, ?13, ?14 FROM app_attest_challenges
        WHERE ${liveEnrollment} AND EXISTS (
          SELECT 1 FROM app_attest_keys WHERE app_id = ?2 AND key_id = ?4
          AND apple_app_id = ?6 AND public_key = ?7 AND environment = ?8
        )
        ON CONFLICT(app_id, key_id) DO UPDATE SET
          attested_at = excluded.attested_at, attestation = excluded.attestation,
          client_data_hash = excluded.client_data_hash, receipt = excluded.receipt,
          validation_category = excluded.validation_category, bundle_version = excluded.bundle_version,
          mac_policy_verified = excluded.mac_policy_verified
        RETURNING key_id`).bind(...scope, ...identity, proof, clientDataHash, receipt,
          verified.validationCategory ?? null, verified.bundleVersion ?? null, Number(verified.macPolicyVerified)),
      this.db.prepare(`DELETE FROM app_attest_challenges WHERE ${liveEnrollment} RETURNING challenge`).bind(...scope),
    ]);
    if (!consumed.results.length) return "invalid_challenge";
    if (!evidence.results.length) return "invalid_attestation";
    return "ok";
  }

  async advance(appId: string, keyId: string, counter: number): Promise<boolean> {
    const row = await this.db.prepare(`UPDATE app_attest_keys SET sign_count = ?3
      WHERE app_id = ?1 AND key_id = ?2 AND sign_count < ?3 RETURNING key_id`)
      .bind(appId, keyId, counter).first();
    return row !== null;
  }
}

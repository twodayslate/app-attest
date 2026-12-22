import type { EnrollmentEvidence } from "./types";

export type ChallengePurpose = "attestation" | "assertion";

export interface AttestedKey {
  app_id: string;
  key_id: string;
  apple_app_id: string;
  public_key: string;
  environment: "production" | "development";
  sign_count: number;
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
    return this.db.prepare("SELECT * FROM app_attest_keys WHERE app_id = ?1 AND key_id = ?2")
      .bind(appId, keyId).first<AttestedKey>();
  }

  evidence(appId: string, keyId: string): Promise<EnrollmentEvidence | null> {
    return this.db.prepare("SELECT attestation,client_data_hash,attested_at FROM app_attest_evidence WHERE app_id = ?1 AND key_id = ?2")
      .bind(appId, keyId).first<EnrollmentEvidence>();
  }

  async register(appId: string, keyId: string, appleAppId: string, publicKey: string, environment: string,
                 attestation: string, clientDataHash: string): Promise<boolean> {
    const results = await this.db.batch([
      this.db.prepare(`INSERT INTO app_attest_keys (app_id,key_id,apple_app_id,public_key,environment,sign_count)
        VALUES (?1,?2,?3,?4,?5,0) ON CONFLICT(app_id,key_id) DO UPDATE SET key_id = excluded.key_id
        WHERE app_attest_keys.apple_app_id = excluded.apple_app_id AND app_attest_keys.public_key = excluded.public_key
          AND app_attest_keys.environment = excluded.environment RETURNING key_id`)
        .bind(appId, keyId, appleAppId, publicKey, environment),
      this.db.prepare(`INSERT INTO app_attest_evidence (app_id,key_id,attestation,client_data_hash,attested_at)
        SELECT ?1,?2,?6,?7,?8 WHERE EXISTS (SELECT 1 FROM app_attest_keys
          WHERE app_id = ?1 AND key_id = ?2 AND apple_app_id = ?3 AND public_key = ?4 AND environment = ?5)
        ON CONFLICT(app_id,key_id) DO NOTHING`)
        .bind(appId, keyId, appleAppId, publicKey, environment, attestation, clientDataHash, Date.now()),
    ]);
    return results[0].results.length > 0;
  }

  async migrate(appId: string, keyId: string, appleAppId: string, publicKey: string, environment: string, signCount: number): Promise<boolean> {
    const row = await this.db.prepare(`INSERT INTO app_attest_keys (app_id,key_id,apple_app_id,public_key,environment,sign_count)
      VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(app_id,key_id) DO UPDATE SET
        sign_count = MAX(app_attest_keys.sign_count, excluded.sign_count)
      WHERE app_attest_keys.apple_app_id = excluded.apple_app_id AND app_attest_keys.public_key = excluded.public_key
        AND app_attest_keys.environment = excluded.environment RETURNING key_id`)
      .bind(appId, keyId, appleAppId, publicKey, environment, signCount).first();
    return row !== null;
  }

  async advance(appId: string, keyId: string, counter: number): Promise<boolean> {
    const row = await this.db.prepare(`UPDATE app_attest_keys SET sign_count = ?3
      WHERE app_id = ?1 AND key_id = ?2 AND sign_count < ?3 RETURNING key_id`)
      .bind(appId, keyId, counter).first();
    return row !== null;
  }
}

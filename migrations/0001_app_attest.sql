CREATE TABLE app_attest_keys (
    app_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    apple_app_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    environment TEXT NOT NULL CHECK (environment IN ('production', 'development')),
    sign_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (app_id, key_id)
);

CREATE TABLE app_attest_challenges (
    challenge TEXT PRIMARY KEY,
    app_id TEXT NOT NULL,
    audience TEXT NOT NULL,
    key_id TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('attestation', 'assertion')),
    expires_at INTEGER NOT NULL
);
CREATE INDEX app_attest_challenges_expiry ON app_attest_challenges(expires_at);

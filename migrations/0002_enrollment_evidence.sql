CREATE TABLE app_attest_evidence (
    app_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    attestation TEXT NOT NULL,
    client_data_hash TEXT NOT NULL,
    attested_at INTEGER NOT NULL,
    PRIMARY KEY (app_id, key_id)
);

-- Pre-existing evidence has no verified receipt or macOS policy until re-enrollment.
ALTER TABLE app_attest_evidence ADD COLUMN receipt BLOB;
ALTER TABLE app_attest_evidence ADD COLUMN validation_category INTEGER;
ALTER TABLE app_attest_evidence ADD COLUMN bundle_version TEXT;
ALTER TABLE app_attest_evidence ADD COLUMN mac_policy_verified INTEGER NOT NULL DEFAULT 0 CHECK (mac_policy_verified IN (0, 1));

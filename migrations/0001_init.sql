-- OpenTalk OTPL2 License Server — Esquema inicial para Cloudflare D1 (SQLite)

CREATE TABLE IF NOT EXISTS developers (
    dev_id TEXT PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    password_iters INTEGER NOT NULL DEFAULT 100000,
    recovery_salt TEXT NOT NULL,
    recovery_hash TEXT NOT NULL,
    sign_pub_spki TEXT NOT NULL,
    enc_dev_secret TEXT NOT NULL,
    enc_author_backup TEXT NOT NULL,
    enc_recovery_backup TEXT NOT NULL,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_hash TEXT PRIMARY KEY,
    dev_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (dev_id) REFERENCES developers(dev_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_dev ON sessions(dev_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS licenses (
    license_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    dev_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL DEFAULT 0,
    max_devices INTEGER NOT NULL DEFAULT 1,
    strict_attestation INTEGER NOT NULL DEFAULT 1,
    revoked INTEGER NOT NULL DEFAULT 0,
    label TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (dev_id) REFERENCES developers(dev_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_licenses_dev ON licenses(dev_id);

CREATE TABLE IF NOT EXISTS activations (
    license_id TEXT NOT NULL,
    device_fp TEXT NOT NULL,
    attestation_level TEXT NOT NULL,
    activated_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    PRIMARY KEY (license_id, device_fp),
    FOREIGN KEY (license_id) REFERENCES licenses(license_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_activations_license ON activations(license_id);

CREATE TABLE IF NOT EXISTS challenges (
    challenge_id TEXT PRIMARY KEY,
    nonce_b64 TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_challenges_expires ON challenges(expires_at);

CREATE TABLE IF NOT EXISTS recover_tokens (
    reset_hash TEXT PRIMARY KEY,
    dev_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (dev_id) REFERENCES developers(dev_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_recover_expires ON recover_tokens(expires_at);

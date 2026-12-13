export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(column?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  DB: D1DatabaseLike;
  KEK_HEX: string;
  PASSWORD_PEPPER: string;
  SERVER_SIGNING_PRIVATE_JWK: string;
  ALLOWED_APK_DIGESTS?: string;
  APP_PACKAGE_NAME?: string;
  LEASE_TTL_HOURS?: string;
  SESSION_TTL_HOURS?: string;
  CHALLENGE_TTL_SECONDS?: string;
  RESET_TTL_SECONDS?: string;
  GOOGLE_ATTESTATION_ROOTS_URL?: string;
  GOOGLE_ATTESTATION_STATUS_URL?: string;
  EXTRA_ATTESTATION_ROOTS_PEM?: string;
}

export interface DeveloperRow {
  dev_id: string;
  handle: string;
  password_salt: string;
  password_hash: string;
  password_iters: number;
  recovery_salt: string;
  recovery_hash: string;
  sign_pub_spki: string;
  enc_dev_secret: string;
  enc_author_backup: string;
  enc_recovery_backup: string;
  failed_logins: number;
  locked_until: number;
  created_at: number;
  updated_at: number;
}

export interface LicenseRow {
  license_id: string;
  token_hash: string;
  token_prefix: string;
  dev_id: string;
  scope: string;
  expires_at: number;
  max_devices: number;
  strict_attestation: number;
  revoked: number;
  label: string;
  created_at: number;
  updated_at: number;
}

export interface ActivationRow {
  license_id: string;
  device_fp: string;
  attestation_level: string;
  activated_at: number;
  last_seen_at: number;
}

export interface LeasePayload {
  v: 2;
  dev_id: string;
  handle: string;
  module_id: string;
  salt: string;
  device_fp: string;
  wrapped_dek: string;
  license_id: string;
  license_expires_at: number;
  lease_until: number;
  issued_at: number;
  attestation_level: string;
}

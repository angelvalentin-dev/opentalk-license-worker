import { verifyAndroidKeyAttestation } from "./attestation.ts";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  concatBytes,
  deriveModuleDek,
  fromBase64,
  fromHex,
  generateOpaqueToken,
  importServerSigningKey,
  isValidHandle,
  isValidModuleId,
  MAX_WORKERS_PBKDF2_ITERS,
  normalizeHandle,
  normalizeModuleId,
  normalizeToken,
  parseRsa2048Spki,
  pbkdf2Sha256,
  randomBytes,
  sha256Hex,
  signEcdsaP256Der,
  timingSafeEqual,
  toBase64,
  toHex,
  utf8,
  validateEcdsaP256Spki,
  wrapKeyRsaOaepSha256Mgf1Sha1,
} from "./crypto.ts";
import type { ActivationRow, DeveloperRow, Env, LeasePayload, LicenseRow } from "./types.ts";

const MAX_BODY_BYTES = 64 * 1024;
const MAX_BACKUP_B64_LEN = 12 * 1024;
const MAX_FAILED_LOGINS = 5;
const BASE_LOCK_MS = 15 * 60 * 1000;
const MAX_LOCK_MS = 24 * 60 * 60 * 1000;

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extraHeaders,
    },
  });
}

function errorResponse(code: string, message: string, status: number, extra?: Record<string, unknown>): Response {
  return jsonResponse({ ok: false, error: code, message, ...extra }, status);
}

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  const contentLength = request.headers.get("content-length");
  if (contentLength && Number(contentLength) > MAX_BODY_BYTES) {
    throw new HttpError(413, "payload_too_large", "El cuerpo de la petición supera el límite permitido.");
  }
  const buf = new Uint8Array(await request.arrayBuffer());
  if (buf.byteLength > MAX_BODY_BYTES) {
    throw new HttpError(413, "payload_too_large", "El cuerpo de la petición supera el límite permitido.");
  }
  if (buf.byteLength === 0) return {};
  try {
    const parsed = JSON.parse(new TextDecoder().decode(buf));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Expected JSON object");
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "invalid_json", "JSON inválido.");
  }
}

class HttpError extends Error {
  status: number;
  code: string;
  extra?: Record<string, unknown>;
  constructor(status: number, code: string, message: string, extra?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

function requireString(body: Record<string, unknown>, key: string, maxLen = 512): string {
  const val = body[key];
  if (typeof val !== "string" || val.trim().length === 0 || val.length > maxLen) {
    throw new HttpError(400, "invalid_field", `Campo inválido o ausente: ${key}`);
  }
  return val;
}

function decodeExactB64(b64: string, expectedLen: number, fieldName: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(b64);
  } catch {
    throw new HttpError(400, "invalid_base64", `Base64 inválido en ${fieldName}`);
  }
  if (bytes.length !== expectedLen) {
    throw new HttpError(400, "invalid_length", `Tamaño inválido en ${fieldName}`);
  }
  return bytes;
}

function getKekBytes(env: Env): Uint8Array {
  if (!env.KEK_HEX || env.KEK_HEX.trim().length !== 64) {
    throw new HttpError(500, "server_misconfigured", "KEK_HEX no está configurado correctamente.");
  }
  return fromHex(env.KEK_HEX);
}

function getPepperBytes(env: Env): Uint8Array {
  if (!env.PASSWORD_PEPPER || env.PASSWORD_PEPPER.length < 32) {
    throw new HttpError(500, "server_misconfigured", "PASSWORD_PEPPER no está configurado.");
  }
  return utf8(env.PASSWORD_PEPPER);
}

async function hashVerifier(verifierBytes: Uint8Array, salt: Uint8Array, pepper: Uint8Array, iters: number): Promise<Uint8Array> {
  return pbkdf2Sha256(concatBytes(verifierBytes, pepper), salt, iters, 32);
}

async function hashSessionToken(token: string, env: Env): Promise<string> {
  return sha256Hex(utf8(`ot-session:${token}:${env.PASSWORD_PEPPER}`));
}

async function hashLicenseToken(normalizedToken: string, env: Env): Promise<string> {
  return sha256Hex(utf8(`ot-license:${normalizedToken}:${env.PASSWORD_PEPPER}`));
}

async function hashResetToken(token: string, env: Env): Promise<string> {
  return sha256Hex(utf8(`ot-reset:${token}:${env.PASSWORD_PEPPER}`));
}

function parseScopeInput(raw: unknown): string {
  if (raw === "*") return "*";
  if (Array.isArray(raw)) {
    if (raw.length === 0 || raw.length > 64) {
      throw new HttpError(400, "invalid_scope", "El alcance debe contener entre 1 y 64 módulos o '*'.");
    }
    const normalized = Array.from(
      new Set(
        raw.map((item) => {
          if (typeof item !== "string") {
            throw new HttpError(400, "invalid_scope", "Cada elemento del alcance debe ser texto.");
          }
          const id = normalizeModuleId(item);
          if (!isValidModuleId(id)) {
            throw new HttpError(400, "invalid_scope", `Identificador de módulo inválido: ${item}`);
          }
          return id;
        })
      )
    );
    return JSON.stringify(normalized);
  }
  throw new HttpError(400, "invalid_scope", "El alcance debe ser '*' o una lista de módulos.");
}

function scopeAllowsModule(storedScope: string, moduleId: string): boolean {
  if (storedScope === "*") return true;
  try {
    const arr = JSON.parse(storedScope);
    return Array.isArray(arr) && arr.includes(moduleId);
  } catch {
    return false;
  }
}

function formatScopeForClient(storedScope: string): "*" | string[] {
  if (storedScope === "*") return "*";
  try {
    const arr = JSON.parse(storedScope);
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

async function createDeveloperSession(env: Env, devId: string, now: number): Promise<{ token: string; expiresAt: number }> {
  const ttlHours = Math.max(1, Number(env.SESSION_TTL_HOURS) || 720);
  const expiresAt = now + ttlHours * 3600 * 1000;
  const rawToken = toBase64(randomBytes(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const token = `ots_${rawToken}`;
  const sessionHash = await hashSessionToken(token, env);
  await env.DB.prepare(
    "INSERT INTO sessions (session_hash, dev_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  )
    .bind(sessionHash, devId, expiresAt, now)
    .run();
  return { token, expiresAt };
}

async function authenticateDeveloper(request: Request, env: Env, now: number): Promise<DeveloperRow> {
  const auth = request.headers.get("authorization") || "";
  if (!auth.startsWith("Bearer ")) {
    throw new HttpError(401, "unauthorized", "Falta el token de sesión del desarrollador.");
  }
  const token = auth.slice(7).trim();
  if (!token || token.length > 256) {
    throw new HttpError(401, "unauthorized", "Token de sesión inválido.");
  }
  const sessionHash = await hashSessionToken(token, env);
  const row = await env.DB.prepare(
    `SELECT d.* FROM sessions s
     INNER JOIN developers d ON d.dev_id = s.dev_id
     WHERE s.session_hash = ? AND s.expires_at > ?`
  )
    .bind(sessionHash, now)
    .first<DeveloperRow>();
  if (!row) {
    throw new HttpError(401, "unauthorized", "Sesión expirada o inválida.");
  }
  return row;
}

async function handleHealth(env: Env): Promise<Response> {
  const signing = await importServerSigningKey(env.SERVER_SIGNING_PRIVATE_JWK);
  return jsonResponse({
    ok: true,
    service: "opentalk-license-worker",
    protocol: "OTPL2",
    server_pub_spki_b64: toBase64(signing.publicSpki),
    server_key_fp: signing.fingerprint,
    now: Date.now(),
  });
}

async function handleDevRegister(request: Request, env: Env, now: number): Promise<Response> {
  const body = await readJsonBody(request);
  const handle = normalizeHandle(requireString(body, "handle", 48));
  if (!isValidHandle(handle)) {
    throw new HttpError(
      400,
      "invalid_handle",
      "El nombre de desarrollador debe tener entre 3 y 24 caracteres (letras minúsculas, números, guion o guion bajo)."
    );
  }

  const authVerifier = decodeExactB64(requireString(body, "auth_verifier_b64", 128), 32, "auth_verifier_b64");
  const recoveryVerifier = decodeExactB64(
    requireString(body, "recovery_verifier_b64", 128),
    32,
    "recovery_verifier_b64"
  );
  const signPubSpkiB64 = requireString(body, "sign_pub_spki_b64", 256);
  const signPubSpki = fromBase64(signPubSpkiB64);
  if (!validateEcdsaP256Spki(signPubSpki)) {
    throw new HttpError(400, "invalid_public_key", "La clave pública de firma debe ser ECDSA P-256 válida.");
  }
  const devSecret = decodeExactB64(requireString(body, "dev_secret_b64", 128), 32, "dev_secret_b64");
  const encAuthorBackup = requireString(body, "enc_author_backup", MAX_BACKUP_B64_LEN);
  const encRecoveryBackup = requireString(body, "enc_recovery_backup", MAX_BACKUP_B64_LEN);

  try {
    const existing = await env.DB.prepare("SELECT dev_id FROM developers WHERE handle = ?")
      .bind(handle)
      .first<{ dev_id: string }>();
    if (existing) {
      throw new HttpError(409, "handle_taken", "Ese nombre de desarrollador ya está en uso.");
    }

    const devId = `dev_${toHex(randomBytes(12))}`;
    const pepper = getPepperBytes(env);
    const kek = getKekBytes(env);

    const passwordSalt = randomBytes(16);
    const passwordHash = await hashVerifier(authVerifier, passwordSalt, pepper, MAX_WORKERS_PBKDF2_ITERS);
    const recoverySalt = randomBytes(16);
    const recoveryHash = await hashVerifier(recoveryVerifier, recoverySalt, pepper, MAX_WORKERS_PBKDF2_ITERS);
    const encDevSecret = await aesGcmEncrypt(kek, devSecret, utf8(`ot-dev-secret:${devId}`));

    await env.DB.prepare(
      `INSERT INTO developers (
        dev_id, handle, password_salt, password_hash, password_iters,
        recovery_salt, recovery_hash, sign_pub_spki, enc_dev_secret,
        enc_author_backup, enc_recovery_backup, failed_logins, locked_until,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)`
    )
      .bind(
        devId,
        handle,
        toBase64(passwordSalt),
        toBase64(passwordHash),
        MAX_WORKERS_PBKDF2_ITERS,
        toBase64(recoverySalt),
        toBase64(recoveryHash),
        toBase64(signPubSpki),
        toBase64(encDevSecret),
        encAuthorBackup,
        encRecoveryBackup,
        now,
        now
      )
      .run();

    const session = await createDeveloperSession(env, devId, now);
    return jsonResponse(
      {
        ok: true,
        dev_id: devId,
        handle,
        sign_pub_spki_b64: toBase64(signPubSpki),
        session_token: session.token,
        expires_at: session.expiresAt,
      },
      201
    );
  } finally {
    devSecret.fill(0);
    authVerifier.fill(0);
    recoveryVerifier.fill(0);
  }
}

async function handleDevLogin(request: Request, env: Env, now: number): Promise<Response> {
  const body = await readJsonBody(request);
  const handle = normalizeHandle(requireString(body, "handle", 48));
  const authVerifier = decodeExactB64(requireString(body, "auth_verifier_b64", 128), 32, "auth_verifier_b64");
  const pepper = getPepperBytes(env);

  try {
    const dev = await env.DB.prepare("SELECT * FROM developers WHERE handle = ?")
      .bind(handle)
      .first<DeveloperRow>();

    if (!dev) {
      // Constant-work dummy derivation to avoid timing enumeration of handles
      await hashVerifier(authVerifier, randomBytes(16), pepper, MAX_WORKERS_PBKDF2_ITERS);
      throw new HttpError(401, "invalid_credentials", "Nombre de desarrollador o contraseña incorrectos.");
    }

    if (dev.locked_until > now) {
      throw new HttpError(429, "account_locked", "Cuenta bloqueada temporalmente por demasiados intentos.", {
        retry_after_ms: dev.locked_until - now,
      });
    }

    const iters = Math.min(dev.password_iters || MAX_WORKERS_PBKDF2_ITERS, MAX_WORKERS_PBKDF2_ITERS);
    const computed = await hashVerifier(authVerifier, fromBase64(dev.password_salt), pepper, iters);
    const expected = fromBase64(dev.password_hash);
    if (!timingSafeEqual(computed, expected)) {
      const nextFails = (dev.failed_logins || 0) + 1;
      const lockedUntil =
        nextFails >= MAX_FAILED_LOGINS
          ? now + Math.min(BASE_LOCK_MS * Math.pow(2, nextFails - MAX_FAILED_LOGINS), MAX_LOCK_MS)
          : 0;
      await env.DB.prepare("UPDATE developers SET failed_logins = ?, locked_until = ?, updated_at = ? WHERE dev_id = ?")
        .bind(nextFails, lockedUntil, now, dev.dev_id)
        .run();
      throw new HttpError(401, "invalid_credentials", "Nombre de desarrollador o contraseña incorrectos.");
    }

    await env.DB.prepare("UPDATE developers SET failed_logins = 0, locked_until = 0, updated_at = ? WHERE dev_id = ?")
      .bind(now, dev.dev_id)
      .run();

    const session = await createDeveloperSession(env, dev.dev_id, now);
    return jsonResponse({
      ok: true,
      dev_id: dev.dev_id,
      handle: dev.handle,
      sign_pub_spki_b64: dev.sign_pub_spki,
      enc_author_backup: dev.enc_author_backup,
      session_token: session.token,
      expires_at: session.expiresAt,
    });
  } finally {
    authVerifier.fill(0);
  }
}

async function handleDevLogout(request: Request, env: Env): Promise<Response> {
  const auth = request.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ")) {
    const token = auth.slice(7).trim();
    if (token) {
      const sessionHash = await hashSessionToken(token, env);
      await env.DB.prepare("DELETE FROM sessions WHERE session_hash = ?").bind(sessionHash).run();
    }
  }
  return jsonResponse({ ok: true });
}

async function handleDevRecoverStart(request: Request, env: Env, now: number): Promise<Response> {
  const body = await readJsonBody(request);
  const handle = normalizeHandle(requireString(body, "handle", 48));
  const recoveryVerifier = decodeExactB64(
    requireString(body, "recovery_verifier_b64", 128),
    32,
    "recovery_verifier_b64"
  );
  const pepper = getPepperBytes(env);

  try {
    const dev = await env.DB.prepare("SELECT * FROM developers WHERE handle = ?")
      .bind(handle)
      .first<DeveloperRow>();
    if (!dev) {
      await hashVerifier(recoveryVerifier, randomBytes(16), pepper, MAX_WORKERS_PBKDF2_ITERS);
      throw new HttpError(401, "invalid_recovery", "Código de recuperación o usuario incorrectos.");
    }
    if (dev.locked_until > now) {
      throw new HttpError(429, "account_locked", "Cuenta bloqueada temporalmente.", {
        retry_after_ms: dev.locked_until - now,
      });
    }

    const computed = await hashVerifier(recoveryVerifier, fromBase64(dev.recovery_salt), pepper, MAX_WORKERS_PBKDF2_ITERS);
    if (!timingSafeEqual(computed, fromBase64(dev.recovery_hash))) {
      const nextFails = (dev.failed_logins || 0) + 1;
      const lockedUntil =
        nextFails >= MAX_FAILED_LOGINS
          ? now + Math.min(BASE_LOCK_MS * Math.pow(2, nextFails - MAX_FAILED_LOGINS), MAX_LOCK_MS)
          : 0;
      await env.DB.prepare("UPDATE developers SET failed_logins = ?, locked_until = ?, updated_at = ? WHERE dev_id = ?")
        .bind(nextFails, lockedUntil, now, dev.dev_id)
        .run();
      throw new HttpError(401, "invalid_recovery", "Código de recuperación o usuario incorrectos.");
    }

    const resetToken = `otrst_${toBase64(randomBytes(24)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "")}`;
    const resetHash = await hashResetToken(resetToken, env);
    const ttlSec = Math.max(60, Number(env.RESET_TTL_SECONDS) || 600);
    await env.DB.prepare(
      "INSERT INTO recover_tokens (reset_hash, dev_id, expires_at, used) VALUES (?, ?, ?, 0)"
    )
      .bind(resetHash, dev.dev_id, now + ttlSec * 1000)
      .run();

    return jsonResponse({
      ok: true,
      dev_id: dev.dev_id,
      handle: dev.handle,
      reset_token: resetToken,
      enc_recovery_backup: dev.enc_recovery_backup,
      expires_at: now + ttlSec * 1000,
    });
  } finally {
    recoveryVerifier.fill(0);
  }
}

async function handleDevRecoverComplete(request: Request, env: Env, now: number): Promise<Response> {
  const body = await readJsonBody(request);
  const handle = normalizeHandle(requireString(body, "handle", 48));
  const resetToken = requireString(body, "reset_token", 128);
  const newAuthVerifier = decodeExactB64(
    requireString(body, "new_auth_verifier_b64", 128),
    32,
    "new_auth_verifier_b64"
  );
  const newEncAuthorBackup = requireString(body, "new_enc_author_backup", MAX_BACKUP_B64_LEN);
  const newRecoveryVerifierB64 = typeof body.new_recovery_verifier_b64 === "string" ? body.new_recovery_verifier_b64 : null;
  const newEncRecoveryBackup = typeof body.new_enc_recovery_backup === "string" ? body.new_enc_recovery_backup : null;

  try {
    const dev = await env.DB.prepare("SELECT * FROM developers WHERE handle = ?")
      .bind(handle)
      .first<DeveloperRow>();
    if (!dev) {
      throw new HttpError(401, "invalid_reset", "Token de restablecimiento inválido.");
    }

    const resetHash = await hashResetToken(resetToken, env);
    const updated = await env.DB.prepare(
      "UPDATE recover_tokens SET used = 1 WHERE reset_hash = ? AND dev_id = ? AND used = 0 AND expires_at > ?"
    )
      .bind(resetHash, dev.dev_id, now)
      .run();
    if (!updated.meta?.changes) {
      throw new HttpError(401, "invalid_reset", "Token de restablecimiento expirado o ya utilizado.");
    }

    const pepper = getPepperBytes(env);
    const newPasswordSalt = randomBytes(16);
    const newPasswordHash = await hashVerifier(newAuthVerifier, newPasswordSalt, pepper, MAX_WORKERS_PBKDF2_ITERS);

    let nextRecSalt = dev.recovery_salt;
    let nextRecHash = dev.recovery_hash;
    let nextRecBackup = dev.enc_recovery_backup;
    if (newRecoveryVerifierB64 && newEncRecoveryBackup) {
      if (newEncRecoveryBackup.length > MAX_BACKUP_B64_LEN) {
        throw new HttpError(400, "invalid_field", "new_enc_recovery_backup demasiado grande.");
      }
      const newRecVerifier = decodeExactB64(newRecoveryVerifierB64, 32, "new_recovery_verifier_b64");
      try {
        const rs = randomBytes(16);
        nextRecSalt = toBase64(rs);
        nextRecHash = toBase64(await hashVerifier(newRecVerifier, rs, pepper, MAX_WORKERS_PBKDF2_ITERS));
        nextRecBackup = newEncRecoveryBackup;
      } finally {
        newRecVerifier.fill(0);
      }
    }

    await env.DB.prepare(
      `UPDATE developers
       SET password_salt = ?, password_hash = ?, password_iters = ?,
           enc_author_backup = ?, recovery_salt = ?, recovery_hash = ?, enc_recovery_backup = ?,
           failed_logins = 0, locked_until = 0, updated_at = ?
       WHERE dev_id = ?`
    )
      .bind(
        toBase64(newPasswordSalt),
        toBase64(newPasswordHash),
        MAX_WORKERS_PBKDF2_ITERS,
        newEncAuthorBackup,
        nextRecSalt,
        nextRecHash,
        nextRecBackup,
        now,
        dev.dev_id
      )
      .run();

    // Revoke all previous sessions after password reset
    await env.DB.prepare("DELETE FROM sessions WHERE dev_id = ?").bind(dev.dev_id).run();
    const session = await createDeveloperSession(env, dev.dev_id, now);
    return jsonResponse({
      ok: true,
      dev_id: dev.dev_id,
      handle: dev.handle,
      session_token: session.token,
      expires_at: session.expiresAt,
    });
  } finally {
    newAuthVerifier.fill(0);
  }
}

async function handleCreateLicense(request: Request, env: Env, now: number): Promise<Response> {
  const dev = await authenticateDeveloper(request, env, now);
  const body = await readJsonBody(request);

  const scope = parseScopeInput(body.scope ?? "*");
  const expiresAtRaw = body.expires_at ?? 0;
  if (typeof expiresAtRaw !== "number" || !Number.isFinite(expiresAtRaw) || (expiresAtRaw !== 0 && expiresAtRaw <= now)) {
    throw new HttpError(400, "invalid_expiry", "expires_at debe ser 0 (sin caducidad) o una fecha futura en ms.");
  }
  const expiresAt = Math.trunc(expiresAtRaw);

  const maxDevicesRaw = body.max_devices ?? 0;
  if (typeof maxDevicesRaw !== "number" || !Number.isInteger(maxDevicesRaw) || maxDevicesRaw < 0 || maxDevicesRaw > 10_000) {
    throw new HttpError(400, "invalid_max_devices", "max_devices debe ser 0 (ilimitados) o un entero entre 1 y 10000.");
  }

  const strictAttestation = body.strict_attestation === undefined ? 1 : body.strict_attestation ? 1 : 0;
  const label = typeof body.label === "string" ? body.label.trim().slice(0, 120) : "";

  const licenseId = `lic_${toHex(randomBytes(10))}`;
  const rawToken = generateOpaqueToken("OTL", 5, 4); // 100 bits entropy: OTL-XXXX-XXXX-XXXX-XXXX-XXXX
  const normalizedToken = normalizeToken(rawToken);
  const tokenHash = await hashLicenseToken(normalizedToken, env);
  const tokenPrefix = `${rawToken.slice(0, 9)}…`;

  await env.DB.prepare(
    `INSERT INTO licenses (
      license_id, token_hash, token_prefix, dev_id, scope, expires_at,
      max_devices, strict_attestation, revoked, label, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
  )
    .bind(
      licenseId,
      tokenHash,
      tokenPrefix,
      dev.dev_id,
      scope,
      expiresAt,
      maxDevicesRaw,
      strictAttestation,
      label,
      now,
      now
    )
    .run();

  return jsonResponse(
    {
      ok: true,
      license: {
        license_id: licenseId,
        token: rawToken,
        token_prefix: tokenPrefix,
        scope: formatScopeForClient(scope),
        expires_at: expiresAt,
        max_devices: maxDevicesRaw,
        strict_attestation: strictAttestation === 1,
        revoked: false,
        label,
        created_at: now,
      },
    },
    201
  );
}

async function handleListLicenses(request: Request, env: Env, now: number): Promise<Response> {
  const dev = await authenticateDeveloper(request, env, now);
  const licRows = await env.DB.prepare(
    "SELECT * FROM licenses WHERE dev_id = ? ORDER BY created_at DESC LIMIT 200"
  )
    .bind(dev.dev_id)
    .all<LicenseRow>();

  const actRows = await env.DB.prepare(
    `SELECT a.* FROM activations a
     INNER JOIN licenses l ON l.license_id = a.license_id
     WHERE l.dev_id = ?
     ORDER BY a.activated_at DESC`
  )
    .bind(dev.dev_id)
    .all<ActivationRow>();

  const actsByLicense = new Map<string, ActivationRow[]>();
  for (const act of actRows.results) {
    const list = actsByLicense.get(act.license_id) ?? [];
    list.push(act);
    actsByLicense.set(act.license_id, list);
  }

  return jsonResponse({
    ok: true,
    licenses: licRows.results.map((l) => {
      const devices = actsByLicense.get(l.license_id) ?? [];
      return {
        license_id: l.license_id,
        token_prefix: l.token_prefix,
        scope: formatScopeForClient(l.scope),
        expires_at: l.expires_at,
        max_devices: l.max_devices,
        strict_attestation: l.strict_attestation === 1,
        revoked: l.revoked === 1,
        label: l.label,
        created_at: l.created_at,
        updated_at: l.updated_at,
        active_devices: devices.length,
        devices: devices.map((d) => ({
          device_fp: d.device_fp,
          attestation_level: d.attestation_level,
          activated_at: d.activated_at,
          last_seen_at: d.last_seen_at,
        })),
      };
    }),
  });
}

async function handleUpdateLicense(request: Request, env: Env, licenseId: string, now: number): Promise<Response> {
  const dev = await authenticateDeveloper(request, env, now);
  const existing = await env.DB.prepare("SELECT * FROM licenses WHERE license_id = ? AND dev_id = ?")
    .bind(licenseId, dev.dev_id)
    .first<LicenseRow>();
  if (!existing) {
    throw new HttpError(404, "not_found", "Licencia no encontrada.");
  }

  const body = await readJsonBody(request);
  const nextScope = body.scope !== undefined ? parseScopeInput(body.scope) : existing.scope;
  let nextExpiresAt = existing.expires_at;
  if (body.expires_at !== undefined) {
    if (typeof body.expires_at !== "number" || !Number.isFinite(body.expires_at) || body.expires_at < 0) {
      throw new HttpError(400, "invalid_expiry", "expires_at inválido.");
    }
    nextExpiresAt = Math.trunc(body.expires_at);
  }
  let nextMaxDevices = existing.max_devices;
  if (body.max_devices !== undefined) {
    if (typeof body.max_devices !== "number" || !Number.isInteger(body.max_devices) || body.max_devices < 0 || body.max_devices > 10_000) {
      throw new HttpError(400, "invalid_max_devices", "max_devices debe ser 0 (ilimitados) o estar entre 1 y 10000.");
    }
    nextMaxDevices = body.max_devices;
  }
  const nextStrict =
    body.strict_attestation !== undefined ? (body.strict_attestation ? 1 : 0) : existing.strict_attestation;
  const nextRevoked = body.revoked !== undefined ? (body.revoked ? 1 : 0) : existing.revoked;
  const nextLabel = typeof body.label === "string" ? body.label.trim().slice(0, 120) : existing.label;

  await env.DB.prepare(
    `UPDATE licenses
     SET scope = ?, expires_at = ?, max_devices = ?, strict_attestation = ?, revoked = ?, label = ?, updated_at = ?
     WHERE license_id = ? AND dev_id = ?`
  )
    .bind(nextScope, nextExpiresAt, nextMaxDevices, nextStrict, nextRevoked, nextLabel, now, licenseId, dev.dev_id)
    .run();

  return jsonResponse({
    ok: true,
    license: {
      license_id: licenseId,
      token_prefix: existing.token_prefix,
      scope: formatScopeForClient(nextScope),
      expires_at: nextExpiresAt,
      max_devices: nextMaxDevices,
      strict_attestation: nextStrict === 1,
      revoked: nextRevoked === 1,
      label: nextLabel,
      updated_at: now,
    },
  });
}

async function handleDeleteLicenseDevice(
  request: Request,
  env: Env,
  licenseId: string,
  deviceFp: string,
  now: number
): Promise<Response> {
  const dev = await authenticateDeveloper(request, env, now);
  const existing = await env.DB.prepare("SELECT license_id FROM licenses WHERE license_id = ? AND dev_id = ?")
    .bind(licenseId, dev.dev_id)
    .first<{ license_id: string }>();
  if (!existing) {
    throw new HttpError(404, "not_found", "Licencia no encontrada.");
  }
  await env.DB.prepare("DELETE FROM activations WHERE license_id = ? AND device_fp = ?")
    .bind(licenseId, deviceFp.toLowerCase())
    .run();
  return jsonResponse({ ok: true });
}

async function handleChallenge(env: Env, now: number): Promise<Response> {
  const ttlSec = Math.max(30, Number(env.CHALLENGE_TTL_SECONDS) || 120);
  const challengeId = `chg_${toHex(randomBytes(12))}`;
  const nonce = randomBytes(32);
  const expiresAt = now + ttlSec * 1000;

  await env.DB.prepare("INSERT INTO challenges (challenge_id, nonce_b64, expires_at, used) VALUES (?, ?, ?, 0)")
    .bind(challengeId, toBase64(nonce), expiresAt)
    .run();

  // Opportunistic cleanup of old challenges
  if ((nonce[0] & 0x0f) === 0) {
    await env.DB.prepare("DELETE FROM challenges WHERE expires_at < ? OR used = 1").bind(now - 60_000).run();
  }

  return jsonResponse({
    ok: true,
    challenge_id: challengeId,
    nonce_b64: toBase64(nonce),
    expires_at: expiresAt,
  });
}

async function handleIssueLease(request: Request, env: Env, now: number): Promise<Response> {
  const body = await readJsonBody(request);
  const rawToken = requireString(body, "token", 128);
  const devId = requireString(body, "dev_id", 64).trim();
  const moduleId = normalizeModuleId(requireString(body, "module_id", 96));
  if (!isValidModuleId(moduleId)) {
    throw new HttpError(400, "invalid_module_id", "Identificador de módulo inválido.");
  }
  const fileSalt = decodeExactB64(requireString(body, "salt_b64", 128), 16, "salt_b64");
  const devicePubSpki = fromBase64(requireString(body, "device_pub_spki_b64", 1024));
  try {
    parseRsa2048Spki(devicePubSpki);
  } catch {
    throw new HttpError(400, "invalid_device_key", "La clave pública del dispositivo debe ser RSA-2048 válida.");
  }
  const deviceFp = await sha256Hex(devicePubSpki);

  const challengeId = requireString(body, "challenge_id", 64);
  const challengeRow = await env.DB.prepare(
    "SELECT nonce_b64, expires_at, used FROM challenges WHERE challenge_id = ?"
  )
    .bind(challengeId)
    .first<{ nonce_b64: string; expires_at: number; used: number }>();
  if (!challengeRow || challengeRow.used !== 0 || challengeRow.expires_at <= now) {
    throw new HttpError(400, "invalid_challenge", "Desafío expirado o ya utilizado.");
  }
  const consume = await env.DB.prepare(
    "UPDATE challenges SET used = 1 WHERE challenge_id = ? AND used = 0 AND expires_at > ?"
  )
    .bind(challengeId, now)
    .run();
  if (!consume.meta?.changes) {
    throw new HttpError(400, "invalid_challenge", "Desafío ya utilizado.");
  }

  const normalizedToken = normalizeToken(rawToken);
  const tokenHash = await hashLicenseToken(normalizedToken, env);
  const license = await env.DB.prepare("SELECT * FROM licenses WHERE token_hash = ?")
    .bind(tokenHash)
    .first<LicenseRow>();
  if (!license || license.dev_id !== devId) {
    throw new HttpError(403, "invalid_license", "Licencia inválida para este desarrollador.");
  }
  if (license.revoked === 1) {
    throw new HttpError(403, "license_revoked", "Esta licencia ha sido revocada por el desarrollador.");
  }
  if (license.expires_at > 0 && license.expires_at <= now) {
    throw new HttpError(403, "license_expired", "Esta licencia ha vencido.");
  }
  if (!scopeAllowsModule(license.scope, moduleId)) {
    throw new HttpError(403, "scope_denied", "Esta licencia no incluye acceso a este complemento o herramienta.");
  }

  const serverNonce = fromBase64(challengeRow.nonce_b64);
  const chainB64 = Array.isArray(body.attestation_chain_b64)
    ? body.attestation_chain_b64.filter((x): x is string => typeof x === "string")
    : [];

  let attestationLevel: string = "unverified";
  if (chainB64.length > 0) {
    const att = await verifyAndroidKeyAttestation({
      chainB64,
      serverNonce,
      devicePubSpki,
      env,
      now,
    });
    attestationLevel = att.level;
    if (license.strict_attestation === 1 && !att.verified) {
      throw new HttpError(
        403,
        "attestation_failed",
        att.reason || "No se pudo verificar la integridad del dispositivo y de OpenTalk."
      );
    }
  } else if (license.strict_attestation === 1) {
    throw new HttpError(
      403,
      "attestation_required",
      "Esta licencia requiere verificación por hardware (Android Key Attestation) de OpenTalk oficial."
    );
  }

  const existingAct = await env.DB.prepare(
    "SELECT * FROM activations WHERE license_id = ? AND device_fp = ?"
  )
    .bind(license.license_id, deviceFp)
    .first<ActivationRow>();

  if (existingAct) {
    await env.DB.prepare(
      "UPDATE activations SET last_seen_at = ?, attestation_level = ? WHERE license_id = ? AND device_fp = ?"
    )
      .bind(now, attestationLevel, license.license_id, deviceFp)
      .run();
  } else {
    if (license.max_devices > 0) {
      const countRow = await env.DB.prepare("SELECT COUNT(*) as cnt FROM activations WHERE license_id = ?")
        .bind(license.license_id)
        .first<{ cnt: number }>();
      const currentCount = Number(countRow?.cnt ?? 0);
      if (currentCount >= license.max_devices) {
        throw new HttpError(
          403,
          "device_limit_reached",
          "Esta licencia ya alcanzó su límite máximo de dispositivos."
        );
      }
    }
    await env.DB.prepare(
      "INSERT INTO activations (license_id, device_fp, attestation_level, activated_at, last_seen_at) VALUES (?, ?, ?, ?, ?)"
    )
      .bind(license.license_id, deviceFp, attestationLevel, now, now)
      .run();
  }

  const dev = await env.DB.prepare("SELECT dev_id, handle, enc_dev_secret FROM developers WHERE dev_id = ?")
    .bind(devId)
    .first<Pick<DeveloperRow, "dev_id" | "handle" | "enc_dev_secret">>();
  if (!dev) {
    throw new HttpError(404, "developer_not_found", "Desarrollador no encontrado.");
  }

  const kek = getKekBytes(env);
  const devSecret = await aesGcmDecrypt(kek, fromBase64(dev.enc_dev_secret), utf8(`ot-dev-secret:${dev.dev_id}`));
  let dek: Uint8Array | null = null;
  try {
    dek = await deriveModuleDek(devSecret, fileSalt, dev.dev_id, moduleId);
    const wrappedDek = await wrapKeyRsaOaepSha256Mgf1Sha1(devicePubSpki, dek);

    const leaseTtlHours = Math.max(1, Number(env.LEASE_TTL_HOURS) || 72);
    const rawLeaseUntil = now + leaseTtlHours * 3600 * 1000;
    const leaseUntil = license.expires_at > 0 ? Math.min(rawLeaseUntil, license.expires_at) : rawLeaseUntil;

    const payload: LeasePayload = {
      v: 2,
      dev_id: dev.dev_id,
      handle: dev.handle,
      module_id: moduleId,
      salt: toBase64(fileSalt),
      device_fp: deviceFp,
      wrapped_dek: toBase64(wrappedDek),
      license_id: license.license_id,
      license_expires_at: license.expires_at,
      lease_until: leaseUntil,
      issued_at: now,
      attestation_level: attestationLevel,
    };

    const leaseBytes = utf8(JSON.stringify(payload));
    const signing = await importServerSigningKey(env.SERVER_SIGNING_PRIVATE_JWK);
    const signature = await signEcdsaP256Der(signing.privateKey, leaseBytes);

    return jsonResponse({
      ok: true,
      lease_b64: toBase64(leaseBytes),
      signature_b64: toBase64(signature),
      server_key_fp: signing.fingerprint,
      lease_until: leaseUntil,
      license_expires_at: license.expires_at,
    });
  } finally {
    devSecret.fill(0);
    if (dek) dek.fill(0);
  }
}

export async function handleRequest(request: Request, env: Env, now = Date.now()): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  try {
    if (method === "GET" && (path === "/" || path === "/v1/health")) {
      return await handleHealth(env);
    }
    if (method === "POST" && path === "/v1/dev/register") {
      return await handleDevRegister(request, env, now);
    }
    if (method === "POST" && path === "/v1/dev/login") {
      return await handleDevLogin(request, env, now);
    }
    if (method === "POST" && path === "/v1/dev/logout") {
      return await handleDevLogout(request, env);
    }
    if (method === "POST" && path === "/v1/dev/recover/start") {
      return await handleDevRecoverStart(request, env, now);
    }
    if (method === "POST" && path === "/v1/dev/recover/complete") {
      return await handleDevRecoverComplete(request, env, now);
    }
    if (method === "GET" && path === "/v1/dev/profile") {
      const dev = await authenticateDeveloper(request, env, now);
      return jsonResponse({
        ok: true,
        dev_id: dev.dev_id,
        handle: dev.handle,
        sign_pub_spki_b64: dev.sign_pub_spki,
        created_at: dev.created_at,
      });
    }
    if (method === "POST" && path === "/v1/dev/licenses") {
      return await handleCreateLicense(request, env, now);
    }
    if (method === "GET" && path === "/v1/dev/licenses") {
      return await handleListLicenses(request, env, now);
    }

    const patchLicenseMatch = /^\/v1\/dev\/licenses\/([a-zA-Z0-9_-]+)$/.exec(path);
    if (method === "PATCH" && patchLicenseMatch) {
      return await handleUpdateLicense(request, env, patchLicenseMatch[1], now);
    }

    const deleteDeviceMatch = /^\/v1\/dev\/licenses\/([a-zA-Z0-9_-]+)\/devices\/([a-fA-F0-9]{64})$/.exec(path);
    if (method === "DELETE" && deleteDeviceMatch) {
      return await handleDeleteLicenseDevice(request, env, deleteDeviceMatch[1], deleteDeviceMatch[2], now);
    }

    if (method === "POST" && path === "/v1/challenge") {
      return await handleChallenge(env, now);
    }
    if (method === "POST" && (path === "/v1/activate" || path === "/v1/renew")) {
      return await handleIssueLease(request, env, now);
    }

    return errorResponse("not_found", "Ruta no encontrada.", 404);
  } catch (err) {
    if (err instanceof HttpError) {
      return errorResponse(err.code, err.message, err.status, err.extra);
    }
    return errorResponse("internal_error", "Error interno del servidor.", 500);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};

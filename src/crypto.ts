import {
  decodeAsn1BitString,
  decodeAsn1IntegerBigInt,
  decodeOid,
  encodeAsn1IntegerUnsigned,
  encodeAsn1Sequence,
  parseAsn1Children,
  parseAsn1Node,
} from "./asn1.ts";

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder();

export const MAX_WORKERS_PBKDF2_ITERS = 100_000;
const RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1";

export function utf8(text: string): Uint8Array {
  return UTF8_ENC.encode(text);
}

export function fromUtf8(bytes: Uint8Array): string {
  return UTF8_DEC.decode(bytes);
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export async function sha1(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-1", data));
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  return toHex(await sha256(data));
}

export async function pbkdf2Sha256(
  secretBytes: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  lengthBytes = 32
): Promise<Uint8Array> {
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > MAX_WORKERS_PBKDF2_ITERS) {
    throw new Error(`Invalid PBKDF2 iterations: ${iterations}`);
  }
  const key = await crypto.subtle.importKey("raw", secretBytes, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    lengthBytes * 8
  );
  return new Uint8Array(bits);
}

/**
 * RFC 5869 HKDF-SHA256 matching OpenTalk Kotlin Hkdf.deriveSha256 byte-for-byte.
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes = 32
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    key,
    lengthBytes * 8
  );
  return new Uint8Array(bits);
}

export async function deriveModuleDek(
  devSecret: Uint8Array,
  fileSalt: Uint8Array,
  devId: string,
  moduleId: string
): Promise<Uint8Array> {
  if (devSecret.length !== 32) throw new Error("devSecret must be 32 bytes");
  if (fileSalt.length < 16 || fileSalt.length > 64) throw new Error("Invalid fileSalt length");
  const info = utf8(`OTPL2-DEK:${devId}:${moduleId}`);
  return hkdfSha256(devSecret, fileSalt, info, 32);
}

export async function aesGcmEncrypt(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const iv = randomBytes(12);
  const params = aad
    ? { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }
    : { name: "AES-GCM", iv, tagLength: 128 };
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(params, key, plaintext));
  return concatBytes(iv, ciphertext);
}

export async function aesGcmDecrypt(
  keyBytes: Uint8Array,
  ivAndCiphertext: Uint8Array,
  aad?: Uint8Array
): Promise<Uint8Array> {
  if (ivAndCiphertext.length < 12 + 16) {
    throw new Error("Ciphertext too short");
  }
  const iv = ivAndCiphertext.subarray(0, 12);
  const ciphertext = ivAndCiphertext.subarray(12);
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  const params = aad
    ? { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }
    : { name: "AES-GCM", iv, tagLength: 128 };
  return new Uint8Array(await crypto.subtle.decrypt(params, key, ciphertext));
}

export function p1363ToDer(sig: Uint8Array, coordLen = 32): Uint8Array {
  if (sig.length !== coordLen * 2) {
    throw new Error(`Invalid P1363 ECDSA signature length: ${sig.length}`);
  }
  const r = encodeAsn1IntegerUnsigned(sig.subarray(0, coordLen));
  const s = encodeAsn1IntegerUnsigned(sig.subarray(coordLen));
  return encodeAsn1Sequence([r, s]);
}

export function derToP1363(der: Uint8Array, coordLen = 32): Uint8Array {
  const seq = parseAsn1Node(der, 0, der.length);
  if (seq.tagClass !== 0 || seq.tagNumber !== 16 || seq.end !== der.length) {
    throw new Error("Invalid DER ECDSA signature");
  }
  const children = parseAsn1Children(seq);
  if (children.length !== 2 || children[0].tagNumber !== 2 || children[1].tagNumber !== 2) {
    throw new Error("Invalid DER ECDSA R/S components");
  }
  const copyCoord = (val: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < val.length && val[start] === 0) start++;
    const stripped = val.subarray(start);
    if (stripped.length > coordLen) {
      throw new Error("ECDSA coordinate exceeds curve size");
    }
    const out = new Uint8Array(coordLen);
    out.set(stripped, coordLen - stripped.length);
    return out;
  };
  return concatBytes(copyCoord(children[0].value), copyCoord(children[1].value));
}

export async function importServerSigningKey(jwkJson: string): Promise<{
  privateKey: CryptoKey;
  publicSpki: Uint8Array;
  fingerprint: string;
}> {
  const jwk = JSON.parse(jwkJson) as JsonWebKey;
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.d || !jwk.x || !jwk.y) {
    throw new Error("SERVER_SIGNING_PRIVATE_JWK must be an EC P-256 private JWK");
  }
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const publicJwk: JsonWebKey = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true };
  const publicKey = await crypto.subtle.importKey(
    "jwk",
    publicJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
  const publicSpki = new Uint8Array((await crypto.subtle.exportKey("spki", publicKey)) as ArrayBuffer);
  const fingerprint = await sha256Hex(publicSpki);
  return { privateKey, publicSpki, fingerprint };
}

export async function signEcdsaP256Der(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const raw = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data)
  );
  return p1363ToDer(raw, 32);
}

export async function verifyEcdsaP256Der(
  spkiDer: Uint8Array,
  data: Uint8Array,
  derSig: Uint8Array
): Promise<boolean> {
  const pubKey = await crypto.subtle.importKey(
    "spki",
    spkiDer,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const p1363 = derToP1363(derSig, 32);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pubKey, p1363, data);
}

export function validateEcdsaP256Spki(spkiDer: Uint8Array): boolean {
  if (spkiDer.length < 64 || spkiDer.length > 128) return false;
  try {
    const root = parseAsn1Node(spkiDer, 0, spkiDer.length);
    if (root.tagNumber !== 16 || root.end !== spkiDer.length) return false;
    const children = parseAsn1Children(root);
    if (children.length !== 2) return false;
    const algChildren = parseAsn1Children(children[0]);
    if (algChildren.length !== 2) return false;
    const keyOid = decodeOid(algChildren[0].value);
    const curveOid = decodeOid(algChildren[1].value);
    // id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    return keyOid === "1.2.840.10045.2.1" && curveOid === "1.2.840.10045.3.1.7";
  } catch {
    return false;
  }
}

export function parseRsa2048Spki(spkiDer: Uint8Array): { modulus: bigint; exponent: bigint; modulusBytes: number } {
  const root = parseAsn1Node(spkiDer, 0, spkiDer.length);
  if (root.tagClass !== 0 || root.tagNumber !== 16 || root.end !== spkiDer.length) {
    throw new Error("Invalid RSA SPKI root SEQUENCE");
  }
  const [algId, pubKeyBitString] = parseAsn1Children(root);
  if (!algId || !pubKeyBitString) throw new Error("Incomplete RSA SPKI");
  const algParts = parseAsn1Children(algId);
  if (algParts.length < 1 || decodeOid(algParts[0].value) !== RSA_ENCRYPTION_OID) {
    throw new Error("Key is not RSA encryption SPKI");
  }
  const rsaKeyBytes = decodeAsn1BitString(pubKeyBitString);
  const rsaSeq = parseAsn1Node(rsaKeyBytes, 0, rsaKeyBytes.length);
  if (rsaSeq.tagClass !== 0 || rsaSeq.tagNumber !== 16 || rsaSeq.end !== rsaKeyBytes.length) {
    throw new Error("Invalid RSAPublicKey SEQUENCE");
  }
  const [nNode, eNode] = parseAsn1Children(rsaSeq);
  if (!nNode || !eNode || nNode.tagNumber !== 2 || eNode.tagNumber !== 2) {
    throw new Error("Invalid RSAPublicKey integers");
  }
  const modulus = decodeAsn1IntegerBigInt(nNode.value);
  const exponent = decodeAsn1IntegerBigInt(eNode.value);
  const bitLen = modulus.toString(2).length;
  if (bitLen !== 2048 || exponent !== 65537n) {
    throw new Error(`Unsupported RSA parameters: bits=${bitLen}, e=${exponent.toString()}`);
  }
  return { modulus, exponent, modulusBytes: 256 };
}

async function mgf1Sha1(seed: Uint8Array, maskLen: number): Promise<Uint8Array> {
  const hLen = 20;
  const blocks = Math.ceil(maskLen / hLen);
  const out = new Uint8Array(blocks * hLen);
  const input = new Uint8Array(seed.length + 4);
  input.set(seed, 0);
  for (let counter = 0; counter < blocks; counter++) {
    input[seed.length] = (counter >>> 24) & 0xff;
    input[seed.length + 1] = (counter >>> 16) & 0xff;
    input[seed.length + 2] = (counter >>> 8) & 0xff;
    input[seed.length + 3] = counter & 0xff;
    const digest = await sha1(input);
    out.set(digest, counter * hLen);
  }
  return out.subarray(0, maskLen);
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

function bigIntToFixedBytes(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error("BigInt does not fit fixed byte length");
  return out;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

/**
 * Exact RFC 8017 RSAES-OAEP encryption with Hash = SHA-256 and MGF1 = SHA-1.
 * Matches Android Keystore's OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, DEFAULT)
 * required on Android 8+ (API 26+).
 */
export async function wrapKeyRsaOaepSha256Mgf1Sha1(
  spkiDer: Uint8Array,
  plaintextKey: Uint8Array
): Promise<Uint8Array> {
  const { modulus, exponent, modulusBytes: k } = parseRsa2048Spki(spkiDer);
  const hLen = 32; // SHA-256 digest length
  if (plaintextKey.length > k - 2 * hLen - 2) {
    throw new Error("Plaintext too long for RSA-2048 OAEP-SHA256");
  }

  const lHash = await sha256(new Uint8Array(0));
  const dbLen = k - hLen - 1; // 223 bytes
  const db = new Uint8Array(dbLen);
  db.set(lHash, 0);
  const psLen = k - plaintextKey.length - 2 * hLen - 2;
  db[hLen + psLen] = 0x01;
  db.set(plaintextKey, hLen + psLen + 1);

  const seed = randomBytes(hLen);
  const dbMask = await mgf1Sha1(seed, dbLen);
  const maskedDB = new Uint8Array(dbLen);
  for (let i = 0; i < dbLen; i++) {
    maskedDB[i] = db[i] ^ dbMask[i];
  }

  const seedMask = await mgf1Sha1(maskedDB, hLen);
  const maskedSeed = new Uint8Array(hLen);
  for (let i = 0; i < hLen; i++) {
    maskedSeed[i] = seed[i] ^ seedMask[i];
  }

  const em = new Uint8Array(k);
  em[0] = 0x00;
  em.set(maskedSeed, 1);
  em.set(maskedDB, 1 + hLen);

  const m = bytesToBigInt(em);
  if (m >= modulus) {
    throw new Error("Encoded OAEP message >= RSA modulus");
  }
  const c = modPow(m, exponent, modulus);
  return bigIntToFixedBytes(c, k);
}

export function normalizeHandle(raw: string): string {
  return raw.trim().toLowerCase().replace(/^@+/, "");
}

export function isValidHandle(handle: string): boolean {
  return /^[a-z0-9][a-z0-9_-]{2,23}$/.test(handle);
}

export function normalizeModuleId(raw: string): string {
  return raw.trim().toLowerCase();
}

export function isValidModuleId(id: string): boolean {
  return /^[a-z0-9][a-z0-9._-]{0,63}$/.test(id);
}

export function validatePasswordStrength(password: string, handle: string): string | null {
  if (password.length < 12) return "La contraseña debe tener al menos 12 caracteres.";
  if (password.length > 128) return "La contraseña no debe superar 128 caracteres.";
  if (!/[A-Z]/.test(password)) return "La contraseña debe incluir al menos una letra mayúscula.";
  if (!/[a-z]/.test(password)) return "La contraseña debe incluir al menos una letra minúscula.";
  if (!/[0-9]/.test(password)) return "La contraseña debe incluir al menos un número.";
  if (!/[^A-Za-z0-9\s]/.test(password)) return "La contraseña debe incluir al menos un símbolo.";
  if (handle.length >= 3 && password.toLowerCase().includes(handle.toLowerCase())) {
    return "La contraseña no debe contener tu nombre de desarrollador.";
  }
  return null;
}

const TOKEN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I ambiguity

export function generateOpaqueToken(prefix: string, groups = 4, groupLen = 4): string {
  const totalChars = groups * groupLen;
  const bytes = randomBytes(totalChars);
  const parts: string[] = [prefix];
  let idx = 0;
  for (let g = 0; g < groups; g++) {
    let chunk = "";
    for (let c = 0; c < groupLen; c++) {
      chunk += TOKEN_ALPHABET[bytes[idx++] % TOKEN_ALPHABET.length];
    }
    parts.push(chunk);
  }
  return parts.join("-");
}

export function normalizeToken(raw: string): string {
  return raw.trim().toUpperCase().replace(/\s+/g, "");
}

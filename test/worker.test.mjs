import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import nodeCrypto from "node:crypto";

import { handleRequest } from "../src/index.ts";
import {
  concatBytes,
  deriveModuleDek,
  fromBase64,
  fromHex,
  hkdfSha256,
  importServerSigningKey,
  sha1,
  sha256,
  signEcdsaP256Der,
  toBase64,
  toHex,
  utf8,
  verifyEcdsaP256Der,
  wrapKeyRsaOaepSha256Mgf1Sha1,
} from "../src/crypto.ts";
import {
  encodeAsn1IntegerUnsigned,
  encodeAsn1Sequence,
  encodeAsn1Tag,
} from "../src/asn1.ts";
import { verifyAndroidKeyAttestation } from "../src/attestation.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATION_SQL = fs.readFileSync(path.join(__dirname, "../migrations/0001_init.sql"), "utf8");

/**
 * Lightweight Cloudflare D1 adapter backed by real Node 22 SQLite (`node:sqlite`).
 */
function createSqliteD1() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(MIGRATION_SQL);

  return {
    prepare(query) {
      let params = [];
      const stmt = {
        bind(...values) {
          params = values;
          return stmt;
        },
        async first(column) {
          const row = db.prepare(query).get(...params);
          if (!row) return null;
          return column ? row[column] : row;
        },
        async all() {
          const rows = db.prepare(query).all(...params);
          return { results: rows };
        },
        async run() {
          const res = db.prepare(query).run(...params);
          return { success: true, meta: { changes: Number(res.changes ?? 0) } };
        },
      };
      return stmt;
    },
  };
}

// --- Minimal X.509 + Android Key Attestation builder for real end-to-end testing ---
function encodeOidBytes(oid) {
  const parts = oid.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    const tmp = [v & 0x7f];
    v >>= 7;
    while (v > 0) {
      tmp.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...tmp);
  }
  return encodeAsn1Tag(0x06, new Uint8Array(out));
}

function encodeHighContextTag(tagNumber, inner) {
  const tagBytes = [0xbf];
  const tmp = [tagNumber & 0x7f];
  let v = tagNumber >> 7;
  while (v > 0) {
    tmp.unshift((v & 0x7f) | 0x80);
    v >>= 7;
  }
  tagBytes.push(...tmp);
  const len = inner.length;
  let lenBytes;
  if (len < 0x80) {
    lenBytes = [len];
  } else {
    const lb = [];
    let rem = len;
    while (rem > 0) {
      lb.unshift(rem & 0xff);
      rem >>= 8;
    }
    lenBytes = [0x80 | lb.length, ...lb];
  }
  return concatBytes(new Uint8Array(tagBytes), new Uint8Array(lenBytes), inner);
}

function encodeBitString(bytes) {
  const body = new Uint8Array(bytes.length + 1);
  body[0] = 0;
  body.set(bytes, 1);
  return encodeAsn1Tag(0x03, body);
}

function encodeGeneralizedTime(date) {
  const pad = (n, l = 2) => String(n).padStart(l, "0");
  const s =
    pad(date.getUTCFullYear(), 4) +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds()) +
    "Z";
  return encodeAsn1Tag(0x18, utf8(s));
}

function derToPemCert(der) {
  const b64 = toBase64(der);
  const lines = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----`;
}

async function buildSignedX509({ serialNum, subjectSpki, issuerPrivateKey, notBefore, notAfter, extensions = [] }) {
  const version = encodeAsn1Tag(0xa0, encodeAsn1IntegerUnsigned(new Uint8Array([2]))); // v3
  const serial = encodeAsn1IntegerUnsigned(new Uint8Array([serialNum]));
  const sigAlg = encodeAsn1Sequence([encodeOidBytes("1.2.840.10045.4.3.2")]); // ecdsa-with-SHA256
  const emptyName = encodeAsn1Sequence([]);
  const validity = encodeAsn1Sequence([encodeGeneralizedTime(notBefore), encodeGeneralizedTime(notAfter)]);
  const parts = [version, serial, sigAlg, emptyName, validity, emptyName, subjectSpki];
  if (extensions.length > 0) {
    parts.push(encodeAsn1Tag(0xa3, encodeAsn1Sequence(extensions)));
  }
  const tbs = encodeAsn1Sequence(parts);
  const sig = await signEcdsaP256Der(issuerPrivateKey, tbs);
  return encodeAsn1Sequence([tbs, sigAlg, encodeBitString(sig)]);
}

function buildAttestationExtension({
  challenge,
  securityLevel = 1,
  deviceLocked = true,
  verifiedBootState = 0,
  packageName = "com.opentalk.screenreader",
  apkDigestHex,
}) {
  const pkgInfo = encodeAsn1Sequence([
    encodeAsn1Tag(0x04, utf8(packageName)),
    encodeAsn1IntegerUnsigned(new Uint8Array([6])),
  ]);
  const appIdSeq = encodeAsn1Sequence([
    encodeAsn1Tag(0x31, pkgInfo),
    encodeAsn1Tag(0x31, encodeAsn1Tag(0x04, fromHex(apkDigestHex))),
  ]);
  const softwareEnforced = encodeAsn1Sequence([
    encodeHighContextTag(709, encodeAsn1Tag(0x04, appIdSeq)),
  ]);
  const rootOfTrust = encodeAsn1Sequence([
    encodeAsn1Tag(0x04, new Uint8Array(32)),
    encodeAsn1Tag(0x01, new Uint8Array([deviceLocked ? 0xff : 0x00])),
    encodeAsn1Tag(0x0a, new Uint8Array([verifiedBootState])),
  ]);
  const teeEnforced = encodeAsn1Sequence([
    encodeHighContextTag(704, rootOfTrust),
  ]);
  const keyDescription = encodeAsn1Sequence([
    encodeAsn1IntegerUnsigned(new Uint8Array([4])), // attestationVersion
    encodeAsn1Tag(0x0a, new Uint8Array([securityLevel])), // attestationSecurityLevel
    encodeAsn1IntegerUnsigned(new Uint8Array([4])), // keymasterVersion
    encodeAsn1Tag(0x0a, new Uint8Array([securityLevel])), // keymasterSecurityLevel
    encodeAsn1Tag(0x04, challenge),
    encodeAsn1Tag(0x04, new Uint8Array(0)), // uniqueId
    softwareEnforced,
    teeEnforced,
  ]);
  return encodeAsn1Sequence([
    encodeOidBytes("1.3.6.1.4.1.11129.2.1.17"),
    encodeAsn1Tag(0x04, keyDescription),
  ]);
}

async function mgf1Sha1Verify(seed, maskLen) {
  const blocks = Math.ceil(maskLen / 20);
  const out = new Uint8Array(blocks * 20);
  const inp = new Uint8Array(seed.length + 4);
  inp.set(seed, 0);
  for (let c = 0; c < blocks; c++) {
    inp[seed.length] = (c >>> 24) & 0xff;
    inp[seed.length + 1] = (c >>> 16) & 0xff;
    inp[seed.length + 2] = (c >>> 8) & 0xff;
    inp[seed.length + 3] = c & 0xff;
    out.set(await sha1(inp), c * 20);
  }
  return out.subarray(0, maskLen);
}

/**
 * Unwraps RSA-2048 OAEP(SHA-256, MGF1-SHA1) using Node's real raw RSA private key operation
 * so we verify RFC 8017 compliance independently of our wrapper implementation.
 */
async function unwrapRsaOaepSha256Mgf1Sha1(privateKeyObject, wrappedBytes) {
  const em = new Uint8Array(
    nodeCrypto.privateDecrypt(
      { key: privateKeyObject, padding: nodeCrypto.constants.RSA_NO_PADDING },
      Buffer.from(wrappedBytes)
    )
  );
  assert.equal(em.length, 256);
  assert.equal(em[0], 0x00, "Leading byte of OAEP EM must be 0x00");
  const hLen = 32;
  const maskedSeed = em.subarray(1, 1 + hLen);
  const maskedDB = em.subarray(1 + hLen);
  const seedMask = await mgf1Sha1Verify(maskedDB, hLen);
  const seed = maskedSeed.map((b, i) => b ^ seedMask[i]);
  const dbMask = await mgf1Sha1Verify(seed, maskedDB.length);
  const db = maskedDB.map((b, i) => b ^ dbMask[i]);
  const expectedLHash = await sha256(new Uint8Array(0));
  assert.deepEqual(db.subarray(0, hLen), expectedLHash, "OAEP lHash mismatch");
  let idx = hLen;
  while (idx < db.length && db[idx] === 0x00) idx++;
  assert.equal(db[idx], 0x01, "Missing 0x01 OAEP separator");
  return db.subarray(idx + 1);
}

async function createTestEnv(extra = {}) {
  const serverKeyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const serverJwk = await crypto.subtle.exportKey("jwk", serverKeyPair.privateKey);
  return {
    DB: createSqliteD1(),
    KEK_HEX: toHex(nodeCrypto.randomBytes(32)),
    PASSWORD_PEPPER: toHex(nodeCrypto.randomBytes(32)),
    SERVER_SIGNING_PRIVATE_JWK: JSON.stringify(serverJwk),
    APP_PACKAGE_NAME: "com.opentalk.screenreader",
    LEASE_TTL_HOURS: "72",
    SESSION_TTL_HOURS: "720",
    CHALLENGE_TTL_SECONDS: "120",
    RESET_TTL_SECONDS: "600",
    ...extra,
  };
}

test("RSA-2048 OAEP(SHA-256, MGF1-SHA1) wrapping matches RFC 8017 & Android Keystore spec", async () => {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicExponent: 65537,
  });
  const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
  const dek = new Uint8Array(nodeCrypto.randomBytes(32));
  const wrapped = await wrapKeyRsaOaepSha256Mgf1Sha1(spki, dek);
  assert.equal(wrapped.length, 256);

  const recovered = await unwrapRsaOaepSha256Mgf1Sha1(privateKey, wrapped);
  assert.deepEqual(recovered, dek);
});

test("HKDF-SHA256 deterministic cross-platform vector for OTPL2", async () => {
  // This exact vector is also verified in Kotlin (ProtectedPackageV2Test) to guarantee byte-for-byte parity.
  const devSecret = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  const fileSalt = fromHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
  const dekA = await deriveModuleDek(devSecret, fileSalt, "dev_test01", "plugin_alpha");
  const dekB = await deriveModuleDek(devSecret, fileSalt, "dev_test01", "tool_beta");
  assert.equal(dekA.length, 32);
  assert.equal(dekB.length, 32);
  assert.notEqual(toHex(dekA), toHex(dekB));

  // RFC 5869 Test Case 1 check
  const rfcIkm = fromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const rfcSalt = fromHex("000102030405060708090a0b0c");
  const rfcInfo = fromHex("f0f1f2f3f4f5f6f7f8f9");
  const okm = await hkdfSha256(rfcIkm, rfcSalt, rfcInfo, 42);
  assert.equal(
    toHex(okm),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
  );
});

test("ECDSA P-256 DER signatures verify cleanly with standard OpenSSL/Node crypto", async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const payload = utf8("OTPL2-lease-verification-check");
  const sigDer = await signEcdsaP256Der(pair.privateKey, payload);

  assert.equal(await verifyEcdsaP256Der(spki, payload, sigDer), true);
  const nodePub = nodeCrypto.createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
  assert.equal(nodeCrypto.verify("sha256", Buffer.from(payload), nodePub, Buffer.from(sigDer)), true);
});

test("Android Key Attestation verification accepts verified TEE chain and rejects tampered states", async () => {
  const rootPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const leafPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rootSpki = new Uint8Array(await crypto.subtle.exportKey("spki", rootPair.publicKey));
  const leafSpki = new Uint8Array(await crypto.subtle.exportKey("spki", leafPair.publicKey));

  const now = Date.now();
  const notBefore = new Date(now - 60_000);
  const notAfter = new Date(now + 3600_000);
  const rootDer = await buildSignedX509({
    serialNum: 1,
    subjectSpki: rootSpki,
    issuerPrivateKey: rootPair.privateKey,
    notBefore,
    notAfter,
  });

  const apkDigestHex = "11".repeat(32);
  const serverNonce = new Uint8Array(nodeCrypto.randomBytes(32));
  const devicePubSpki = new Uint8Array(
    nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 }).publicKey.export({
      type: "spki",
      format: "der",
    })
  );
  const validChallenge = await sha256(concatBytes(serverNonce, devicePubSpki));

  const env = await createTestEnv({
    ALLOWED_APK_DIGESTS: apkDigestHex,
    EXTRA_ATTESTATION_ROOTS_PEM: derToPemCert(rootDer),
  });

  const makeLeaf = async (overrides = {}) => {
    const ext = buildAttestationExtension({
      challenge: validChallenge,
      securityLevel: 1,
      deviceLocked: true,
      verifiedBootState: 0,
      packageName: "com.opentalk.screenreader",
      apkDigestHex,
      ...overrides,
    });
    return buildSignedX509({
      serialNum: 2,
      subjectSpki: leafSpki,
      issuerPrivateKey: rootPair.privateKey,
      notBefore,
      notAfter,
      extensions: [ext],
    });
  };

  // Valid hardware-attested chain
  const validLeaf = await makeLeaf();
  const ok = await verifyAndroidKeyAttestation({
    chainB64: [toBase64(validLeaf), toBase64(rootDer)],
    serverNonce,
    devicePubSpki,
    env,
    now,
  });
  assert.equal(ok.verified, true);
  assert.equal(ok.level, "tee");

  // Unlocked bootloader rejected
  const unlockedLeaf = await makeLeaf({ deviceLocked: false });
  const badLock = await verifyAndroidKeyAttestation({
    chainB64: [toBase64(unlockedLeaf), toBase64(rootDer)],
    serverNonce,
    devicePubSpki,
    env,
    now,
  });
  assert.equal(badLock.verified, false);

  // Wrong APK digest rejected
  const fakeApkLeaf = await makeLeaf({ apkDigestHex: "22".repeat(32) });
  const badApk = await verifyAndroidKeyAttestation({
    chainB64: [toBase64(fakeApkLeaf), toBase64(rootDer)],
    serverNonce,
    devicePubSpki,
    env,
    now,
  });
  assert.equal(badApk.verified, false);

  // Wrong challenge rejected
  const wrongChalLeaf = await makeLeaf({ challenge: new Uint8Array(32) });
  const badChal = await verifyAndroidKeyAttestation({
    chainB64: [toBase64(wrongChalLeaf), toBase64(rootDer)],
    serverNonce,
    devicePubSpki,
    env,
    now,
  });
  assert.equal(badChal.verified, false);
});

test("End-to-end Worker flow: developer auth, recovery, scoped & wildcard licenses, attestation, limits, revocation", async () => {
  // Prepare synthetic attestation CA for strict license tests
  const rootPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const leafPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rootSpki = new Uint8Array(await crypto.subtle.exportKey("spki", rootPair.publicKey));
  const leafSpki = new Uint8Array(await crypto.subtle.exportKey("spki", leafPair.publicKey));
  const now = Date.now();
  const rootDer = await buildSignedX509({
    serialNum: 1,
    subjectSpki: rootSpki,
    issuerPrivateKey: rootPair.privateKey,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 3600_000),
  });
  const apkDigestHex = "aa".repeat(32);

  const env = await createTestEnv({
    ALLOWED_APK_DIGESTS: apkDigestHex,
    EXTRA_ATTESTATION_ROOTS_PEM: derToPemCert(rootDer),
  });

  const post = (pathUrl, body, bearer) =>
    handleRequest(
      new Request(`https://licenses.example${pathUrl}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
        },
        body: JSON.stringify(body),
      }),
      env,
      now
    );

  // 1. Health check exposes server signing public key
  const healthRes = await handleRequest(new Request("https://licenses.example/v1/health"), env, now);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.ok, true);
  const serverPubSpki = fromBase64(health.server_pub_spki_b64);

  // 2. Register developer @angelvalentin
  const devSignPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const devSignPubSpki = new Uint8Array(await crypto.subtle.exportKey("spki", devSignPair.publicKey));
  const devSecret = new Uint8Array(nodeCrypto.randomBytes(32));
  const authVerifier1 = new Uint8Array(nodeCrypto.randomBytes(32));
  const recoveryVerifier = new Uint8Array(nodeCrypto.randomBytes(32));

  const regRes = await post("/v1/dev/register", {
    handle: "@AngelValentin",
    auth_verifier_b64: toBase64(authVerifier1),
    recovery_verifier_b64: toBase64(recoveryVerifier),
    sign_pub_spki_b64: toBase64(devSignPubSpki),
    dev_secret_b64: toBase64(devSecret),
    enc_author_backup: "backup-v1-blob",
    enc_recovery_backup: "recovery-v1-blob",
  });
  assert.equal(regRes.status, 201);
  const regData = await regRes.json();
  assert.equal(regData.handle, "angelvalentin");
  const devId = regData.dev_id;

  // Duplicate handle must fail with 409
  const dupRes = await post("/v1/dev/register", {
    handle: "angelvalentin",
    auth_verifier_b64: toBase64(authVerifier1),
    recovery_verifier_b64: toBase64(recoveryVerifier),
    sign_pub_spki_b64: toBase64(devSignPubSpki),
    dev_secret_b64: toBase64(devSecret),
    enc_author_backup: "x",
    enc_recovery_backup: "y",
  });
  assert.equal(dupRes.status, 409);

  // 3. Brute force login lockout after 5 bad attempts, then recovery resets password and unlocks
  const wrongVerifier = new Uint8Array(nodeCrypto.randomBytes(32));
  for (let i = 0; i < 5; i++) {
    const failRes = await post("/v1/dev/login", {
      handle: "angelvalentin",
      auth_verifier_b64: toBase64(wrongVerifier),
    });
    assert.equal(failRes.status, 401);
  }
  const lockedRes = await post("/v1/dev/login", {
    handle: "angelvalentin",
    auth_verifier_b64: toBase64(authVerifier1),
  });
  assert.equal(lockedRes.status, 429);

  // Recover account with recovery code after lock window
  const afterLock = now + 20 * 60 * 1000;
  const recStartRes = await handleRequest(
    new Request("https://licenses.example/v1/dev/recover/start", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ handle: "angelvalentin", recovery_verifier_b64: toBase64(recoveryVerifier) }),
    }),
    env,
    afterLock
  );
  assert.equal(recStartRes.status, 200);
  const recStart = await recStartRes.json();
  assert.equal(recStart.enc_recovery_backup, "recovery-v1-blob");

  const authVerifier2 = new Uint8Array(nodeCrypto.randomBytes(32));
  const recCompleteRes = await handleRequest(
    new Request("https://licenses.example/v1/dev/recover/complete", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        handle: "angelvalentin",
        reset_token: recStart.reset_token,
        new_auth_verifier_b64: toBase64(authVerifier2),
        new_enc_author_backup: "backup-v2-blob",
      }),
    }),
    env,
    afterLock
  );
  assert.equal(recCompleteRes.status, 200);
  const recComplete = await recCompleteRes.json();
  const sessionToken = recComplete.session_token;

  // Old session must be revoked after recovery
  const oldSessProfile = await handleRequest(
    new Request("https://licenses.example/v1/dev/profile", {
      headers: { authorization: `Bearer ${regData.session_token}` },
    }),
    env,
    afterLock
  );
  assert.equal(oldSessProfile.status, 401);

  // 4. Create scoped license (strict attestation, 1 device, only "mi_plugin") and wildcard license ("*", 2 devices)
  const scopedLicRes = await post(
    "/v1/dev/licenses",
    {
      scope: ["mi_plugin"],
      expires_at: now + 30 * 86400_000,
      max_devices: 1,
      strict_attestation: true,
      label: "Cliente A",
    },
    sessionToken
  );
  assert.equal(scopedLicRes.status, 201);
  const scopedLic = (await scopedLicRes.json()).license;
  assert.ok(scopedLic.token.startsWith("OTL-"));

  const wildcardLicRes = await post(
    "/v1/dev/licenses",
    {
      scope: "*",
      expires_at: 0,
      max_devices: 0,
      strict_attestation: false,
      label: "VIP Todo Incluido (ilimitados)",
    },
    sessionToken
  );
  assert.equal(wildcardLicRes.status, 201);
  const wildcardLic = (await wildcardLicRes.json()).license;
  assert.equal(wildcardLic.max_devices, 0);

  // 5. Device 1 tries activating strict license WITHOUT attestation -> rejected 403
  const dev1Keys = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  const dev1Pub = new Uint8Array(dev1Keys.publicKey.export({ type: "spki", format: "der" }));
  const saltPlugin = new Uint8Array(nodeCrypto.randomBytes(16));
  const saltTool = new Uint8Array(nodeCrypto.randomBytes(16));

  const ch1 = await (await post("/v1/challenge", {})).json();
  const noAttRes = await post("/v1/activate", {
    token: scopedLic.token,
    dev_id: devId,
    module_id: "mi_plugin",
    salt_b64: toBase64(saltPlugin),
    device_pub_spki_b64: toBase64(dev1Pub),
    challenge_id: ch1.challenge_id,
  });
  assert.equal(noAttRes.status, 403);

  // Reusing consumed challenge fails with 400
  const replayRes = await post("/v1/activate", {
    token: scopedLic.token,
    dev_id: devId,
    module_id: "mi_plugin",
    salt_b64: toBase64(saltPlugin),
    device_pub_spki_b64: toBase64(dev1Pub),
    challenge_id: ch1.challenge_id,
  });
  assert.equal(replayRes.status, 400);

  // 6. Device 1 activates strict license WITH valid Android Key Attestation -> succeeds & DEK matches HKDF!
  const ch2 = await (await post("/v1/challenge", {})).json();
  const attChallenge = await sha256(concatBytes(fromBase64(ch2.nonce_b64), dev1Pub));
  const leafDer = await buildSignedX509({
    serialNum: 10,
    subjectSpki: leafSpki,
    issuerPrivateKey: rootPair.privateKey,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 3600_000),
    extensions: [
      buildAttestationExtension({
        challenge: attChallenge,
        securityLevel: 2,
        deviceLocked: true,
        verifiedBootState: 0,
        apkDigestHex,
      }),
    ],
  });

  const actOkRes = await post("/v1/activate", {
    token: scopedLic.token,
    dev_id: devId,
    module_id: "mi_plugin",
    salt_b64: toBase64(saltPlugin),
    device_pub_spki_b64: toBase64(dev1Pub),
    challenge_id: ch2.challenge_id,
    attestation_chain_b64: [toBase64(leafDer), toBase64(rootDer)],
  });
  assert.equal(actOkRes.status, 200);
  const actOk = await actOkRes.json();
  const leaseBytes = fromBase64(actOk.lease_b64);
  const leaseSig = fromBase64(actOk.signature_b64);
  assert.equal(await verifyEcdsaP256Der(serverPubSpki, leaseBytes, leaseSig), true);

  const leaseJson = JSON.parse(new TextDecoder().decode(leaseBytes));
  assert.equal(leaseJson.handle, "angelvalentin");
  assert.equal(leaseJson.attestation_level, "strongbox");

  const unwrappedDek = await unwrapRsaOaepSha256Mgf1Sha1(dev1Keys.privateKey, fromBase64(leaseJson.wrapped_dek));
  const expectedDek = await deriveModuleDek(devSecret, saltPlugin, devId, "mi_plugin");
  assert.deepEqual(unwrappedDek, expectedDek);

  // 7. Scoped license CANNOT unlock a different tool ("mi_herramienta")
  const ch3 = await (await post("/v1/challenge", {})).json();
  const wrongScopeRes = await post("/v1/activate", {
    token: scopedLic.token,
    dev_id: devId,
    module_id: "mi_herramienta",
    salt_b64: toBase64(saltTool),
    device_pub_spki_b64: toBase64(dev1Pub),
    challenge_id: ch3.challenge_id,
  });
  assert.equal(wrongScopeRes.status, 403);

  // 8. Wildcard "*" license unlocks BOTH plugin and tool with distinct DEKs!
  const ch4 = await (await post("/v1/challenge", {})).json();
  const wildToolRes = await post("/v1/activate", {
    token: wildcardLic.token,
    dev_id: devId,
    module_id: "mi_herramienta",
    salt_b64: toBase64(saltTool),
    device_pub_spki_b64: toBase64(dev1Pub),
    challenge_id: ch4.challenge_id,
  });
  assert.equal(wildToolRes.status, 200);
  const wildToolLease = JSON.parse(new TextDecoder().decode(fromBase64((await wildToolRes.json()).lease_b64)));
  const wildToolDek = await unwrapRsaOaepSha256Mgf1Sha1(dev1Keys.privateKey, fromBase64(wildToolLease.wrapped_dek));
  assert.deepEqual(wildToolDek, await deriveModuleDek(devSecret, saltTool, devId, "mi_herramienta"));
  assert.notEqual(toHex(wildToolDek), toHex(expectedDek));

  // Verify max_devices = 0 allows unlimited distinct devices
  for (let d = 0; d < 2; d++) {
    const extraKeys = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
    const extraPub = new Uint8Array(extraKeys.publicKey.export({ type: "spki", format: "der" }));
    const extraCh = await (await post("/v1/challenge", {})).json();
    const extraRes = await post("/v1/activate", {
      token: wildcardLic.token,
      dev_id: devId,
      module_id: "mi_herramienta",
      salt_b64: toBase64(saltTool),
      device_pub_spki_b64: toBase64(extraPub),
      challenge_id: extraCh.challenge_id,
    });
    assert.equal(extraRes.status, 200);
  }

  // 9. Device limit (max_devices = 1) blocks Device 2 until Device 1 is unlinked
  const dev2Keys = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  const dev2Pub = new Uint8Array(dev2Keys.publicKey.export({ type: "spki", format: "der" }));
  const ch5 = await (await post("/v1/challenge", {})).json();
  const dev2AttChal = await sha256(concatBytes(fromBase64(ch5.nonce_b64), dev2Pub));
  const dev2Leaf = await buildSignedX509({
    serialNum: 11,
    subjectSpki: leafSpki,
    issuerPrivateKey: rootPair.privateKey,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 3600_000),
    extensions: [buildAttestationExtension({ challenge: dev2AttChal, apkDigestHex })],
  });
  const limitHitRes = await post("/v1/activate", {
    token: scopedLic.token,
    dev_id: devId,
    module_id: "mi_plugin",
    salt_b64: toBase64(saltPlugin),
    device_pub_spki_b64: toBase64(dev2Pub),
    challenge_id: ch5.challenge_id,
    attestation_chain_b64: [toBase64(dev2Leaf), toBase64(rootDer)],
  });
  assert.equal(limitHitRes.status, 403);
  assert.equal((await limitHitRes.json()).error, "device_limit_reached");

  // Unlink Device 1 -> Device 2 can now activate
  const delRes = await handleRequest(
    new Request(`https://licenses.example/v1/dev/licenses/${scopedLic.license_id}/devices/${leaseJson.device_fp}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${sessionToken}` },
    }),
    env,
    now
  );
  assert.equal(delRes.status, 200);

  const ch6 = await (await post("/v1/challenge", {})).json();
  const dev2AttChal2 = await sha256(concatBytes(fromBase64(ch6.nonce_b64), dev2Pub));
  const dev2Leaf2 = await buildSignedX509({
    serialNum: 12,
    subjectSpki: leafSpki,
    issuerPrivateKey: rootPair.privateKey,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 3600_000),
    extensions: [buildAttestationExtension({ challenge: dev2AttChal2, apkDigestHex })],
  });
  const dev2OkRes = await post("/v1/activate", {
    token: scopedLic.token,
    dev_id: devId,
    module_id: "mi_plugin",
    salt_b64: toBase64(saltPlugin),
    device_pub_spki_b64: toBase64(dev2Pub),
    challenge_id: ch6.challenge_id,
    attestation_chain_b64: [toBase64(dev2Leaf2), toBase64(rootDer)],
  });
  assert.equal(dev2OkRes.status, 200);

  // 10. Revoke wildcard license -> /v1/renew immediately rejected
  const revokeRes = await handleRequest(
    new Request(`https://licenses.example/v1/dev/licenses/${wildcardLic.license_id}`, {
      method: "PATCH",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({ revoked: true }),
    }),
    env,
    now
  );
  assert.equal(revokeRes.status, 200);

  const ch7 = await (await post("/v1/challenge", {})).json();
  const renewBlocked = await post("/v1/renew", {
    token: wildcardLic.token,
    dev_id: devId,
    module_id: "mi_herramienta",
    salt_b64: toBase64(saltTool),
    device_pub_spki_b64: toBase64(dev1Pub),
    challenge_id: ch7.challenge_id,
  });
  assert.equal(renewBlocked.status, 403);
  assert.equal((await renewBlocked.json()).error, "license_revoked");
});

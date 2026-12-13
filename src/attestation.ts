import type { Asn1Node } from "./asn1.ts";
import {
  decodeAsn1BitString,
  decodeAsn1Int,
  decodeAsn1Time,
  decodeOid,
  parseAsn1Children,
  parseAsn1Node,
} from "./asn1.ts";
import { concatBytes, derToP1363, fromBase64, fromUtf8, sha256, timingSafeEqual, toHex } from "./crypto.ts";
import type { Env } from "./types.ts";

const OID_ANDROID_KEY_ATTESTATION = "1.3.6.1.4.1.11129.2.1.17";
const OID_RSA_SHA256 = "1.2.840.113549.1.1.11";
const OID_RSA_SHA384 = "1.2.840.113549.1.1.12";
const OID_RSA_SHA512 = "1.2.840.113549.1.1.13";
const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_CURVE_P256 = "1.2.840.10045.3.1.7";
const OID_CURVE_P384 = "1.3.132.0.34";

const ROOTS_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
let cachedGoogleRoots: { expiresAt: number; roots: Uint8Array[] } | null = null;
let cachedRevokedSerials: { expiresAt: number; serials: Set<string> } | null = null;

export interface ParsedX509 {
  raw: Uint8Array;
  tbsBytes: Uint8Array;
  serialHex: string;
  sigAlgOid: string;
  signatureValue: Uint8Array;
  notBefore: number;
  notAfter: number;
  spkiBytes: Uint8Array;
  keyOid: string;
  curveOid: string | null;
  extensions: Map<string, Uint8Array>;
}

export interface AttestationResult {
  verified: boolean;
  level: "strongbox" | "tee" | "software" | "unverified";
  reason?: string;
  packageName?: string;
  signatureDigests?: string[];
}

export function pemToDer(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return fromBase64(b64);
}

export function parseX509(der: Uint8Array): ParsedX509 {
  const cert = parseAsn1Node(der, 0, der.length);
  if (cert.tagClass !== 0 || cert.tagNumber !== 16 || cert.end !== der.length) {
    throw new Error("Invalid X.509 Certificate SEQUENCE");
  }
  const [tbsNode, sigAlgNode, sigValNode] = parseAsn1Children(cert);
  if (!tbsNode || !sigAlgNode || !sigValNode) {
    throw new Error("Incomplete X.509 Certificate");
  }
  const sigAlgParts = parseAsn1Children(sigAlgNode);
  const sigAlgOid = decodeOid(sigAlgParts[0].value);
  const signatureValue = decodeAsn1BitString(sigValNode);

  const tbsChildren = parseAsn1Children(tbsNode);
  let idx = 0;
  if (tbsChildren[idx]?.tagClass === 2 && tbsChildren[idx]?.tagNumber === 0) {
    idx++; // optional [0] version
  }
  const serialNode = tbsChildren[idx++];
  idx++; // signature alg inside TBS
  idx++; // issuer
  const validityNode = tbsChildren[idx++];
  idx++; // subject
  const spkiNode = tbsChildren[idx++];
  if (!serialNode || !validityNode || !spkiNode) {
    throw new Error("Incomplete TBSCertificate");
  }

  const serialHex = toHex(serialNode.value).replace(/^0+/, "") || "0";
  const [notBeforeNode, notAfterNode] = parseAsn1Children(validityNode);
  const notBefore = decodeAsn1Time(notBeforeNode);
  const notAfter = decodeAsn1Time(notAfterNode);

  const spkiParts = parseAsn1Children(spkiNode);
  const spkiAlgParts = parseAsn1Children(spkiParts[0]);
  const keyOid = decodeOid(spkiAlgParts[0].value);
  const curveOid = spkiAlgParts.length >= 2 && spkiAlgParts[1].tagNumber === 6
    ? decodeOid(spkiAlgParts[1].value)
    : null;

  const extensions = new Map<string, Uint8Array>();
  for (let i = idx; i < tbsChildren.length; i++) {
    const child = tbsChildren[i];
    if (child.tagClass === 2 && child.tagNumber === 3) {
      const extSeq = parseAsn1Children(child)[0];
      if (!extSeq) continue;
      for (const ext of parseAsn1Children(extSeq)) {
        const extParts = parseAsn1Children(ext);
        if (extParts.length < 2) continue;
        const oid = decodeOid(extParts[0].value);
        const valueNode = extParts[extParts.length - 1];
        if (valueNode.tagClass === 0 && valueNode.tagNumber === 4) {
          extensions.set(oid, valueNode.value);
        }
      }
    }
  }

  return {
    raw: der,
    tbsBytes: tbsNode.bytes,
    serialHex,
    sigAlgOid,
    signatureValue,
    notBefore,
    notAfter,
    spkiBytes: spkiNode.bytes,
    keyOid,
    curveOid,
    extensions,
  };
}

async function verifyCertSignature(cert: ParsedX509, issuer: ParsedX509): Promise<boolean> {
  if (
    cert.sigAlgOid === OID_RSA_SHA256 ||
    cert.sigAlgOid === OID_RSA_SHA384 ||
    cert.sigAlgOid === OID_RSA_SHA512
  ) {
    if (issuer.keyOid !== OID_RSA_ENCRYPTION) return false;
    const hash = cert.sigAlgOid === OID_RSA_SHA256
      ? "SHA-256"
      : cert.sigAlgOid === OID_RSA_SHA384
        ? "SHA-384"
        : "SHA-512";
    const key = await crypto.subtle.importKey(
      "spki",
      issuer.spkiBytes,
      { name: "RSASSA-PKCS1-v1_5", hash },
      false,
      ["verify"]
    );
    return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, cert.signatureValue, cert.tbsBytes);
  }

  if (cert.sigAlgOid === OID_ECDSA_SHA256 || cert.sigAlgOid === OID_ECDSA_SHA384) {
    if (issuer.keyOid !== OID_EC_PUBLIC_KEY) return false;
    const namedCurve = issuer.curveOid === OID_CURVE_P384
      ? "P-384"
      : issuer.curveOid === OID_CURVE_P256
        ? "P-256"
        : null;
    if (!namedCurve) return false;
    const coordLen = namedCurve === "P-384" ? 48 : 32;
    const hash = cert.sigAlgOid === OID_ECDSA_SHA384 ? "SHA-384" : "SHA-256";
    const key = await crypto.subtle.importKey(
      "spki",
      issuer.spkiBytes,
      { name: "ECDSA", namedCurve },
      false,
      ["verify"]
    );
    const p1363 = derToP1363(cert.signatureValue, coordLen);
    return crypto.subtle.verify({ name: "ECDSA", hash }, key, p1363, cert.tbsBytes);
  }

  return false;
}

async function loadTrustedRoots(env: Env, now: number): Promise<Uint8Array[]> {
  const roots: Uint8Array[] = [];

  if (env.EXTRA_ATTESTATION_ROOTS_PEM) {
    const matches = env.EXTRA_ATTESTATION_ROOTS_PEM.match(
      /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g
    );
    if (matches) {
      for (const pem of matches) {
        roots.push(pemToDer(pem));
      }
    }
  }

  const url = env.GOOGLE_ATTESTATION_ROOTS_URL;
  if (url) {
    if (cachedGoogleRoots && cachedGoogleRoots.expiresAt > now) {
      roots.push(...cachedGoogleRoots.roots);
    } else {
      try {
        const res = await fetch(url);
        if (res.ok) {
          const json = (await res.json()) as unknown;
          const fetched: Uint8Array[] = [];
          if (Array.isArray(json)) {
            for (const entry of json) {
              if (typeof entry === "string" && entry.includes("BEGIN CERTIFICATE")) {
                fetched.push(pemToDer(entry));
              }
            }
          }
          if (fetched.length > 0) {
            cachedGoogleRoots = { expiresAt: now + ROOTS_CACHE_TTL_MS, roots: fetched };
            roots.push(...fetched);
          }
        }
      } catch {
        if (cachedGoogleRoots) {
          roots.push(...cachedGoogleRoots.roots);
        }
      }
    }
  }

  return roots;
}

async function loadRevokedSerials(env: Env, now: number): Promise<Set<string>> {
  const url = env.GOOGLE_ATTESTATION_STATUS_URL;
  if (!url) return new Set();
  if (cachedRevokedSerials && cachedRevokedSerials.expiresAt > now) {
    return cachedRevokedSerials.serials;
  }
  try {
    const res = await fetch(url);
    if (res.ok) {
      const data = (await res.json()) as { entries?: Record<string, unknown> };
      const set = new Set<string>();
      if (data?.entries && typeof data.entries === "object") {
        for (const serial of Object.keys(data.entries)) {
          set.add(serial.trim().toLowerCase().replace(/^0+/, "") || "0");
        }
      }
      cachedRevokedSerials = { expiresAt: now + ROOTS_CACHE_TTL_MS, serials: set };
      return set;
    }
  } catch {
    if (cachedRevokedSerials) return cachedRevokedSerials.serials;
  }
  return new Set();
}

function findTaggedNode(authList: Asn1Node, tagNumber: number): Asn1Node | null {
  for (const child of parseAsn1Children(authList)) {
    if (child.tagClass === 2 && child.tagNumber === tagNumber) {
      return child;
    }
  }
  return null;
}

function parseRootOfTrust(teeEnforced: Asn1Node): { deviceLocked: boolean; verifiedBootState: number } | null {
  const wrapper = findTaggedNode(teeEnforced, 704);
  if (!wrapper) return null;
  const seq = parseAsn1Children(wrapper)[0];
  if (!seq || seq.tagNumber !== 16) return null;
  const parts = parseAsn1Children(seq);
  if (parts.length < 3) return null;
  // [0]=verifiedBootKey OCTET STRING, [1]=deviceLocked BOOLEAN, [2]=verifiedBootState ENUMERATED
  const deviceLocked = parts[1].value.length === 1 && parts[1].value[0] !== 0;
  const verifiedBootState = decodeAsn1Int(parts[2].value);
  return { deviceLocked, verifiedBootState };
}

function parseAttestationAppId(softwareEnforced: Asn1Node): {
  packages: string[];
  signatureDigests: string[];
} | null {
  const wrapper = findTaggedNode(softwareEnforced, 709);
  if (!wrapper) return null;
  const octet = parseAsn1Children(wrapper)[0];
  if (!octet || octet.tagNumber !== 4) return null;
  const appIdSeq = parseAsn1Node(octet.value, 0, octet.value.length);
  if (appIdSeq.tagNumber !== 16) return null;
  const [pkgSet, sigSet] = parseAsn1Children(appIdSeq);
  if (!pkgSet || !sigSet) return null;

  const packages: string[] = [];
  for (const pkgInfo of parseAsn1Children(pkgSet)) {
    const pkgParts = parseAsn1Children(pkgInfo);
    if (pkgParts.length >= 1 && pkgParts[0].tagNumber === 4) {
      packages.push(fromUtf8(pkgParts[0].value));
    }
  }

  const signatureDigests: string[] = [];
  for (const sigNode of parseAsn1Children(sigSet)) {
    if (sigNode.tagNumber === 4) {
      signatureDigests.push(toHex(sigNode.value).toLowerCase());
    }
  }

  return { packages, signatureDigests };
}

export async function verifyAndroidKeyAttestation(params: {
  chainB64: string[];
  serverNonce: Uint8Array;
  devicePubSpki: Uint8Array;
  env: Env;
  now?: number;
}): Promise<AttestationResult> {
  const now = params.now ?? Date.now();
  const { chainB64, serverNonce, devicePubSpki, env } = params;

  if (!Array.isArray(chainB64) || chainB64.length < 2 || chainB64.length > 6) {
    return { verified: false, level: "unverified", reason: "Cadena de atestación ausente o inválida." };
  }

  let parsedChain: ParsedX509[];
  try {
    parsedChain = chainB64.map((b64) => parseX509(fromBase64(b64)));
  } catch (e) {
    return { verified: false, level: "unverified", reason: `Certificado X.509 inválido: ${(e as Error).message}` };
  }

  const revokedSerials = await loadRevokedSerials(env, now);
  for (const cert of parsedChain) {
    if (now < cert.notBefore || now > cert.notAfter) {
      return { verified: false, level: "unverified", reason: "Certificado de atestación vencido o no vigente." };
    }
    if (revokedSerials.has(cert.serialHex)) {
      return { verified: false, level: "unverified", reason: "Certificado de atestación revocado por Google." };
    }
  }

  for (let i = 0; i < parsedChain.length - 1; i++) {
    const ok = await verifyCertSignature(parsedChain[i], parsedChain[i + 1]);
    if (!ok) {
      return { verified: false, level: "unverified", reason: `Firma inválida en certificado #${i}.` };
    }
  }

  const rootCert = parsedChain[parsedChain.length - 1];
  const trustedRoots = await loadTrustedRoots(env, now);
  if (trustedRoots.length === 0) {
    return { verified: false, level: "unverified", reason: "No se pudieron cargar las raíces de atestación." };
  }

  let matchedRoot = false;
  for (const trustedDer of trustedRoots) {
    if (timingSafeEqual(rootCert.raw, trustedDer)) {
      matchedRoot = true;
      break;
    }
    try {
      const trustedParsed = parseX509(trustedDer);
      if (timingSafeEqual(rootCert.spkiBytes, trustedParsed.spkiBytes)) {
        if (await verifyCertSignature(rootCert, trustedParsed)) {
          matchedRoot = true;
          break;
        }
      }
    } catch {
      // ignore malformed root
    }
  }
  if (!matchedRoot) {
    return { verified: false, level: "unverified", reason: "La cadena no termina en una raíz de atestación de Google." };
  }

  const leaf = parsedChain[0];
  const extRaw = leaf.extensions.get(OID_ANDROID_KEY_ATTESTATION);
  if (!extRaw) {
    return { verified: false, level: "unverified", reason: "El certificado hoja no contiene la extensión de atestación de Android." };
  }

  let keyDescChildren: Asn1Node[];
  try {
    const keyDesc = parseAsn1Node(extRaw, 0, extRaw.length);
    if (keyDesc.tagNumber !== 16) throw new Error("KeyDescription is not SEQUENCE");
    keyDescChildren = parseAsn1Children(keyDesc);
    if (keyDescChildren.length < 8) throw new Error("Incomplete KeyDescription");
  } catch (e) {
    return { verified: false, level: "unverified", reason: `Extensión de atestación malformada: ${(e as Error).message}` };
  }

  const attestationSecurityLevel = decodeAsn1Int(keyDescChildren[1].value);
  const keymasterSecurityLevel = decodeAsn1Int(keyDescChildren[3].value);
  const challengeNode = keyDescChildren[4];
  const softwareEnforced = keyDescChildren[6];
  const teeEnforced = keyDescChildren[7];

  const expectedChallenge = await sha256(concatBytes(serverNonce, devicePubSpki));
  if (challengeNode.tagNumber !== 4 || !timingSafeEqual(challengeNode.value, expectedChallenge)) {
    return { verified: false, level: "unverified", reason: "El desafío de atestación no coincide con el nonce y la clave del dispositivo." };
  }

  const level: AttestationResult["level"] =
    attestationSecurityLevel === 2 && keymasterSecurityLevel === 2
      ? "strongbox"
      : attestationSecurityLevel >= 1 && keymasterSecurityLevel >= 1
        ? "tee"
        : "software";

  if (level === "software") {
    return { verified: false, level, reason: "Se requiere atestación respaldada por hardware (TEE o StrongBox)." };
  }

  const rootOfTrust = parseRootOfTrust(teeEnforced);
  if (!rootOfTrust || !rootOfTrust.deviceLocked || rootOfTrust.verifiedBootState !== 0) {
    return {
      verified: false,
      level,
      reason: "El dispositivo no tiene arranque verificado (bootloader desbloqueado o modificado).",
    };
  }

  const appId = parseAttestationAppId(softwareEnforced);
  const expectedPkg = (env.APP_PACKAGE_NAME || "com.opentalk.screenreader").trim();
  if (!appId || !appId.packages.includes(expectedPkg)) {
    return {
      verified: false,
      level,
      reason: "La atestación no corresponde a la aplicación oficial OpenTalk.",
    };
  }

  const allowedDigests = (env.ALLOWED_APK_DIGESTS || "")
    .split(",")
    .map((d) => d.trim().toLowerCase().replace(/:/g, ""))
    .filter((d) => d.length === 64);

  if (allowedDigests.length === 0) {
    return {
      verified: false,
      level,
      reason: "ALLOWED_APK_DIGESTS no está configurado en el servidor.",
    };
  }

  const digestMatch = appId.signatureDigests.some((sig) => allowedDigests.includes(sig));
  if (!digestMatch) {
    return {
      verified: false,
      level,
      reason: "La firma del APK no coincide con una compilación oficial autorizada de OpenTalk.",
      packageName: expectedPkg,
      signatureDigests: appId.signatureDigests,
    };
  }

  return {
    verified: true,
    level,
    packageName: expectedPkg,
    signatureDigests: appId.signatureDigests,
  };
}

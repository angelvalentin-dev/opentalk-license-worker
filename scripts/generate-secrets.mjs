import { webcrypto } from "node:crypto";

const crypto = webcrypto;

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

const kek = new Uint8Array(32);
crypto.getRandomValues(kek);

const pepper = new Uint8Array(32);
crypto.getRandomValues(pepper);

const signingPair = await crypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" },
  true,
  ["sign", "verify"]
);

const privateJwk = await crypto.subtle.exportKey("jwk", signingPair.privateKey);
const publicSpki = new Uint8Array(await crypto.subtle.exportKey("spki", signingPair.publicKey));
const publicFp = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", publicSpki)));

console.log("=== SECRETOS PARA CLOUDFLARE WORKERS (NO SUBIR A GIT) ===\n");
console.log("KEK_HEX:");
console.log(toHex(kek));
console.log("\nPASSWORD_PEPPER:");
console.log(toHex(pepper));
console.log("\nSERVER_SIGNING_PRIVATE_JWK:");
console.log(JSON.stringify(privateJwk));

console.log("\n=== CLAVE PÚBLICA PARA CONFIGURAR EN OPENTALK (ES SEGURA DE PUBLICAR) ===\n");
console.log("DEFAULT_SERVER_PUB_SPKI_B64:");
console.log(toBase64(publicSpki));
console.log("\nSHA-256 Fingerprint:");
console.log(publicFp);

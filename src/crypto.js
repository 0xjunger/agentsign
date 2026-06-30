// Hashing + Ed25519 keys/sign/verify, all from Node's built-in crypto.
// Public keys are passed around as single-line base64url of the raw 32 bytes
// (the JWK `x` value) so they drop cleanly into a CI variable. Private keys
// are stored as PKCS8 PEM in a local file and never leave the signer's machine.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export function sha256File(root, rel) {
  const buf = readFileSync(join(root, rel));
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

export function generateKeyPair() {
  return generateKeyPairSync("ed25519");
}

// KeyObject (public or private) -> base64url of the raw public key.
export function publicKeyString(key) {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  return pub.export({ format: "jwk" }).x;
}

export function publicKeyFromString(str) {
  return createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: str },
    format: "jwk",
  });
}

export function privateKeyToPem(key) {
  return key.export({ type: "pkcs8", format: "pem" });
}

export function privateKeyFromPem(pem) {
  return createPrivateKey(pem);
}

export function sign(privateKey, bytes) {
  return edSign(null, bytes, privateKey).toString("base64");
}

export function verify(publicKey, bytes, signatureB64) {
  try {
    return edVerify(null, bytes, publicKey, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

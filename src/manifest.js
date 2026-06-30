// Canonical serialization + manifest build. The canonical string is the exact
// byte sequence that gets signed, so it must be deterministic.

import { sha256File } from "./crypto.js";

// Deterministic JSON: object keys sorted recursively, no whitespace.
// All values here are strings/numbers/objects of those, so this is sufficient.
export function canonicalize(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalize).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const parts = keys.map((k) => JSON.stringify(k) + ":" + canonicalize(value[k]));
  return "{" + parts.join(",") + "}";
}

// The bytes a signature covers: the manifest with `signature` blanked out.
export function signingInput(manifest) {
  return Buffer.from(canonicalize({ ...manifest, signature: "" }), "utf8");
}

// Build an unsigned manifest from a list of tracked relative paths.
export function buildManifest(root, trackedPaths, publicKeyString, signerLabel) {
  const files = {};
  for (const rel of [...trackedPaths].sort()) {
    files[rel] = sha256File(root, rel);
  }
  return {
    version: 1,
    hash_alg: "sha256",
    sig_alg: "ed25519",
    files,
    public_key: publicKeyString,
    signed_at: new Date().toISOString(),
    signer: signerLabel || "",
    signature: "",
  };
}

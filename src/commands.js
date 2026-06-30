// sign / verify / status orchestration.

import { mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";

import {
  generateKeyPair,
  privateKeyFromPem,
  privateKeyToPem,
  publicKeyFromString,
  publicKeyString,
  sha256File,
  sign,
  verify,
} from "./crypto.js";
import {
  CONFIG_FILE,
  LOCK_FILE,
  ensureConfig,
  fileExists,
  loadConfig,
  resolveTracked,
} from "./files.js";
import { buildManifest, signingInput } from "./manifest.js";

export function keygen(root, outDir) {
  const dir = join(root, outDir || "keys");
  mkdirSync(dir, { recursive: true });
  const { publicKey, privateKey } = generateKeyPair();
  const keyPath = join(dir, "agentsign.key");
  const pubStr = publicKeyString(publicKey);
  writeFileSync(keyPath, privateKeyToPem(privateKey));
  chmodSync(keyPath, 0o600);
  writeFileSync(join(dir, "agentsign.pub"), pubStr + "\n");
  return { keyPath, publicKey: pubStr };
}

export function signCmd(root, keyPath, signerLabel) {
  if (!keyPath) throw new Error("sign requires --key <path to private key>");
  const privateKey = privateKeyFromPem(readFileSync(keyPath, "utf8"));
  ensureConfig(root);
  const { globs } = loadConfig(root);
  const tracked = resolveTracked(root, globs);
  const manifest = buildManifest(root, tracked, publicKeyString(privateKey), signerLabel);
  manifest.signature = sign(privateKey, signingInput(manifest));
  writeFileSync(join(root, LOCK_FILE), JSON.stringify(manifest, null, 2) + "\n");
  return manifest;
}

// Parse trusted keys from a flag value or env: comma / whitespace separated.
export function parseTrustedKeys(value) {
  if (!value) return [];
  return value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

// Returns { ok, errors:[...], manifest }. Does not exit.
export function verifyManifest(root, trustedKeys) {
  const errors = [];
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(join(root, LOCK_FILE), "utf8"));
  } catch {
    return { ok: false, errors: [`${LOCK_FILE} is missing or unreadable — run \`agentsign sign\``], manifest: null };
  }

  if (trustedKeys.length === 0) {
    errors.push("no trusted public key provided (use --pubkey or $AGENTSIGN_PUBKEY)");
    return { ok: false, errors, manifest };
  }
  if (!trustedKeys.includes(manifest.public_key)) {
    errors.push(`manifest was signed by ${manifest.public_key} which is not in the trusted key set`);
    return { ok: false, errors, manifest };
  }

  const pub = publicKeyFromString(manifest.public_key);
  if (!verify(pub, signingInput(manifest), manifest.signature)) {
    errors.push("signature does not match the manifest contents (tampered or wrong key)");
    return { ok: false, errors, manifest };
  }

  // The config file must be part of what was signed, otherwise the glob set
  // (and thus the untracked-file check below) would be attacker-controlled.
  if (!(CONFIG_FILE in manifest.files)) {
    errors.push(`${CONFIG_FILE} is not in the signed manifest`);
  }

  // Recompute every tracked hash.
  for (const [rel, expected] of Object.entries(manifest.files)) {
    if (!fileExists(root, rel)) {
      errors.push(`missing: ${rel} is in the manifest but not on disk`);
    } else if (sha256File(root, rel) !== expected) {
      errors.push(`modified: ${rel} no longer matches its signed hash`);
    }
  }

  // Untracked check. Safe to read the on-disk config's globs here: if the
  // config was altered, its hash already mismatched above and we fail anyway.
  if (fileExists(root, CONFIG_FILE)) {
    const { globs } = loadConfig(root);
    for (const rel of resolveTracked(root, globs)) {
      if (!(rel in manifest.files)) {
        errors.push(`untracked: ${rel} is a config file absent from the signed manifest`);
      }
    }
  }

  return { ok: errors.length === 0, errors, manifest };
}

// Informational view. Does not require a trusted key; reports the embedded
// signer and whether the lock is internally consistent with the working tree.
export function status(root) {
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(join(root, LOCK_FILE), "utf8"));
  } catch {
    return { signed: false };
  }
  const sigOk = verify(publicKeyFromString(manifest.public_key), signingInput(manifest), manifest.signature);
  const stale = [];
  const missing = [];
  for (const [rel, expected] of Object.entries(manifest.files)) {
    if (!fileExists(root, rel)) missing.push(rel);
    else if (sha256File(root, rel) !== expected) stale.push(rel);
  }
  const untracked = [];
  if (fileExists(root, CONFIG_FILE)) {
    const { globs } = loadConfig(root);
    for (const rel of resolveTracked(root, globs)) {
      if (!(rel in manifest.files)) untracked.push(rel);
    }
  }
  return { signed: true, manifest, sigOk, stale, missing, untracked };
}

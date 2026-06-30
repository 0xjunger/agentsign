#!/usr/bin/env node
// Arg parse + dispatch. Thin on purpose; the logic lives in commands.js.

import { keygen, parseTrustedKeys, signCmd, status, verifyManifest } from "./commands.js";

const USAGE = `agentsign — sign AI agent config files and verify them in CI

  agentsign keygen [--out keys/]        generate an Ed25519 keypair
  agentsign sign   --key <privkey>      build + sign agentsign.lock
  agentsign verify [--pubkey <key|->]   CI gate: exit 0 if valid, 1 if not
  agentsign status                      human-readable summary

verify reads the trusted public key from --pubkey, or from $AGENTSIGN_PUBKEY
when the flag is absent or "-". Multiple keys may be comma/space separated.
`;

function parseFlags(argv) {
  const flags = {};
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      rest.push(a);
    }
  }
  return { flags, rest };
}

function main() {
  const [cmd, ...argv] = process.argv.slice(2);
  const { flags } = parseFlags(argv);
  const root = process.cwd();

  switch (cmd) {
    case "keygen": {
      const { keyPath, publicKey } = keygen(root, typeof flags.out === "string" ? flags.out : undefined);
      console.log(`Private key written to ${keyPath} (keep it secret, never commit it).`);
      console.log(`\nPublic key (set this as the CI variable AGENTSIGN_PUBKEY):\n  ${publicKey}`);
      break;
    }

    case "sign": {
      const key = typeof flags.key === "string" ? flags.key : undefined;
      const manifest = signCmd(root, key, typeof flags.signer === "string" ? flags.signer : undefined);
      const n = Object.keys(manifest.files).length;
      console.log(`Signed agentsign.lock — ${n} file(s), signer key ${manifest.public_key}`);
      for (const rel of Object.keys(manifest.files)) console.log(`  ${rel}`);
      break;
    }

    case "verify": {
      let pub = typeof flags.pubkey === "string" ? flags.pubkey : undefined;
      if (!pub || pub === "-" || flags.pubkey === true) pub = process.env.AGENTSIGN_PUBKEY;
      const { ok, errors } = verifyManifest(root, parseTrustedKeys(pub));
      if (ok) {
        console.log("agentsign: OK — config is signed and unchanged.");
        process.exit(0);
      }
      console.error("agentsign: FAILED");
      for (const e of errors) console.error("  - " + e);
      process.exit(1);
    }

    case "status": {
      const s = status(root);
      if (!s.signed) {
        console.log("Not signed (no agentsign.lock). Run `agentsign sign --key <privkey>`.");
        break;
      }
      console.log(`signed_at: ${s.manifest.signed_at}`);
      console.log(`signer:    ${s.manifest.signer || "(none)"} [${s.manifest.public_key}]`);
      console.log(`signature: ${s.sigOk ? "valid" : "INVALID"}`);
      console.log(`files:     ${Object.keys(s.manifest.files).length} tracked`);
      if (s.stale.length) console.log(`stale:     ${s.stale.join(", ")}`);
      if (s.missing.length) console.log(`missing:   ${s.missing.join(", ")}`);
      if (s.untracked.length) console.log(`untracked: ${s.untracked.join(", ")}`);
      if (s.sigOk && !s.stale.length && !s.missing.length && !s.untracked.length) {
        console.log("\nClean — verify would pass for a trusted signer.");
      }
      break;
    }

    default:
      console.log(USAGE);
      process.exit(cmd ? 1 : 0);
  }
}

main();

// Config (.agentsign.json) + glob resolution.
//
// SECURITY NOTE: .agentsign.json is itself a tracked file (always included in
// the manifest). verify recomputes its hash before trusting its globs, so an
// attacker cannot narrow the tracked set to smuggle in a new config file.

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

export const CONFIG_FILE = ".agentsign.json";
export const LOCK_FILE = "agentsign.lock";

export const DEFAULT_GLOBS = [
  "CLAUDE.md",
  "AGENTS.md",
  "GEMINI.md",
  ".cursorrules",
  ".cursor/rules/**",
  ".windsurfrules",
  ".github/copilot-instructions.md",
  ".claude/**",
];

const SKIP_DIRS = new Set([".git", "node_modules"]);

export function configExists(root) {
  return existsSync(join(root, CONFIG_FILE));
}

export function loadConfig(root) {
  const raw = JSON.parse(readFileSync(join(root, CONFIG_FILE), "utf8"));
  const globs = Array.isArray(raw.globs) ? raw.globs : DEFAULT_GLOBS;
  return { globs };
}

// Create a default config if none exists. Returns true if it wrote one.
export function ensureConfig(root) {
  if (configExists(root)) return false;
  writeFileSync(join(root, CONFIG_FILE), JSON.stringify({ globs: DEFAULT_GLOBS }, null, 2) + "\n");
  return true;
}

// Glob -> RegExp over posix-style relative paths.
//   *  matches anything except "/"
//   ** matches anything including "/"
function globToRegExp(glob) {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        re += ".*";
        i++;
        if (glob[i + 1] === "/") i++; // collapse `**/` so it matches zero dirs too
      } else {
        re += "[^/]*";
      }
    } else if ("\\^$+?.()|{}[]".includes(c)) {
      re += "\\" + c;
    } else {
      re += c;
    }
  }
  return new RegExp("^" + re + "$");
}

function walk(root, dir, out) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(root, join(dir, entry.name), out);
    } else if (entry.isFile()) {
      out.push(relative(root, join(dir, entry.name)).split(sep).join("/"));
    }
  }
}

// Sorted, de-duplicated list of tracked files that exist on disk.
// CONFIG_FILE is always tracked so the glob set itself is signed.
export function resolveTracked(root, globs) {
  const regexes = globs.map(globToRegExp);
  const all = [];
  walk(root, root, all);
  const tracked = new Set();
  for (const rel of all) {
    if (regexes.some((re) => re.test(rel))) tracked.add(rel);
  }
  if (existsSync(join(root, CONFIG_FILE))) tracked.add(CONFIG_FILE);
  return [...tracked].sort();
}

export function fileExists(root, rel) {
  const p = join(root, rel);
  return existsSync(p) && statSync(p).isFile();
}

#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const PKG = "rhodawk-bounty-hunter";
const args = process.argv.slice(2);
const SELF_RESOLVED = path.resolve(__filename);
const SELF_REAL = fs.realpathSync(__filename);

if (process.env.RHODAWK_NPM_WRAPPER === "1") {
  console.error("[rhodawk] Aborting recursive wrapper invocation.");
  process.exit(1);
}

function isExecutable(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) return false;
    if (process.platform === "win32") return true;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

const EXTS = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];

// QA Stage-1 (S3 npx-vs-pipx doctor discrepancy) fix: directories that must
// NEVER be stripped from the child PATH even when a copy of this wrapper is
// installed inside them. npm's global prefix can be /usr or /usr/local (distro
// Node on Ubuntu 24.04), which puts the wrapper symlink directly in
// /usr/bin or /usr/local/bin — the old wrapperDirs() blind-added
// dirname(process.argv[1]) and stripped the WHOLE directory, so the chained
// Python doctor lost /usr/bin and reported
// "[WARN] Core binaries missing: nmap, jq" plus
// "[WARN] reconFTW checkout not a git checkout" (git also lives there),
// while the same shell's pipx-installed `rhodawk doctor` reported 8/8 PASS.
const PROTECTED_SYSTEM_DIRS = new Set([
  "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin",
  "/sbin", "/bin", "/usr/games", "/usr/local/games",
  "/opt/homebrew/bin", "/opt/homebrew/sbin",
]);
// Test hook (additive only): lets the regression suite point the protection
// at a sandbox directory that simulates /usr/bin without touching the host.
for (const dir of (process.env.RHODAWK_WRAPPER_PROTECTED_DIRS || "")
    .split(path.delimiter)) {
  const trimmed = dir.trim();
  if (trimmed) {
    try {
      PROTECTED_SYSTEM_DIRS.add(path.resolve(trimmed));
    } catch {
      /* ignore unresolvable dir */
    }
  }
}

// A copy of THIS npm wrapper (any published version) carries the recursion
// guard marker in its first bytes. Real Python rhodawk launchers (pipx/venv
// console scripts, engine.py) never do. Used to (a) chain only to a real
// Python CLI and (b) strip stale wrapper-copy dirs from the fallback PATH so
// uvx/pipx never resolve `rhodawk` to another wrapper.
function isWrapperCopy(realPath) {
  try {
    const fd = fs.openSync(realPath, "r");
    try {
      const head = Buffer.alloc(2048);
      const bytes = fs.readSync(fd, head, 0, head.length, 0);
      return head.toString("utf8", 0, bytes).includes("RHODAWK_NPM_WRAPPER");
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return false;
  }
}

// Directories this wrapper itself lives in (Layer 1C, live-sandbox finding):
// under `npx -y @rhodawkai/bounty-hunter` the temp install's
// node_modules/.bin/rhodawk IS this wrapper, so that PATH entry must never
// reach child processes — otherwise pipx/uvx see "rhodawk" already on PATH
// (the wrapper, not the Python CLI) and print a confusing
// "⚠️ rhodawk is already on your PATH ... Downloading and running anyway."
// warning on every invocation of a blank machine.
function wrapperDirs() {
  const dirs = new Set();
  const add = (d) => {
    if (d) {
      try {
        dirs.add(path.resolve(d));
      } catch {
        /* ignore unresolvable dir */
      }
    }
  };
  // The package's own bin/ directory (where the real wrapper JS lives) —
  // never a standard system dir (npm layout: <prefix>/lib/node_modules/<pkg>/
  // bin or the npx cache), so stripping it cannot hide system tools.
  add(path.dirname(SELF_RESOLVED));
  add(path.dirname(SELF_REAL));
  // plus any PATH entry whose `rhodawk` resolves to a copy of this wrapper
  // (self, or a stale second copy — e.g. an earlier `npm i -g` install) —
  // EXCEPT protected system directories (QA fix above): when the wrapper is
  // reached through /usr/bin/rhodawk, the entry that must be kept IS /usr/bin.
  // NOTE: dirname(process.argv[1]) is deliberately NOT blind-added anymore —
  // under `npx` (and npm-global installs) argv[1] is a PATH-resolved symlink
  // such as /usr/bin/rhodawk, and adding its directory stripped /usr/bin.
  const pathDirs = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    if (PROTECTED_SYSTEM_DIRS.has(path.resolve(dir))) continue;
    for (const ext of EXTS) {
      const candidate = path.join(dir, "rhodawk" + ext);
      if (!isExecutable(candidate)) continue;
      let real;
      try {
        real = fs.realpathSync(candidate);
      } catch {
        continue;
      }
      if (real === SELF_REAL || real === SELF_RESOLVED || isWrapperCopy(real)) {
        add(dir);
        break;
      }
    }
  }
  return dirs;
}

function sanitizedPath() {
  const skip = wrapperDirs();
  return (process.env.PATH || "")
    .split(path.delimiter)
    .filter(Boolean)
    .filter((dir) => {
      const resolved = path.resolve(dir);
      // Belt and braces (QA Stage-1 fix): protected system directories
      // survive even if a future wrapper-dir rule tries to cover them.
      if (PROTECTED_SYSTEM_DIRS.has(resolved)) return true;
      return !skip.has(resolved);
    })
    .join(path.delimiter);
}

function findExternalCmd(cmd) {
  const pathDirs = (process.env.PATH || "").split(path.delimiter).filter(Boolean);

  for (const dir of pathDirs) {
    for (const ext of EXTS) {
      const candidate = path.join(dir, cmd + ext);
      if (!isExecutable(candidate)) continue;
      let real;
      try {
        real = fs.realpathSync(candidate);
      } catch {
        continue;
      }
      if (real === SELF_REAL || real === SELF_RESOLVED) continue;
      // QA Stage-1 fix: never chain wrapper -> wrapper. A second wrapper
      // copy on PATH (stale `npm i -g` install, a project node_modules/.bin,
      // an npx cache copy from a different package version) used to be
      // spawned with RHODAWK_NPM_WRAPPER=1, so the child hit the recursion
      // guard and the whole `npx @rhodawkai/bounty-hunter ...` invocation
      // aborted with "[rhodawk] Aborting recursive wrapper invocation."
      if (cmd === "rhodawk" && isWrapperCopy(real)) continue;
      return candidate;
    }
  }
  return null;
}

// Every child gets the sanitized PATH: both the chained Python rhodawk
// (so a real binary never re-discovers wrapper copies) and the fallback
// runners (so pipx/uvx never see node_modules/.bin/rhodawk and never emit
// the "already on your PATH" warning).
function run(cmdPath, cmdArgs) {
  const res = spawnSync(cmdPath, cmdArgs, {
    stdio: "inherit",
    env: {
      ...process.env,
      PATH: sanitizedPath(),
      RHODAWK_NPM_WRAPPER: "1",
    },
  });
  if (res.error) {
    console.error(`[rhodawk] Failed to run ${cmdPath}: ${res.error.message}`);
    process.exit(1);
  }
  process.exit(res.status ?? 0);
}

const rhodawkBin = findExternalCmd("rhodawk");
if (rhodawkBin) {
  run(rhodawkBin, args);
}

// Blank box, no Python rhodawk: prefer uvx (fast, silent, PEP 668-safe),
// then pipx run. If neither runner exists, print a concise install hint.
const uvxBin = findExternalCmd("uvx");
if (uvxBin) {
  run(uvxBin, ["--from", PKG, "rhodawk", ...args]);
}

const pipxBin = findExternalCmd("pipx");
if (pipxBin) {
  run(pipxBin, ["run", "--spec", PKG, "rhodawk", ...args]);
}

console.error(
  `[rhodawk] Python CLI not found on PATH, and neither uvx nor pipx is installed.\n` +
    `Install the core package with one of:\n` +
    `  uv tool install ${PKG}      # then run: rhodawk <command>\n` +
    `  pipx install ${PKG}         # then run: rhodawk <command>\n` +
    `  pip install ${PKG}          # or inside a virtualenv\n`
);
process.exit(1);

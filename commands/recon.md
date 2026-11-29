---
description: Run the full recon pipeline via the installed rhodawk CLI (rhodawk recon) — subdomain enum (subfinder + amass + crt.sh + wayback), httpx live host probing with tech detection, nmap port scan, katana/gau URL collection, JS analysis, ffuf directory fuzzing, parameter discovery, config exposure check, CI/CD workflow scan. Outputs under $RHODAWK_HOME/recon/<target>/. Handles FQDN, IP, CIDR, and file-of-hosts targets automatically. Usage: /recon target.com
---

# /recon

Run the full recon pipeline on a target. **Always invoke the installed `rhodawk` CLI as the primary entry point — it resolves the engine script from the installed package, so it works from any directory.** Do not re-implement the steps inline, and do not use a repo-relative script path (that only works inside a git checkout). The methodology below is reference material; the CLI is the entry point.

## Pre-Recon: Compile Scope First (authoritative)

Recon is fail-closed. Compile the verified manifest before running the pipeline — the SHA-256-verified `compiled_scope.json` is the single scope authority for the whole pipeline (see `rhodawk/prompts/kernel.md`):

```bash
rhodawk scope-compile <handle>
# -> $RHODAWK_HOME/recon/<handle>/scope/compiled_scope.json   (typed CompiledScopeManifest, SHA-256 self-verifying)

rhodawk_compile_scope(program_handle="<handle>")   # MCP equivalent
```

Without a valid manifest (or explicit scope patterns) the engine exits 3 **before any probe** — that is the design, not a malfunction. Recompile scope; never retry with the gate stripped off.

## Run This (the only required step)

```bash
# Domain (full subdomain enum + crawl + fuzz), scoped by the verified manifest:
rhodawk recon target.com --scope-manifest "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/<handle>/scope/compiled_scope.json"

# Auto-resolve (v2.0.7): no flag needed — the engine auto-matches the unique
# compiled manifest covering the target, even when it is keyed by program
# handle (scope-compile acme  ->  rhodawk recon target.com):
rhodawk recon target.com

# CIDR — skips subdomain enum, runs nmap host sweep:
rhodawk recon 10.0.0.0/24 --scope-manifest "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/<handle>/scope/compiled_scope.json"

# Single IP — scope-locked, no subdomain enum:
rhodawk recon 192.0.2.10 --scope-manifest "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/<handle>/scope/compiled_scope.json"

# Domain list (programs without wildcard scope) — pre-resolved hosts in a file:
# (list mode is still manifest-filtered — the list is never trusted as scope)
rhodawk recon path/to/scope.txt --scope-manifest "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/<handle>/scope/compiled_scope.json"

# Quick mode (skip amass + reduce ffuf coverage — scope gates, the
# manifest handoff, and redirect suppression all stay ON):
rhodawk recon target.com --quick
```

If the installed CLI is unavailable and the engine script must be invoked directly, resolve the script through the installed package with an interpreter that can **actually import `rhodawk`** — test the import, never trust a Python binary just because it exists. **`rhodawk` (and everything under `rhodawk/tools/`) is deliberately private to the managed venv — and on an offline install the venv may exist WITHOUT the package inside it** (`pip install -e .` failed offline), so `~/.rhodawk/venv/bin/python` being executable proves nothing. Try the managed-venv interpreter, then system `python3`, then the linked `rhodawk` binary itself, then the repo checkout:

```bash
RECON_SH=""
for py in "${RHODAWK_HOME:-$HOME/.rhodawk}/venv/bin/python" python3; do
  if [ -x "$py" ] || command -v "$py" >/dev/null 2>&1; then
    RECON_SH="$("$py" -c 'import pathlib, rhodawk; print(pathlib.Path(rhodawk.__file__).parent / "tools" / "recon_engine.sh")' 2>/dev/null || true)"
    [ -f "$RECON_SH" ] && break || RECON_SH=""
  fi
done
if [ -z "$RECON_SH" ] && command -v rhodawk >/dev/null 2>&1; then
  LINK_TARGET="$(readlink -f "$(command -v rhodawk)" 2>/dev/null || true)"
  CANDIDATE="$(dirname "$LINK_TARGET")/tools/recon_engine.sh"
  [ -f "$CANDIDATE" ] && RECON_SH="$CANDIDATE"
fi
[ -z "$RECON_SH" ] && [ -f "./rhodawk/tools/recon_engine.sh" ] && RECON_SH="./rhodawk/tools/recon_engine.sh"
bash "$RECON_SH" target.com --scope-manifest "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/<handle>/scope/compiled_scope.json"
```

If `RECON_SH` is still empty, the package is not installed anywhere resolvable — re-run the installer online (`./install.sh --agent claude`) or `pip install -e .` inside the venv. Do not fall back to a bare `python3` that cannot import `rhodawk`; it will either crash with `ModuleNotFoundError` or, worse, run a stale copy of the engine.

The engine auto-detects target type:
- Path to a readable file → loads it as a host list (one per line, `#` comments OK) and **skips subdomain enumeration entirely**.
- `x.x.x.x/y` → CIDR sweep (max /24, scope-locked).
- `x.x.x.x` → single IP, scope-locked.
- Anything else → treated as a domain; full enum runs.

Output lands under `$RHODAWK_HOME/recon/<target>/` (default `~/.rhodawk/recon/<target>/`; `recon/<file-basename>/` for list mode):

```
$RHODAWK_HOME/recon/<target>/
├── scope/compiled_scope.json   (verified manifest, if scope-compile ran for this program)
├── scope/dropped_oos.txt       (out-of-scope + third-party SaaS CNAMEs, isolated pre-probe)
├── subdomains/all.txt
├── rtw/<function>/             (reconFTW gap-fill output, Phases 1.5 + 5.5)
├── live/urls.txt
├── urls/all.txt
├── urls/api_endpoints.txt      (API-looking endpoints extracted from urls/all.txt)
├── nuclei/findings.jsonl       (nuclei findings, JSONL — when the optional sweep ran)
├── takeover_candidates.txt     (takeover screening)
├── cicd/<org>/                 (sisakulint CI/CD workflow scan, when detected)
├── recon_truth.json            (canonical run truth: counts, status, provenance)
└── delta.json                  (run-to-run diff against the previous recon_truth.json)
```

## reconFTW Gap-Fill (RhodawkAI Edition, Phases 1.5 + 5.5)

If `RTW_HOME` is set (reconFTW cloned and `capabilities.json` built), the engine
runs two extra phases automatically and deterministically — never a model
judgment call:

- **Phase 1.5** (before httpx probing): `CAP_ASN_ENUM` (sub_asn), `CAP_DNS_PERMUT`
  (sub_permut), `CAP_CDN_ISOLATE` (cdnprovider). Discovered subdomains are
  scope-filtered and merged into `subdomains/all.txt`, so Phase 2 probes them
  in the same run.
- **Phase 5.5** (before directory fuzzing): `CAP_JS_SOURCEMAPS` (jschecks),
  `CAP_VHOSTS` (virtualhosts), `CAP_TLS_PIVOTS` (tls_ip_pivots), `CAP_FAVICON`
  (favirecon_tech). New JS endpoints/routes are merged into `urls/all.txt`.

Rule (worded identically across every prompt layer): **If recon_summary flags a capability gap and capabilities.json marks it RTW_AVAILABLE, call run_rtw_capability before proceeding.**

Scope is fail-closed: reconFTW delegation runs only when scope patterns are
provided (`--scope-domain PATTERN`, repeatable, forwarded by `rhodawk recon` /
`rhodawk hunt` / the ReAct agent automatically) or when `--no-scope-check` is
passed explicitly (local demo testing only). Without either, the adapter blocks
the delegation, logs the block to `hunt-memory/audit.jsonl`, and the native
pipeline continues.

To run a phase's group by hand:

```bash
RHODAWK_PY="${RHODAWK_HOME:-$HOME/.rhodawk}/venv/bin/python"
[ -x "$RHODAWK_PY" ] || RHODAWK_PY="python3"   # last resort only
TOOLS_DIR="$(dirname "$($RHODAWK_PY -c 'import pathlib, rhodawk; print(pathlib.Path(rhodawk.__file__).parent / "tools" / "recon_engine.sh")')")"
python3 "$TOOLS_DIR/rtw_adapter.py" phase 1.5 --target target.com \
    --recon-dir "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/target.com" --scope-domain "*.target.com"
python3 "$TOOLS_DIR/rtw_adapter.py" phase 5.5 --target target.com \
    --recon-dir "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/target.com" --scope-domain "*.target.com"
```

## Troubleshooting

### "/recon path/to/file.txt still runs subdomain enumeration"

You're on an older revision of this command file where the model re-implemented the pipeline inline and never invoked the production engine. Pull latest, or run the CLI directly:

```bash
rhodawk recon path/to/file.txt
```

You should see `[*] Domain-list target — loading <file> (skipping subdomain enum)` near the start.

### "/recon loops / doesn't actually run anything"

Same root cause as the hunt-loop bug. Run the CLI directly:

```bash
rhodawk recon target.com
```

Or in your prompt: "Run `rhodawk recon target.com` and report the output. Do not re-implement the steps."

### "Missing tools"

```bash
bash install_tools.sh
```

Recon needs: `subfinder`, `httpx` (ProjectDiscovery — not the Python CLI), `katana`, `gau`, `nuclei`, `ffuf`, `nmap`, `anew`. The installer handles all of them.

## After Recon

1. Review `$RHODAWK_HOME/recon/<target>/live/urls.txt` — open interesting ones in a browser.
2. Check `$RHODAWK_HOME/recon/<target>/nuclei/findings.jsonl` — any high/critical?
3. Review `$RHODAWK_HOME/recon/<target>/urls/api_endpoints.txt` — start IDOR testing.
4. Read `$RHODAWK_HOME/recon/<target>/recon_truth.json` (counts, status, provenance) and `delta.json` (what changed since the previous run).
5. `grep -E "admin|jenkins|grafana|gitlab" "${RHODAWK_HOME:-$HOME/.rhodawk}/recon/<target>/live/urls.txt"` — admin panels.
6. Run `/hunt target.com` to start active vulnerability testing on the recon output.

## 5-Minute Kill Signal

If after running this pipeline you see:
- All hosts return 403 even after bypass attempts (the bundled bypass tool + wafw00f), or return only static marketing pages
- No API endpoints visible
- No interesting parameters in URLs
- `nuclei/findings.jsonl` has no medium/high entries

**→ Move on to a different target.** Don't sink hours into a dead surface.

---

# Reference: What the pipeline does (informational)

The engine (shipped inside the installed `rhodawk` package as `tools/recon_engine.sh`) implements, deterministically: subfinder (+ amass + crt.sh + wayback) subdomain enumeration; httpx live probing with status/title/tech detection; origin-only nmap port scanning (CDN/SaaS hosts quarantined pre-probe); katana + gau/wayback URL collection; JS endpoint extraction; ffuf directory fuzzing; parameter extraction from collected URLs; config-file exposure checks; takeover screening; sisakulint CI/CD workflow scanning; the reconFTW gap-fill phases 1.5/5.5 (when `RTW_HOME` is configured); and canonical `recon_truth.json` + `delta.json` fusion via `recon_fusion.py`.

Additional phases are intentionally not implemented — do not promise them in operator prompts. Check the script source for the authoritative phase list; if a summary claims a step that is not in the source, the summary is wrong, not the pipeline.

For the IDOR / SSRF / GraphQL / SSTI / etc. active-testing playbooks, see `/hunt` and its methodology section.

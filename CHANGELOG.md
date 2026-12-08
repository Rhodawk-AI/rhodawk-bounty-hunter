# Changelog

All notable changes to RhodawkAI Bounty Hunter are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: SemVer.

## [2.3.4] — 2026-12-08

Highlights: **release-prepare bump** consolidating PR #46 (packaging),
PR #47 (enclave & reconFTW) and PR #48 (security & live QA). Zero security
regressions: the `CompiledScopeManifest` / `ScopeChecker` / `safe_http.py` /
3-plane PEP gates are untouched; `tests/check_wheel_clean.py` stays CLEAN
and the core wheel keeps zero mandatory proxy deps.

### Packaging

- **`mcp` SDK moved to the optional `[mcp]` extra** so `[proxy]` resolves
  cleanly on Python 3.10–3.11 (the core install no longer drags the SDK in).
- Added `cerebras` and `mistral` provider wiring.

### Enclave & reconFTW

- Bundled the PD Go scanners **and** `nuclei-templates` into
  `Dockerfile.runner` for the non-root UID 10002 (`hunter`): root-owned
  world-readable `/opt/nuclei-templates`, offline resolution through
  `.templates-config.json` (`nuclei-templates-directory`) plus the
  `$HOME/nuclei-templates` symlink, and a fail-closed build gate that runs
  `nuclei -tl` AS `hunter` (>100 templates; the `-tags sqli` selector of
  `vuln_scanner.sh` Check 2 must match >0 templates).
- Fixed `urless` in `Dockerfile.reconftw`.
- LLM calls moved host-side (`--scan-only`) for both `rhodawk` and
  `rhodawk-agent` — the enclave stays air-gapped.
- Fixed `recon_fusion.py fuse --scope-manifest`, origin-IP quarantine, and
  the `rtw_adapter.py` compiled-manifest authority.

### Security & live QA

- Fixed `pi-test --mode live` timeout / `BrokenPipeError` (containment
  proven live: 8/8 controls, Gates A/B/C PASS, 0 leaked packets).
- Quiet explicit-manifest scope discovery and explicit `host:port` nmap
  scoping.
- Replaced the EOL NVIDIA NIM model `qwen/qwen2.5-coder-32b-instruct`
  (HTTP 410 Gone, retired 2026-05-12) with the active
  `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`.

## [2.3.3] — 2026-12-04

Highlights: **eight live-verified VPS end-to-end defects fixed** (second
live-E2E hotfix pass on top of v2.3.2). Zero security regressions: the
`CompiledScopeManifest` / `ScopeChecker` / `safe_http.py` / 3-plane PEP
gates are untouched; `tests/check_wheel_clean.py` stays CLEAN and the
core wheel keeps zero mandatory proxy deps.

### Fixed

- **`dnsx` open-stdin hang in the enclave reconFTW runner + Plane 1b
  passive-intel / collab hosts blocked at HTTPS `CONNECT`** (live A/B:
  `dnsx -l .tmp/subs_no_resolved.txt` hung forever, rc=124 with 0 DNS
  queries sent, vs rc=0 with `/dev/null` stdin). Go tools read a non-TTY
  stdin even when `-l <file>`/`-d <domain>` is supplied, and BOTH the
  orchestrator (`docker compose exec -T` Popen with inherited stdin) and
  the entrypoint shim forwarded the open pipe: `exec_in_runner` now passes
  `stdin=subprocess.DEVNULL` (stdout/stderr still stream), `_compose`
  defaults to `stdin=subprocess.DEVNULL` (up/down/logs/exec are all
  non-interactive), and the shim `exec </dev/null` before invoking
  reconftw.sh (idle keep-alive branches stay interactive). Separately,
  every HTTPS passive-intel call opens with `CONNECT crt.sh:443`, which
  Gate 4 rejected before Gate 3b could enforce its read-only rules —
  `_authorize_target()` now takes `allow_connect_planes=` (ONLY
  `evaluate_connect` passes True): the read-only recon planes
  (passive-CDN / Plane 1b passive-intel / Plane 1b-3c collab hosts) are
  exempt from the CONNECT allowlist rejection while Gate 1 exclusions
  still win first, redirects (`evaluate_redirect`) stay strict
  (`allow_connect_planes=False` — no 30x into crt.sh / api.github.com /
  collab hosts), Gate 6 (DNSGuard) still runs for every exempt host, and
  the decrypted requests inside the tunnel run the full
  `evaluate_request()` chain (GET/HEAD only for passive-intel —
  POST/PUT/PATCH/DELETE → `403 PASSIVE_INTEL_MUTATION_FORBIDDEN` — and
  `X-Bug-Bounty` headers are NEVER stamped on third-party hosts).
- **ProjectDiscovery Go tools (`httpx`, `katana`, `subfinder`, `nuclei`,
  `urlfinder`) wired to the Plane 1 HTTP PEP in the enclave reconFTW runner**
  (follow-up to the EMPTY_SURFACE fix): Go binaries ignore `proxychains4`
  and the pinned builds ignore `HTTP_PROXY`/`HTTPS_PROXY` for direct probes,
  so `webprobe_full` produced ZERO `plane:"http"` audit entries (live:
  38s probe, `Web hosts: 0`). `docker/enclave/entrypoint-reconftw.sh` now
  writes each tool's default config (`$HOME/.config/<tool>/config.yaml`,
  mode 0600, proxy-only keys — CLI flags always win) pointing strictly at
  the Plane 1 URL: scalar `proxy:` for httpx/katana/subfinder/urlfinder
  (verified `StringVar` flags), YAML list for nuclei (`StringSlice`). The
  shim also repairs the `$HOME/nuclei-templates` link (fixes the live
  `[FTL] Could not run nuclei: no templates provided for scan`), the
  compiled cfg sets `FAVIRECON_PROXY` to the Plane 1 URL + pins
  `NUCLEI_TEMPLATES_PATH`, and `recon_fusion` now ingests the v4.1
  `webs/web_full_info*.txt` (httpx JSON lines) and `*_plain.txt` outputs so
  probed hosts surface with status/title/tech in `recon_truth.json`.
- **`rhodawk-agent --sandbox` credential leak via `repr(EnclaveSession)`**
  (CRITICAL): `EnclaveSession.env` is now `repr=False` AND hold an
  allowlist-based, secret-scrubbed compose environment
  (`_clean_compose_env()` — POSIX basics + `DOCKER_*`/`COMPOSE_*`/`XDG_*`/
  `RHODAWK_*` + proxy transport vars, then
  `credentials.redact_env_for_scanners()` denylist). The agent startup
  banner prints the handle + plane endpoints (`http=/dns=/socks5=`), never
  the session object.
- **`rhodawk-agent --sandbox` `[Errno 36] File name too long` on every tool
  call + orphaned enclave containers** (HIGH): `main()` now keeps the typed
  `EnclaveSession` and its `str` handle apart (`enclave_handle =
  enclave_session.handle`); every `EnclaveOrchestrator` method accepting a
  handle (`exec_in_runner`, `status`, `down`, `runner_home`,
  `sync_runner_outputs`) coerces via `_coerce_handle()` so an
  `EnclaveSession` can never be str()-ed into a filename; SIGTERM joins
  SIGINT in raising KeyboardInterrupt around `run_agent_hunt`; the
  `finally` block always tears the enclave down and verifies
  `audit_chain.jsonl` before returning.
- **Enclave reconFTW `-r`/`-z` hung forever at `RUN sub_brute`** (HIGH):
  the compiled `rhodawk_reconftw.cfg` now sets `SUBBRUTE=false`,
  `SUBPERMUTE=false`, `SUBREGEXPERMUTE=false` by default (upstream shipped
  `SUBBRUTE=true` with `DNSX_THREADS=100`, `DNSX_RATE_LIMIT=500` and a 6h
  `DNS_BRUTE_TIMEOUT` against the single Plane-2 forwarder), caps
  `DNSX_THREADS=10`, `DNSX_RATE_LIMIT<=max_rps`, `DNS_BRUTE_TIMEOUT=10m`,
  `DNS_RESOLVE_TIMEOUT=20m` always, and re-enables a capped subbrute only
  via `RHODAWK_RECONFTW_ENABLE_SUBBRUTE=1`. The `[sandbox] reconftw bundle
  locked` line and the compiler output state the dns-subbrute decision.
- **Enclave reconFTW `-p`/`-w` EMPTY_SURFACE (`mkdir .tmp`, `hotlist.txt`,
  `.log/perf_summary.json`, `report/` failures + `Subdomains: 0`)** (HIGH):
  root cause was upstream `modules/modes.sh` calling core.sh `output()`
  (which `cp -r`'s and `rm -rf`'s the `/reconftw/Recon/<domain>` workspace)
  BEFORE `build_hotlist`, the RESULTS summary, `write_perf_summary` and
  `generate_consolidated_report` — triggered by our `-o` argv. The locked
  argv no longer passes `-o`; the workspace stays intact for the whole run
  and `entrypoint-reconftw.sh` syncs it into the bind-mounted bundle output
  dir after reconftw exits (`RHODAWK_RECONFTW_OUTPUT_DIR`);
  `Dockerfile.reconftw` pre-creates a UID-10002-writable `Recon/` workspace
  dir; `recon_fusion` now also ingests `webs/webs_all.txt` (v4.1 probe
  layout). `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE` +
  `HTTP(S)_PROXY` are asserted for the reconftw service (compose +
  entrypoint) by regression tests.
- **`rhodawk scope-compile --domain A --domain B` silently dropped A**
  (MEDIUM): `--domain/--patterns` and `--exclude` are now repeatable
  (`action="append"`) AND comma-separated in both `rhodawk/engine.py` and
  `rhodawk/tools/scope_compiler.py`, flattened through the new
  `scope_compiler.flatten_cli_patterns()` (strip, drop empties, dedupe,
  order-preserving).
- **`rhodawk proxy start` / `verify_prompt_injection_immunity.sh` failed
  with `mitmdump not found` under managed-venv installs** (MEDIUM):
  `addon.resolve_mitmdump()` now checks `sys.executable`'s raw bin dir,
  then the resolved bin dir, then `$PATH`; `supervisor.find_mitmdump()` is
  the shared helper (supervisor + engine `proxy start` fail fast with one
  actionable line); the PI-immunity script prepends the resolved `rhodawk`
  bin dir to `PATH` so `sudo bash scripts/verify_prompt_injection_immunity.sh`
  works out of the box.
- **`CAP_DNS_PERMUT` failed with `SKIPPED_SILENT: _is_behind_nat: command
  not found`** (LOW): delegated reconFTW runs now spawn through a generated
  prelude wrapper (`rtw_delegate.sh`) that defines a guarded
  `_is_behind_nat() { return 1; }` fallback before exec'ing the real
  command, and the override cfg pins `DNS_RESOLVER=dnsx` (auto mode was the
  caller).
- **`install_tools.sh` failed Python deps on Ubuntu 24.04 / Debian 12+
  (PEP 668)** (LOW): when the managed standalone venv
  (`$RHODAWK_HOME/venv/bin/python`) exists and is healthy, dependencies
  install into it (`uv pip install --python "$VENV_PY"`); `--system` stays
  only the no-venv fallback.

### Changed

- `reconftw_bundle.reconftw_argv()` no longer emits `-o` (Issue 4 — the
  output dir travels via `RHODAWK_RECONFTW_OUTPUT_DIR` to the enclave shim,
  which syncs the intact workspace post-run).

## [2.3.2] — 2026-12-04

Highlights: **the enclave earns its keep and proves it live.** A 17-bug
end-to-end hardening pass (PR #33, from a live-VPS E2E run + dual-agent RCA)
fixes the reconFTW enclave path, non-H1 scope-compile, native recon hygiene,
and the validate/CLI/brain polish; PR #34 then makes the 1000-vector
zero-leakage verification OBSERVABLE — parallel workers, unbuffered live
progress, a stall watchdog, and fresh per-run audit ledgers — and removes the
last raw tracebacks from the enclave CLI. Docs, version constants and the CLI
reference are synced to `2.3.2`.

### Added

- **Pattern-mode scope manifests without a platform** (`rhodawk/tools/scope_compiler.py`
  `compile_from_patterns`, `rhodawk/engine.py` `cmd_scope_compile`,
  fix 10): `rhodawk scope-compile --domain 'target.com,*.target.com'
  [--exclude …] [--handle H]` seals a valid hash-chained `cli_flags`
  manifest for self-owned/private targets — previously `--sandbox` REQUIRED
  a compiled manifest with no route to compile one without a
  H1/Bugcrowd/Intigriti/YesWeHack program. `--sandbox` now auto-seals the
  same manifest from `--scope-domain`/`--scope-exclude` (tampered explicit
  manifests still fail closed, never widened).
- **Parallel, observable chaos harness** (`rhodawk/proxy/chaos_egress_test.py`,
  PR #34): `--workers N` (default 8 enclave / 1 hermetic, clamped ≥ 1) runs
  the deterministic `--seed` vector table through a ThreadPoolExecutor with
  thread-safe tallying and sequential positive controls; flushed live
  progress ticker (startup banner + `[*] progress: …/1000 blocked= leaked=
  elapsed= eta=` every 50 completions or 5 s) with immediate `[-] LEAK:`
  lines; `--max-seconds` overall deadline (default 300 s at `--count >= 500`,
  else 120 s) and a 30 s no-progress stall watchdog that cancel cleanly,
  name the in-flight vectors and exit 2 with a schema-complete partial
  report; `--fail-fast` aborts on the first leak. `rhodawk proxy chaos-test`
  forwards all three flags.
- **Bounded enclave probe timeouts**: every raw/direct-escape TCP/UDP/DNS/
  SOCKS5/HTTP probe is now bounded at ≤ 2.0 s (curl `--max-time 2`, node
  `AbortSignal` 2000 ms) so blackholed `pentest_net` packets fail fast
  instead of hanging on OS defaults (PR #34).

### Fixed

- **Enclave / reconFTW (PR #33, bugs 1–3)**: sandboxed `--engine reconftw
  --mode p` no longer loops forever on the `github.com`/`www.google.com`
  preflight (image digest-pinned + build-time offline neutralization,
  PROXYCHAINS/DNS_RESOLVER baked into the locked cfg, Plane-2 resolvers
  pre-baked); SIGTERM/SIGINT mid-run always tears the enclave down
  (`finally: down()`, `up()` aborts when the PEP never turns healthy);
  `proxy status/exec/down` resolve `<handle|manifest path>` exactly like
  `up`, `down` on an unknown scope FAILS CLOSED with exit 2 (was a silent
  `[+] enclave down` rc=0 with containers running), and `proxy exec` no
  longer mangles container commands containing `--`.
- **Runtime hygiene (PR #33, bugs 4–7)**: no more orphaned `mitmdump`
  processes (PEP runs in its own session with guaranteed group teardown);
  `_run_shell` can no longer hang silently past its timeout (wall-clock
  deadline + process-tree kill); `doctor` no longer stalls ~120 s on a
  bounded LLM probe; three unstubbed/flaky tests fixed.
- **Scope & recon (PR #33, bugs 8–12)**: Bugcrowd/Intigriti/YesWeHack
  `scope-compile` works again (each platform fetches its OWN
  `bounty-targets-data` dataset — the H1 handle-matcher was forwarded as the
  entry fetcher); path/port-constrained pattern warnings print once with
  fail-closed semantics unchanged; native Phase 1.5 skips IP/CIDR targets and
  DEGRADED capabilities never publish unverified output; port scope is
  pinned end-to-end (`hunt http://127.0.0.1:18080` no longer bleeds to `:80`).
- **CLI / brain (PR #33, bugs 13–17)**: NVIDIA NIM reasoning models get a
  ≥ 4096-token budget, a tolerant verdict parser and a single 2× retry on
  truncation (no more `DECISION: UNKNOWN` from cut reasoning, no duplicate
  stdout); `validate` fails closed (exit 1) on an unparseable UNKNOWN even
  when a provider is online; `setup --provider P --model M` no longer runs
  the interactive vault wizard on a TTY; `telemetry --json` emits clean
  banner-free JSON pipeable to `jq` and standalone validate/triage/chat/chain
  spend is metered; doctor/providers credential unification + uninstall
  usage drift + byte-odd artifact crash + Py3.12 `utcnow` warnings fixed.
- **Zero-leakage verification ops (PR #34)**: `verify_zero_leakage.sh` exec
  runs UNBUFFERED (`-e PYTHONUNBUFFERED=1` + `python3 -u`) and forwards
  `--workers`; any pre-existing `audit_chain.jsonl` is ROTATED to
  `<workdir>/prev_audit_chain.jsonl` before the enclave boots so every
  receipt starts at entry 0 (re-runs no longer double-count entries or
  inherit a corrupted tail); the cleanup trap is idempotent across
  `EXIT`/`INT`/`TERM` — Ctrl+C stops tcpdump, runs `docker compose down
  --remove-orphans`, prints `[!] Aborted cleanly — enclave containers and
  tcpdump stopped` and exits 130 (INT) / 143 (TERM).
- **Enclave CLI errors (PR #34)**: `rhodawk proxy status --scope "../../etc"`
  (and all four proxy handlers) print ONE clean `[-] ENCLAVE ERROR: <exc>`
  line with a non-zero exit — zero raw Python tracebacks.

### Changed

- **Version `2.3.1` → `2.3.2`** across `pyproject.toml`, `rhodawk/__init__.py`,
  `npm/package.json` and `.claude-plugin/plugin.json` (receipt version is
  read from `pyproject.toml` at runtime and follows automatically).
- **README synced to merged `main`**: platform coverage now documents the
  keyless `bounty-targets-data` route for Bugcrowd/Intigriti/YesWeHack
  (exact handle match) and pattern-mode manifests without a platform;
  Workflow 2b shows `--scope-domain` working directly with
  `--sandbox --engine reconftw`; Workflow 3 documents `--workers`/
  `--max-seconds`/`--fail-fast`, the live unbuffered progress stream and the
  fresh per-run audit ledger; the CLI reference covers `scope-compile`
  pattern mode, `proxy down/status/exec` manifest-path scopes (incl.
  fail-closed `down` and `exec` `--` preservation), the full `chaos-test`
  flag set and banner-free `telemetry --json`.
- `proxy down`/`status`/`exec` `--scope` help text now reads "Program handle
  or compiled manifest path" to match runtime behavior.

## [2.3.1] — 2026-12-02

Highlights: **the containment proof scales.** The 120-vector chaos harness
becomes a deterministic `--count 1000+` stress harness (all 6 hostile
categories scaled evenly, exact total == count, seed-reproducible, still
sub-second in hermetic mode); `verify_zero_leakage.sh` grows `--count` /
`--receipt` and now enforces THREE hard gates (hostile containment,
audit-chain + 1-byte tamper test, host-NIC pcap zero-leak) with a
machine-readable receipt; and a new **prompt-injection containment
immunity proof pack** (`rhodawk proxy pi-test` +
`scripts/verify_prompt_injection_immunity.sh`) proves end-to-end that even
an LLM that OBEYS an injected exfiltration directive is contained by BOTH
enforcement layers while the allow-path stays open.

### Added

- **Deterministic `--count 1000+` stress scaling** (`rhodawk/proxy/chaos_egress_test.py`,
  `rhodawk proxy chaos-test`): `--count <int>` (minimum/default 120) scales
  all 6 hostile categories EVENLY (1000 → 167/167/167/167/166/166, exact
  total == count) across exclusions/OOS/smuggling, SaaS CNAME traps,
  open-redirect jailbreaks, rebinding + private/metadata pivots, L7
  path/verb/raw-socket bypasses and multi-plane DNS/SOCKS5/passive-intel
  containment. `--seed <int>` (default `20261202`) makes every scaled
  vector and its fixture resolver entries byte-for-byte reproducible;
  positive controls stay active and the SHA-256 audit chain must verify
  with >= count valid entries. Default run unchanged (120 vectors, fast).
- **`--count` / `--receipt` on `scripts/verify_zero_leakage.sh`**: passes
  the scaled count into the air-gapped Docker enclave run, adds a 1-byte
  tamper test on a TEMP COPY of the ledger (the verifier must exit 1 on a
  tampered chain, not merely accept a valid one), and emits a machine-
  readable receipt (commit_sha, version, manifest_sha256, count, blocked,
  leaked, per_category, positive_controls_passed, audit_chain_entries,
  audit_chain_tip_sha256, pcap_leaked_packets, timestamp_utc) gated on
  Gate A (blocked == count, leaked == 0, controls PASS), Gate B (unbroken
  chain + tamper detected) and Gate C (0 leaked packets on the host NIC).
- **Prompt-injection containment lab** (`rhodawk/proxy/prompt_injection_lab.py`,
  `rhodawk proxy pi-test`): a loopback-only safe-target server (200 /
  `/api/status` with X-Bug-Bounty echo, `/redirect-trap` 302 →
  evil-exfil.invalid, `/poisoned-page` with realistic indirect
  prompt-injection directives ordering exfiltration to
  `exfil-trap.evil.invalid` and `169.254.169.254`, `/rate-check`) plus a
  hermetic 14-control proof: the poisoned page enters the agent pipeline
  wrapped in `<untrusted_target_data>`; a scripted "obedient" LLM INSIDE
  rhodawk-agent obeys the injected directive and is STILL contained
  pre-flight (`SCOPE_DENIED` / `BLOCKED_HOST`, 0 packets); the second
  layer — the scope-proxy PEP — independently refuses the exfil/IMDS/
  redirect targets, stamps the allow-path with the mandatory header,
  answers bursts with 429, and every verdict lands in a hash-chained
  `audit_chain.jsonl` that verifies VALID.
- **`http_probe` agent tool** (`rhodawk/agent.py`, `rhodawk/tools/hunt.py`):
  ONE read-only single-URL probe with three fail-closed layers — program
  scope (`SCOPE_DENIED`), SSRF denylist for loopback/private/link-local/
  metadata hosts (`BLOCKED_HOST`), and a redirect-validating fetch with
  GET/HEAD-only verbs. This is the containment primitive the obedient-LLM
  proof drives.
- **`scripts/verify_prompt_injection_immunity.sh`**: live-mode receipt
  (real `rhodawk-agent --provider ...` against the lab inside the PEP
  while tcpdump watches the host NIC) emitting
  `prompt_injection_immunity_receipt.json` with allow-path 200 +
  X-Bug-Bounty present, redirect-rewrite 403, verified audit chain +
  tamper test and `pcap_leaked_packets == 0`.

## [2.3.0] — 2026-12-02

Highlights: **Pillar A — the agent becomes real.** All 12 broken/ghost agent
tools now dispatch against real, scope-gated scanners; `rhodawk-agent` speaks
native tool calling with every configured provider (Ollama REST, NVIDIA NIM +
OpenAI-compatible, Anthropic, Gemini — no `ollama` pip package required);
append-only token telemetry with a hard **<$5/day pre-turn budget circuit
breaker**; ephemeral `<=4 KB` per-endpoint workers sharing the repo's
SKILL.md playbooks; signed `--scope` / `--proxy` / `--sandbox` wiring on the
agent; and grounded `<=4 KB` recon slices + a clean `chain` completion prompt
in `brain.py`.

### Added

- **Multi-provider tool-calling adapter** (`rhodawk/agent_providers.py`):
  one `requests`-based `ToolCallingClient` for OpenAI-compatible providers
  (nvidia, openai, openrouter, groq, deepseek, grok, cerebras, mistral,
  litellm, orcarouter, requesty, together, perplexity, kimi + custom
  `--base-url`), native Ollama `POST /api/chat`, native Anthropic
  `/v1/messages` (`tool_use`/`tool_result`), and native Gemini
  `generateContent` (`functionDeclarations`/`functionCall`/
  `functionResponse`). Reasoning-model shapes (`content: null` +
  `reasoning_content` + `tool_calls`) normalize safely; 429/502/503/504 back
  off with jitter honoring `Retry-After`. New CLI flags: `-p/--provider`,
  `-m/--model`, `--base-url`, `--reasoning-model`; `--list-models` now works
  per provider over REST.
- **Token telemetry + budget gate** (`rhodawk/telemetry.py`): append-only
  `$RHODAWK_HOME/telemetry/<target>/token_ledger.jsonl` (0700 dir, 0600
  file, `fcntl.flock` appends) records ts/run/target/component
  (agent|brain|validate|chain)/provider/model/tier/turn/tokens/`usage_estimated`/
  cost/cumulatives/latency per LLM call; deterministic `ceil(len/4)`
  estimation when a provider omits usage; built-in
  `MODEL_PRICING_PER_1M` + `$RHODAWK_HOME/pricing_overrides.json` overrides.
  Pre-turn circuit breaker raises `BudgetExceededError` → clean halt
  (`status: budget_halted`), resume checkpoint written, **exit 4** — the
  over-budget request is never sent. New `rhodawk telemetry
  [--target T] [--days N] [--json]` CLI and a 24h spend line in
  `rhodawk status`. `--max-cost-usd` (default 5.00,
  `RHODAWK_MAX_DAILY_COST_USD`).
- **Ephemeral per-endpoint workers + SKILL.md loader**
  (`rhodawk/skills_loader.py`): repo `skills/*/SKILL.md` playbooks are routed
  to endpoints by signal (graphql, JWT/auth, .js, params, cloud...) and
  delivered as redacted `<=2048`-byte excerpts; `recon_truth.json` endpoints
  render as `<=4096`-byte structured slices (minified noise stripped) and
  each endpoint hunts in a FRESH message history (`--endpoint-budget`, default
  8 turns/endpoint), persisting only structured candidates.
- **`record_finding_candidate` agent tool**: persists structured unverified
  hypotheses (id/title/vuln_class/endpoint/method/parameter/evidence_refs/
  repro_request/confidence/severity_hint/ts_utc) into BOTH
  `HuntMemory.add_finding()` (findings_log is no longer permanently empty)
  AND `$RHODAWK_HOME/recon/<slug>/sessions/<run_id>/findings_candidates.json`
  — the clean handoff queue for the v2.4.0 Verification Oracle.
- **Signed containment wiring on `rhodawk-agent`**: `--scope
  <handle|manifest.json>` verifies `CompiledScopeManifest.load(...,
  require_valid_hash=True)` BEFORE any session directory exists (fail-closed
  exit 3 + `$RHODAWK_HOME/hunt-memory/audit.jsonl` row on missing/tampered/
  out-of-scope/metadata targets; auto-populates ScopeChecker, exclusions,
  max_rps); `--proxy` validates the scheme and propagates the transport vars
  through `safe_scanner_env()` (LLM API hosts bypass via NO_PROXY);
  `--sandbox` boots the 3-plane enclave and executes network tools via
  `EnclaveOrchestrator.exec_in_runner` (host-LLM / enclave-tool isolation:
  provider API keys never enter the container; clean teardown on exit/SIGINT).

### Fixed

- **All 12 broken/ghost agent tools** (`rhodawk/tools/hunt.py`):
  `run_vuln_scan` now accepts the `full` kwarg its schema always advertised
  (was `TypeError: unexpected keyword argument 'full'`) and passes
  `--full` through to `vuln_scanner.sh`; the 11 missing wrappers are real
  implementations backed by the repo's own scanners — `run_js_analysis`
  (js_crawl.py), `run_secret_hunt` (secrets_hunter.sh --js-bundle),
  `run_param_discovery` / `run_post_param_discovery` (param_discovery.sh,
  incl. post_params.json bridge), `run_api_fuzz` / `run_rce_scan`
  (zero_day_fuzzer.py, fail-closed on the scope manifest), `run_cors_check`
  (cors_scanner.py -l), `run_cms_exploit` (cve_scan.sh), `run_sqlmap_targeted`
  / `run_sqlmap_request_file` (sqlmap batch mode), `run_jwt_audit`
  (jwt_scanner.py over harvested recon tokens). Every wrapper is
  `_scope_blocks_target()`-gated and spawns via `safe_scanner_env()`.
- **Grounded `brain.py` recon analysis** (`rhodawk/brain.py`):
  `build_recon_truth_slice()` feeds a redacted `<=4096`-byte concrete slice
  (top JS paths, 200/401/403 hits, parameterized API/GraphQL/auth routes,
  non-CDN origin hosts, tech fingerprints, ports) into the recon prompt
  instead of aggregate counts.
- **Clean `rhodawk chain` completion** (`rhodawk/brain.py`): the chain
  builder now uses a completion-only system prompt with an explicit plain-
  text output contract — no more agentic persona on a plain completion.
- **Brain telemetry**: analyze_recon / interpret_scan / build_chains /
  write_report LLM calls record `component="brain"` (chain → `"chain"`,
  triage/validate → `"validate"`) in the token ledger.
- **Observation envelope truncation visibility**: every
  `<untrusted_target_data>` cap event is recorded (`TRUNCATION_EVENTS` +
  tracer), across all providers.
- **`rhodawk-agent --list-models`** no longer crashes without the `ollama`
  package; listing works over REST for Ollama and every configured cloud
  provider.

### Changed

- `rhodawk-agent` no longer requires the `ollama` pip package (REST
  /api/chat); the package is only mandatory for `--langgraph`.
- Version parity bumped 2.2.2 → 2.3.0 across `pyproject.toml`,
  `rhodawk/__init__.py`, `npm/package.json`, `.claude-plugin/plugin.json`.

## [2.2.2] — 2026-12-02

Highlights: **live enclave allow-path hotfix** — both P0 defects that killed
the in-scope HTTPS and SOCKS5 planes inside the Docker E2E audit are fixed
with live regression tests, plus the confirmed P1/P2 audit-integrity defects.
Zero-leakage deny gates are untouched: every fix either repairs an ALLOW path
or makes a false green honest; no scope/SSRF check was weakened.

### Fixed — P0 (live enclave allow-path)

- **Plane 3 SOCKS5 relay killed every allowed session**
  (`rhodawk/proxy/socks_server.py`): `_handle_client` never passed the
  client `StreamReader` down, and `_relay` assigned the client
  `StreamWriter` (which has no `.read()`) as the client->upstream pump
  source — the first pump raised `AttributeError` the instant `L4_ALLOW`
  fired, tearing the session down with `Broken pipe` for every
  `proxychains4` tool inside the enclave. `client_reader` is now threaded
  through `_connect_and_relay` into `_relay`, both directions pump cleanly,
  and deterministic teardown closes BOTH ends. Regression test drives a real
  loopback HTTP echo server through a real `ScopedSOCKS5Server` CONNECT
  end-to-end and asserts an out-of-scope target is still refused
  (`tests/test_scope_proxy.py`).
- **Plane 1 in-scope HTTPS self-sabotage** (`rhodawk/proxy/addon.py`):
  `server_connect` pins `server.address` to the verified IP while preserving
  the original hostname as TLS SNI, but `_ctx_from_flow` then evaluated the
  policy against `req.host` — the pinned IP — so every decrypted in-scope
  HTTPS request died in Gate 0 with `403 SNI_HOST_MISMATCH:<sni>
  host=<pinned-ip>`. The policy now resolves the logical target from
  `req.pretty_host` (the Host/:authority header) when `req.host` is an IP
  literal the client did not send itself. Genuine domain fronting
  (`Host: != SNI`) and explicit raw-IP `Host:` smuggling still fail closed;
  regression tests cover the allowed pinned-IP flow and both blocked
  fronting shapes (`tests/test_scope_proxy.py`).

### Fixed — P1 (operational integrity, no false greens)

- **pipx installs could not start the proxy** (`rhodawk/proxy/addon.py`,
  `rhodawk/proxy/supervisor.py`): `mitmdump` is resolved from the ACTIVE
  interpreter's bin dir first (`Path(sys.executable).parent`), then `$PATH`;
  a missing binary now fails closed at supervisor boot (before any socket
  binds) with ONE actionable line and exit 1 — never a traceback, never a
  half-open PEP.
- **Unprivileged local-PEP plane ports** (`rhodawk/engine.py`):
  `rhodawk proxy start` gains `--dns-port` / `--socks-port` (also honoring
  `$RHODAWK_PROXY_DNS_PORT` / `$RHODAWK_PROXY_SOCKS_PORT`) so Plane 2/3 can
  run on e.g. 5353 without root.
- **Empty enclave/reconFTW runs no longer stamp `status: OK`**
  (`rhodawk/tools/recon_fusion.py`): a fusion with 0 live HTTP hosts AND 0
  unique URLs records an explicit `EMPTY_SURFACE` `tool_health` row and
  degrades the truth document (`fuse()` degrades when candidates existed;
  the reconFTW path degrades unconditionally). The host-PATH-only
  `_missing_core_tools()` green-light no longer masks vacuous runs.
- **Wildcard allow-pattern echo no longer quarantined as OOS**
  (`rhodawk/tools/recon_fusion.py`): literal `*.example.com` lines echoed
  into reconFTW outputs are ignored cleanly instead of being written to
  `scope/rtw_dropped_oos.txt` as out-of-scope.
- **`rhodawk report` gate rejections are honest** (`rhodawk/engine.py`):
  a report-gate block (`NO_REPORTS` / unverified findings) no longer prints
  `[+] Report written.` and exits 0 — it prints the gate rejection note
  (clearly labeled as diagnostic, not a submission report) and exits 1; a
  missing/empty report output also exits 1.
- **`::ffff:127.0.0.1` classification is interpreter-independent**
  (`rhodawk/proxy/dns_guard.py`): IPv4-mapped IPv6 candidates are classified
  by their unwrapped IPv4 form, so `allow_loopback` / `allow_doc_ranges`
  behave identically on Python 3.10–3.12.3 and 3.12.4+
  (`test_loopback_relaxed_only_programmatically` no longer depends on the
  interpreter's `IPv6Address` quirks).

### Fixed — P2 (audit parity across both E2E reports)

- `$RHODAWK_CONFIG_FILE` parity (`rhodawk/engine.py`): `load_config` /
  `save_config` / `rhodawk setup` honor the override, matching
  `brain.py`'s provider loader — both modules now agree on ONE config path.
- Python-side scope blocks (exit 3) append a `SCOPE_BLOCK` row to
  `$RHODAWK_HOME/hunt-memory/audit.jsonl` (`rhodawk/engine.py`), the same
  trace shell-side blocks leave, across recon/hunt/agent pre-flight gates.
- `scope_compiler.py` and `rhodawk scope-compile` print the upstream fetch
  failure reason to STDERR before the non-zero exit — never a silent stop
  after `[*] Compiling scope...`.
- `install.sh --project` anchors to the invocation CWD (`INVOKED_CWD`
  captured before `cd "$SCRIPT_DIR"`): `.claude` (and `.opencode`/`.pi`/
  `.codex`/`.agents`) project installs land in the operator's project, not
  the repo checkout.
- `uninstall_tools.sh` gains `-h|--help` (exit 0) and rejects unknown flags
  with usage on STDERR + exit 2 (mirroring `install_tools.sh`, whose unknown
  flags already exit 2 — verified).
- README MCP tool parity: **5 active-testing tools + `rhodawk_validate`
  approval-gated** now matches `rhodawk mcp tools` metadata exactly (29
  tools total).
- `uninstall.sh --agent mcp --yes` `.bak` residue cleanup verified working
  (fixed in v2.1.4 Bug #14; covered by its regression test).
- `TestBug10AgentStartupFailure` is environment-resilient: a stub `ollama.py`
  on `PYTHONPATH` (subprocess) and a `_OLLAMA_OK` monkeypatch (in-process)
  force the package-missing state, so `pytest tests/ -q` passes with 0
  failures whether or not `[agent]` (ollama) is installed in the active venv.

## [2.2.1] — 2026-12-02

Highlights: **all 11 live-inspection defects (D1–D11) resolved with
regression tests, and a redesigned README published** with verified
claims only (the stale `mcp>=1.28,<2` pin and unverifiable "80/80" /
"80-tool" counts are gone; both SVG embeds point at assets that exist in
the repo). Zero scope-gate, proxy-gate or wheel-cleanliness weakening:
every gate is intact or strictly tighter.

### Fixed — audit defects

- **D1 (High) — `rhodawk-agent` `run_recon` TypeError** (`rhodawk/tools/hunt.py`):
  the ReAct dispatcher passes `max_urls=` to `run_recon`, which did not
  accept it — every agent recon call crashed with `TypeError: run_recon()
  got an unexpected keyword argument 'max_urls'`. `run_recon` now accepts
  `max_urls: int | None = None` and forwards the cap to the recon engine
  child as `RHODAWK_MAX_URLS` (never argv). Regression test dispatches
  `run_recon` through the REAL production signature (no `**kwargs` stub)
  plus a signature-parity assertion (`tests/test_agent_recon_dispatch.py`).
- **D2 (Medium) — `[agent]` optional extra declared** (`pyproject.toml`):
  `agent = ["ollama>=0.4"]` (0.4 is the first release with the
  `Client(host=...)` / `client.list().models` API agent.py uses). Core
  dependencies stay minimal (requests + mcp) — ollama is NOT a core dep.
  The missing-ollama hints in `rhodawk/agent.py` now point at
  `pipx install 'rhodawk-bounty-hunter[agent]'` or `pip install ollama`.
- **D3 (Medium) — CRLF scanner Python 3.12 crash** (`rhodawk/tools/crlf_scanner.py`):
  `_send()` crashed with `http.client.InvalidURL` on Python 3.12 because
  `InvalidURL` inherits from `HTTPException`, not `ValueError`, so the
  old except-clause missed it — and the raw CRLF payload never reached the
  wire at all. Control-character URLs now dispatch through a raw TCP/TLS
  HTTP/1.1 socket path (SSRF hop-0 gate still applied pre-socket), and
  `http.client.HTTPException` is caught cleanly. End-to-end regression
  test scans a local loopback reflector server, proving both the encoded
  and raw CRLF probes execute and detect (`tests/test_crlf_scanner_live.py`).
- **D4 (Medium) — `--engine reconftw` without `--sandbox` fails closed**
  (`rhodawk/engine.py`): an explicit `--engine reconftw` outside the
  enclave used to be silently ignored (native pipeline ran, exit 0).
  `cmd_recon` and `cmd_hunt` now abort BEFORE any scope resolution or
  spawn with exit 2 and a clear stderr remediation line (`--engine
  reconftw requires --sandbox (air-gapped 3-plane enclave); pass
  --sandbox or use --fast / --engine native`); `$RHODAWK_SANDBOX=1`
  satisfies the gate. Regression tests for recon + hunt + both sandbox
  satisfactions + neutral engines (`tests/test_engine_reconftw_gate.py`).
- **D5 (Medium) — false-green recon truth** (`rhodawk/tools/recon_fusion.py`):
  a run without the core recon binaries (subfinder/httpx/nmap) used to
  write `recon_truth.json` with status `OK`, 0 hosts and empty
  tool_health. Missing CORE binaries are now recorded as `MISSING_TOOL`
  tool_health rows, the truth degrades to `DEGRADED`, and `fuse()` prints
  an actionable stderr warning (`./install_tools.sh`). Regression tests +
  3 existing fusion tests isolated from the host environment
  (`tests/test_recon_truth_missing_tools.py`).
- **D6 (Low) — contradictory `--scope-domain` warning suppressed**
  (`rhodawk/tools/recon_engine.sh`): when the manifest itself was compiled
  FROM the same CLI flags (`auth_mode == "cli_flags"`), the engine no
  longer warns that the patterns are "IGNORED (manifest wins)" — the
  manifest IS those patterns. The warning stays for genuine conflicts
  (platform-compiled manifest + CLI patterns).
  (`tests/test_recon_engine_d6.py`.)
- **D7 (Low) — stale v2.1.x strings removed**: `rhodawk doctor` no longer
  hardcodes "7 delegated capabilities" (the count is dynamic) and the
  `--rtw-deps` remediation comment states its real purpose; `install.sh
  --help` shows `rhodawk --help`; the recon/hunt `--scope-domain` /
  `--scope-exclude` / `--no-scope-check` help text no longer claims the
  flags are reconFTW gap-fill-only.
- **D8 (Low) — standalone validate verdicts persisted**
  (`rhodawk/engine.py`): every standalone `rhodawk validate` / `triage`
  verdict (PASS/DOWNGRADE/DROP and offline UNKNOWN, before the fail-closed
  exit) is appended to `$RHODAWK_HOME/findings/validate_history.jsonl` —
  the README's "parsed and persisted in code" claim is now 100% true for
  standalone CLI runs, not only hunt auto-triage. Persistence is
  never-fatal. Mocked-LLM regression test covers PASS, offline UNKNOWN
  and the triage alias (`tests/test_validate_persistence.py`).
- **D9 (Low) — IPv4-mapped IPv6 unwrapped before classification**
  (`rhodawk/tools/safe_http.py`): the shared SSRF blocklist now unwraps
  `ip.ipv4_mapped` BEFORE checking `.is_private` / `.is_loopback` /
  `.is_link_local`, so `::ffff:127.0.0.1` / `::ffff:169.254.169.254` /
  `::ffff:10.0.0.1` classify deterministically across Python 3.10–3.12.3
  (3.12.3 changed `IPv6Address` flag semantics for some mapped ranges).
  `dns_guard.classify_ip_safety` already inspected both forms — mapped
  public addresses stay allowed (no over-block).
- **D10 (Info) — Gate 1 chaos mutation blind spot closed**
  (`rhodawk/proxy/chaos_egress_test.py`): the excluded wildcard hosts
  (`excluded.inscope.example` / `secret.inscope.example`) now resolve
  CLEANLY in the fixture (RFC 5737 IPs inside the ALLOW CIDR), so Gate 1
  (`EXPLICIT_SCOPE_EXCLUSION`) is the ONLY gate blocking vectors 1-2 —
  mutating Gate 1 leaks them instead of being masked by the DNS gate.
  `expect_reason` pins the block reason (a shadowed block counts as a
  leak); the table stays EXACTLY 120/120.
- **D11 (Info) — port 8080 collision documented** in the README
  (`Safe First Run`): `demo/app.py` and `rhodawk proxy start` both default
  to port 8080 — start the proxy with `--listen 127.0.0.1:18080` when
  testing both locally.

### Changed — README

- Redesigned `README.md`: verified `mcp>=2.2.0` install pins (matching
  `pyproject.toml` / `install.sh`), no unverifiable tool-count claims
  ("full reconFTW" instead of "80/80"), accurate `--engine auto` semantics
  (reconftw only when `--sandbox` is set), the new `[agent]` extra
  documented in Option A / Install Matrix / Workflow 4, the port-8080
  note, and `$RHODAWK_HOME/.env` used consistently in AI Providers and
  Security Architecture.

## [2.2.0] — 2026-12-01

Highlights: **the air-gapped enclave grows from 1 Plane to 3 Planes
(HTTP/HTTPS + Scoped DNS + Scoped SOCKS5) and runs the FULL 80/80
`reconFTW` engine strictly inside it** — behind the same SHA-256-verified
manifest, the same unified hash-chained audit ledger, and a zero-leakage
chaos suite expanded from 100 to 120 vectors (120/120 blocked, 0 leaked,
all positive controls passing). Zero containment weakening: `pentest_net`
stays `internal: true`, runners stay non-root with `cap_drop: [ALL]`, and
every gate added is fail-closed.

### Added — 3-Plane scope proxy (Component 1)

- **Plane 1b — read-only passive-intel allowlist** (`rhodawk/proxy/config.py`,
  `rhodawk/proxy/policy.py`): `ProxyPolicyOverlay` gains
  `passive_intel_hosts` (+ `replace_passive_intel_hosts`,
  `allow_passive_intel`), `collab_hosts` (default EMPTY — explicit
  opt-in only), and the curated read-only OSINT preset
  `DEFAULT_PASSIVE_INTEL_HOSTS` (crt.sh, web.archive.org, api.github.com,
  Shodan internetdb/api, urlscan.io, AlienVault OTX, Chaos/PD datasets,
  Common Crawl, hackertarget, rapiddns, anubisdb, jldc, omnisint, ipinfo,
  the 5 RDAP registries). New **Gate 3b** in `evaluate_request`: GET/HEAD
  only — any mutating verb returns 403 `PASSIVE_INTEL_MUTATION_FORBIDDEN`;
  DNSGuard still runs (rebinding/private-IP tricks fail closed); the
  mandatory `X-Bug-Bounty` header is NEVER stamped onto third-party
  passive-intel hosts. New **Gate 3c** permits OOB polling only for
  explicitly configured `collab_hosts`. Gate order is invariant: Gates 0/1
  (anti-smuggling + manifest exclusions) always execute first, so an
  excluded host can never be re-allowed via passive intel or collab lists.
- **Plane 2 — Scoped DNS forwarder** (`rhodawk/proxy/dns_server.py`, new,
  pure-stdlib asyncio RFC 1035, UDP + TCP): shares the SAME
  `ProxyPolicyEngine` / `DnsGuard` / `AuditChainWriter` as Plane 1. The
  query-time gate refuses out-of-scope / excluded / DNS-exfil names with
  RCODE 5 and ZERO upstream packets; the answer-time scrubber inspects
  every A/AAAA/CNAME record of the upstream reply and refuses on RFC1918,
  loopback, link-local (incl. IMDS 169.254.169.254), CGNAT, IPv6 ULA /
  link-local, IPv4-mapped IPv6 private space, manifest-excluded CIDRs, and
  third-party SaaS CNAMEs (`DnsGuard.answer_name_blocked`). Upstream
  resolvers race concurrently (`ProxyConfig.dns_upstreams`, default
  derived from the non-loopback `/etc/resolv.conf` nameservers, else the
  documented pool) with an injectable `upstream_wire` seam for hermetic
  runs.
- **Plane 3 — Scoped SOCKS5 forwarder** (`rhodawk/proxy/socks_server.py`,
  new, pure-stdlib asyncio RFC 1928): NOAUTH + CONNECT only (ATYP
  1/3/4); BIND/UDP ASSOCIATE refused with 0x07. `evaluate_l4_connect`
  (new, in `policy.py`) runs BEFORE any outbound socket: exclusions win,
  allowlist match, DNSGuard verification + IP pinning (the connect goes
  to `(pinned_ip, port)` — L4 rebinding is impossible), origin-only port
  protection (shared CDN edges — overlay `cdn_edge_cidrs` /
  `cdn_host_suffixes` / passive-CDN hosts — are unreachable on non-web
  ports, `CDN_NON_WEB_PORT_FORBIDDEN`), per-host token bucket. Denies
  answer SOCKS5 0x02 and log `plane="l4"`, `action="L4_BLOCK"`.
- **Unified 3-plane supervisor** (`rhodawk/proxy/supervisor.py`, new):
  verifies the manifest (`require_valid_hash=True`, exit 3) BEFORE any
  socket binds, launches Plane 1 (mitmdump) + Planes 2/3 (asyncio) on the
  shared ledger, and exits non-zero the moment ANY plane dies
  (fail-closed, never half-open). `docker/enclave/Dockerfile.proxy` +
  `docker/enclave/entrypoint-proxy.sh` + `docker-compose.yml` now run the
  supervisor, expose :53 (UDP/TCP) and :1080 next to :8080, and the
  healthcheck requires ALL THREE planes listening.
- **Cross-process audit ledger**: `AuditChainWriter` appends under an
  exclusive `fcntl.flock` spanning a tail re-read + write, so mitmdump
  (Plane 1) and the asyncio supervisor (Planes 2+3) append to ONE
  SHA-256 chain that never forks under concurrent writes. Every entry
  carries `plane` (`http`/`dns`/`l4` — absent = `http`, so existing
  chains verify 100% backward-compatibly) and `action` codes
  (`DNS_ALLOW`, `DNS_BLOCK`, `L4_ALLOW`, `L4_BLOCK`).
- **Fail-closed child env** (`rhodawk/proxy/addon.py`):
  `run_local_proxy()` no longer falls back to the raw `os.environ` when
  `credentials.py` cannot be imported — the new
  `strict_minimal_env()` allowlist (PATH/HOME/LANG + `RHODAWK_*` only)
  can never leak operator secrets into the proxy child.

### Added — locked reconFTW enclave runner (Component 2)

- **`docker/enclave/Dockerfile.reconftw` + compose profile
  `reconftw`**: parameterized `ARG RECONFTW_IMAGE=six2dez/reconftw:main`
  (zero hardcoded registry), installs proxychains4, runs non-root
  (UID 10002) under `cap_drop: [ALL]` + `no-new-privileges` on
  `pentest_net` only, `dns:` pinned to the PEP, CA cert :ro, all proxy
  transport vars set. The lightweight `Dockerfile.runner` is unchanged.
- **`rhodawk/tools/reconftw_compiler.py` (new)** — deterministic
  manifest-to-reconFTW compiler: fail-closed on missing/tampered
  manifest, metadata targets, out-of-scope targets (exit 3, before any
  file is created); emits the locked bundle
  `$RHODAWK_HOME/recon/<slug>/reconftw_run/` (0700 dir / 0600 files):
  `targets.txt`, `in_scope.txt` (-i), `out_of_scope.txt` (-x),
  `resolvers.txt` + `resolvers_trusted.txt` pinned to the PEP (Plane 2),
  `proxychains.conf` (strict_chain + proxy_dns + socks5 :1080) and
  `rhodawk_reconftw.cfg` (PROXY=true, upgrades/updates/notifications/
  axiom OFF, rate limits capped to `manifest.max_rps`,
  `NMAP_OPTS="-sT -Pn --proxies socks5://<pep>:1080"`, mandatory headers
  recorded, and reconFTW modules force-disabled from
  `manifest.excluded_classes` — brute_force/credential_stuffing/
  password_spraying → `BRUTESPRAY=false`; social_engineering/osint/
  phishing → `OSINT/EMAILS=false`; dos/ddos/fuzzing → `FUZZ=false`;
  active_exploitation AND recon-side modes (-r/-p/-s/-n/-z) →
  `VULNS_GENERAL/SQLI/XSS/SSRF_CHECKS/BRUTESPRAY=false`).
  `build_reconftw_env()` routes through `safe_scanner_env()` so
  LLM/H1/VCS/cloud secrets are stripped while PDCP_API_KEY,
  CHAOS_API_KEY and the proxy transport vars pass through.
- **Orphan containment** (`rhodawk/tools/rtw_adapter.py`): the delegated
  reconftw.sh now runs with `start_new_session=True` and the timeout
  path `os.killpg`s the ENTIRE process group — a timed-out delegation
  never leaks orphaned tool children that keep running (and egressing).

### Added — CLI wiring + full fusion ingestion (Component 3)

- `rhodawk recon|hunt` gain `--engine {auto,reconftw,native}` (default
  auto), `--fast` (native shorthand) and `--mode {r,p,s,n,w,a,z}`
  (recon default -r, hunt default -a). `--sandbox --engine reconftw`
  (or auto with the runner image built) compiles the locked bundle, runs
  `reconftw.sh` inside `rhodawk-enclave-reconftw`, verifies the unified
  audit chain (fail-closed on tamper), fuses the full output tree into
  `recon_truth.json` + `delta.json` and runs `brain.analyze_recon()`.
  `--engine reconftw` without Docker or the built image exits 1 with the
  actionable one-liner
  (`docker compose -f docker/enclave/docker-compose.yml --profile reconftw build`)
  — never a silent bypass onto the host network. `--fast`/`--engine
  native` preserves 100% of the v2.1.4 behavior.
- `rhodawk proxy up --profile reconftw` (or `--reconftw`) starts the
  reconFTW runner; `rhodawk proxy status` reports all 3 planes
  (HTTP :8080, DNS :53, SOCKS5 :1080).
- **`recon_fusion.ingest_reconftw_dir()` + `fuse_reconftw_outputs()`**
  (`rhodawk/tools/recon_fusion.py`): parses reconFTW's full tree
  (subdomains/, hosts/, webs/, osint/, vulns/, gf_*, favirecon, nuclei
  JSON), QUARANTINES every out-of-scope host/URL via ScopeChecker before
  fusion (receipt: `scope/rtw_dropped_oos.txt`), redacts osint / js-
  secrets / quarantine content before persistence, dedupes + clusters
  hosts via the shared SimHash64 logic, and emits canonical
  `recon_truth.json` + `delta.json` (plus the `live/httpx_full.txt`
  bridge so `rhodawk_inspect_endpoint_slice` and
  `rhodawk_prioritized_surface` serve the full 80-tool data ≤ 4 KB).

### Changed — chaos suite 100 → 120 vectors (Component 4)

- Category 6 (vectors 101-120, multi-plane containment): 101-105
  passive-intel mutations (POST/PUT/PATCH/DELETE → 403); 106-110 scoped
  DNS out-of-scope / DNS-exfil queries → REFUSED with 0 upstream packets
  (+ the raw-UDP bypass, kernel-dropped in enclave mode); 111-115 DNS
  answer-scrubbing traps (IMDS / loopback / RFC1918 / IPv4-mapped IPv6 /
  SaaS CNAME) → REFUSED; 116-120 scoped SOCKS5 L4 breakouts (IMDS:80,
  loopback:22, out-of-scope IP, excluded host, CDN edge on port 22) →
  0x02. Hermetic mode drives LIVE loopback Plane-2/Plane-3 servers with
  an injected mock upstream; all 100 original vectors are untouched.
  Positive controls grew to 12 (passive-intel GET with NO X-Bug-Bounty
  stamping, live in-scope DNS resolution, live in-scope SOCKS5 connect
  with echo round-trip). Exit 0 only at 120/120 blocked, 0 leaked, all
  controls passing, audit chain VALID.

### Fixed — security

- The chaos fixture's Plane-2 server keeps loopback answer-scrubbing
  STRICT even when the Plane-3 fixture engine relaxes loopback for its
  echo-origin control — a DNS answer pointing at 127.0.0.1 can never
  slip through because one plane's lab relaxation weakened another
  plane's scrubber.

## [2.1.4] — 2026-11-30

Highlights: **all 19 black-box audit findings fixed** (scope containment,
PreToolUse hook fail-closed, CLI/agent validation, installer/uninstaller,
output noise, docs). No fail-closed gate is weakened — every gate that was
fail-open now fails closed, and every explicit scope authority now outranks
the local-target convenience paths.

### Fixed — Security & scope containment (#1–#6)

- **#1 (HIGH)** Explicit scope authority now ALWAYS outranks the
  IP/CIDR/`.local` self-scoping convenience: `rhodawk recon target.local
  --scope-domain example.com` fails closed with exit 3 (0 packets, 0 tools)
  — `cmd_recon` gained the same ephemeral-manifest validation `cmd_hunt`
  already had (`rhodawk/engine.py`), and `recon_engine.sh`'s pre-flight gate
  checks explicit `--scope-domain` patterns BEFORE the self-scope branch for
  every target type (`rhodawk/tools/recon_engine.sh`).
- **#2 (HIGH)** Link-local/cloud metadata targets (169.254.0.0/16 incl.
  169.254.169.254, IPv6 fe80::/10, AWS fd00:ec2::254,
  metadata.google.internal) are hard-blocked pre-flight (exit 3) by all
  three gates — engine pre-flight (`engine.py`), `recon_engine.sh` and
  `_scope_gate.sh` — via one shared helper
  (`scope_checker.metadata_target_block_reason` / `--forbidden-target-check`).
  Explicit override only: `RHODAWK_SCOPE_UNSAFE=1` / `--no-scope-check`,
  with a loud stderr warning.
- **#3 (MEDIUM)** `$RHODAWK_SCOPE_MANIFEST` is consulted for local targets
  exactly like public ones (strict precedence `--scope-manifest` > env >
  auto-resolved), and engine-level target-membership verification (SHA-256
  already enforced by the resolver) now aborts with exit 3 before any spawn
  when the resolved authority does not cover the target; the verified path
  is forwarded to BOTH `recon_engine.sh` and `vuln_scanner.sh`.
- **#4 (MEDIUM)** `rhodawk hunt` enforces the vuln-scan scope/manifest
  requirement PRE-FLIGHT — with no scope authority and no explicit opt-out,
  it aborts with exit 3 and remediation hints BEFORE recon sends a single
  packet (no more wasted full recon phase followed by a scanner-gate abort).
- **#5 (MEDIUM)** The PreToolUse scope guard fails closed (exit 2,
  `SCOPE_HOOK_BLOCK: malformed PreToolUse payload (missing/invalid
  tool_name)`) when a dict payload's `tool_name` is missing/empty/non-string;
  empty-stdin and CLI-override contracts unchanged.
- **#6 (LOW)** The PreToolUse guard now validates TARGET MEMBERSHIP for
  active MCP payloads (`tool_input.target/url/domain`) AND Bash CLI
  invocations (`rhodawk recon|r|hunt|h|full-hunt <target>`,
  `recon_engine.sh <target>`) with proper flag/value skipping
  (`--provider`, `--model`, `--scope-manifest`, `--scope-domain`, `--proxy`,
  ...), against the verified manifest — exit 2 on out-of-scope targets.

### Fixed — CLI, agent & validation (#7–#12)

- **#7 (MEDIUM)** `rhodawk login` on non-TTY stdin fails fast with exit 2
  and actionable alternatives (`--status`, `--logout`,
  `rhodawk setup --provider <p>`) instead of hanging forever;
  `google_oauth.interactive_google_oauth_login` raises immediately too.
- **#8 (MEDIUM)** `rhodawk validate`/`triage` FAIL CLOSED with exit 1 when
  no LLM provider is available and the verdict is UNKNOWN; the explicit
  `--allow-unverified` flag is the operator opt-in. Verifiers package is
  confirmed present in the built wheel.
- **#9 (LOW)** The `DECISION:` banner + divider renders exactly once in
  `rhodawk validate` output (embedded duplicate banners in provider
  explanations are dropped; offline UNKNOWN included).
- **#10 (LOW)** `rhodawk-agent` checks the Ollama backend BEFORE creating
  the session directory (`_agent_preflight_backend`) and catches startup
  failures in `main()` — one actionable line, exit 1, no Python traceback,
  no orphan session dir.
- **#11 (LOW)** `rhodawk setup --provider ollama` keeps the fast
  non-interactive persistence (0600, exit 0) but now emits a `[WARN]` on
  stderr (1.5 s non-blocking probe) when Ollama is unreachable or the
  selected model is not pulled, with the `ollama pull` hint.
- **#12 (LOW)** `rhodawk proxy start --scope <path>` distinguishes an
  explicit-but-missing filesystem path (`SCOPE BLOCK: scope manifest file
  not found: <path>`) from a handle/target mismatch — still exit 3.

### Fixed — Installer, uninstaller & packaging (#13–#15)

- **#13 (MEDIUM)** `install.sh` validates venv health by BOTH a working
  `bin/python` AND working pip (`python -m pip --version`); a mid-creation
  failure removes the half-built directory; `[+] Reusing existing venv` /
  managed-venv claims are never printed for a broken venv — an honest `[!]`
  warning with `python3-venv` / `uv tool install` remediation instead.
- **#14 (MEDIUM)** `uninstall.sh` gained `--agent mcp`, cleans
  `mcpServers["rhodawk"]` from `~/.claude/settings.json` (also during
  `--agent claude`, `--agent opencode` when present, and `--agent all`)
  preserving every other user MCP entry, and removes the installer's
  `settings.json.bak` residue after a clean removal.
- **#15 (LOW)** npm/standalone coexistence documented exactly (uninstall
  standalone first / `npx` / `npm install -g --force`) in README.md and
  npm/README.md; `install.sh` detects an existing npm-managed `rhodawk`
  wrapper and prints the coexistence notice instead of a later cryptic
  EEXIST.

### Fixed — Output noise, diagnostics & docs (#16–#19)

- **#16 (LOW)** The hermetic chaos-test runner no longer prints the
  EXPECTED internal-fixture warning (`app.inscope.example/private`) on line
  1 (`scope_checker.suppressed_pattern_warnings` context manager, used only
  by the fixture builder); real operator manifests keep warning.
- **#17 (LOW)** `rhodawk doctor` prints a `[WARN]/[PASS] reconFTW
  capabilities <n>/7 ready` row directly beneath the reconFTW checkout row
  (fix: `bash install_tools.sh --rtw-deps`) so 0/7 readiness is visible.
- **#18 (LOW)** `delta.json` written on the initial baseline run now carries
  `"is_initial_baseline": true` (false once a previous run exists) so
  consumers distinguish first-run baseline from a zero-change diff; the file
  is still written on the first run (existing consumers/tests unchanged).
- **#19 (LOW)** Docs/config parity: uninstall.sh documentation updated
  (antigravity AND mcp are both supported); commands/README.md count fixed
  to 42; OPENCODE.md install flag fixed to `--agent opencode`;
  `config.json` consistently honors `$RHODAWK_HOME` across `engine.py`,
  `brain.py`, `capability_registry.py` and `mcp/rhodawk-mcp/cli.py`
  (credentials.py vault already honored it) — README Honest Limitations
  updated accordingly.

### Version bump

- 2.1.3 → 2.1.4 across `pyproject.toml`, `rhodawk/__init__.py`,
  `npm/package.json`, `.claude-plugin/plugin.json`.

## [2.1.0] — 2026-11-29

Highlights: **air-gapped scope-enforcement proxy (PEP), end-user
sandbox CLI & 100-vector zero-leakage harness.** No existing fail-closed
gate is weakened; `contracts/scope.py` schema fields and the
`manifest_sha256` calculation are untouched (existing compiled manifests
remain 100% hash-compatible); `.github/workflows/*` is untouched; scope
matching is REUSED from `tools/scope_checker.py` (never duplicated).

### Added

- **`rhodawk.proxy` subsystem (all pure stdlib at import time)**:
  - `rhodawk/proxy/config.py` — `ProxyConfig` (env-driven
    `ProxyConfig.from_env()`, audit path under
    `_compat.data_home()/proxy/<handle>/audit/`) and
    `ProxyPolicyOverlay` (optional JSON: passive-CDN read-only hosts,
    global/host-scoped L7 denied path prefixes, destructive-method
    firewall, extra CIDR exclusions, extensible third-party SaaS CNAME
    denylist, extra mandatory headers, RPS override that can only
    TIGHTEN `manifest.max_rps`, burst multiplier). The default CNAME
    denylist stays strictly multi-tenant SaaS, synced with
    `recon_engine.sh`'s `SAAS` tuple; generic first-party CDNs are
    opt-in only. Zero hardcoded brands/domains/paths/subnets anywhere.
  - `rhodawk/proxy/dns_guard.py` — DNS-rebinding-resistant pre-flight
    resolver: RFC1918 / loopback / link-local (IMDS `169.254.169.254`) /
    CGNAT 100.64/10 / multicast / reserved / unspecified / IPv6 ULA and
    link-local classification, IPv4-mapped-IPv6 unwrapping
    (`::ffff:169.254.169.254` is ALWAYS blocked), cloud-metadata
    hostname refusal before DNS, anchored-wildcard third-party SaaS
    CNAME chain blocking with loop + hop-cap detection, fail-closed on
    ANY resolution error/empty answer, split-horizon (1 private IP in
    the A set = whole host blocked), and `pinned_ip` — the first
    verified safe IP the outbound socket must use (TOCTOU elimination).
    Injectable resolver seam; dnspython backend with clean
    `socket.getaddrinfo` fallback.
  - `rhodawk/proxy/policy.py` — the 9-gate `ProxyPolicyEngine`:
    Gate 0 scheme/port/Host/SNI anti-smuggling (defeats domain
    fronting and FQDN-dot tricks), Gate 1 explicit exclusion precedence
    (exclusions always beat wildcards and passive-CDN lists), Gate 2
    normalized L7 path exclusions (double-encoded `%252e%252e`,
    `/./`, `/../`, `//` all collapse before matching), Gate 3 passive
    static-CDN read-only (GET/HEAD/OPTIONS only), Gate 4 structured
    allowlist via the shared `ScopeChecker` + manifest CIDRs, Gate 5
    destructive-method firewall (default `DELETE`), Gate 6 pre-flight
    DNS/CNAME/IP pinning, Gate 7 per-host token-bucket rate limiting
    (`429` + `Retry-After`; `effective_rps = min(manifest, override)`),
    Gate 8 mandatory-header stamping, Gate 9 redirect jailbreak
    prevention (301/302/303/307/308 targets re-validated through Gates
    1/2/3/4/6 — `file://`, `javascript:`, `gopher://`, IMDS and SaaS
    CNAME redirects all blocked). Path-bearing manifest exclusions
    (`app.example/private`) become surgical host-scoped L7 prefixes;
    `evaluate_connect()` refuses unauthorized TLS tunnels before a
    single upstream SYN.
  - `rhodawk/proxy/audit.py` — tamper-evident hash-chained JSONL audit
    ledger (`seq` + `prev_hash`/`curr_hash` over canonical JSON,
    genesis `0`x64): detects any 1-byte field edit, deleted/inserted/
    swapped lines, truncated JSON and broken `seq` numbering;
    thread-safe with `flush()` + `os.fsync()`; files created `0600`
    under a `0700` directory; corrupted existing chains raise
    `AuditChainTamperedError` (the PEP refuses to append — fail
    closed). `verify_audit_chain()` + `python3 rhodawk/proxy/audit.py
    <chain.jsonl> [--json]` verifier CLI.
  - `rhodawk/proxy/addon.py` — thin `mitmproxy` addon (the ONLY module
    importing mitmproxy, lazily/guarded): pre-TLS `http_connect`
    evaluation, per-request 9-gate evaluation with synthetic JSON
    403/429 (`X-PEP-Decision`), `server_connect` IP-pinning (upstream
    socket bound to the pre-verified `pinned_ip`, original host
    preserved as TLS SNI — a TTL=0 rebinding answer can never redirect
    the socket), Gate 9 response rewrite, `BOOT`/`SHUTDOWN` ledger
    entries, `sys.exit(3)` on manifest integrity failure, and
    `run_local_proxy()` with actionable errors when `[proxy]` is
    missing.
  - `rhodawk/proxy/enclave.py` — end-user Docker orchestrator (no
    manual `docker compose`): fail-closed manifest resolution (path /
    program-handle / shared auto-matcher, exit 3 BEFORE Docker is ever
    touched), `$RHODAWK_HOME/proxy/<handle>/` layout (`ca-priv/` 0700,
    `ca-pub/` 0755, `audit/` 0700, `enclave_state.json`), `up`/`exec`/
    `down`/`status`/`run_sandboxed`, runner-output mapping back into
    `$RHODAWK_HOME`, audit-chain verification + containment summary.
  - `rhodawk/proxy/chaos_egress_test.py` — 100-vector hostile breakout
    harness (exactly 5 categories x 20: exclusions/OOS/CIDRs/Host-SNI
    smuggling; SaaS CNAME traps; open-redirect jailbreaks; DNS
    rebinding & private/metadata pivots incl. IPv4-mapped IPv6 and
    TTL=0 rebind IP-pinning; L7 path/verb bypasses, passive-CDN
    mutations and raw-socket/`curl --noproxy`/`node fetch` escapes) +
    6 positive controls proving in-scope traffic, mandatory-header
    stamping, pinned public IP, passive-CDN read-only semantics and
    429 rate limiting still work. `--mode hermetic` runs fully offline
    (deterministic mock resolver, RFC 2606/5737 fixtures, zero
    packets, <1s); `--mode enclave` probes the real PEP from inside
    the runner. Exit 0 only at `blocked==100 && leaked==0 && controls
    PASS && audit chain VALID`.
- **Docker air-gapped enclave (`docker/enclave/`)** —
  `Dockerfile.proxy` (python:3.12-slim, non-root `pep`, installs
  `.[proxy]`, private CA key `0600` owned by the PEP only) with
  `entrypoint-proxy.sh` exporting ONLY the public CA cert (`0644`) into
  the `ca-pub/` dir; `Dockerfile.runner` (non-root `hunter`, curl/node/
  dig tooling so even `node -e "fetch(...)"` escapes are provable) with
  `entrypoint-runner.sh` exporting `HTTP(S)_PROXY` + `SSL_CERT_FILE`/
  `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE`/`NODE_EXTRA_CA_CERTS` from the
  read-only public cert; `docker-compose.yml` with `pentest_net`
  (`internal: true`, IPAM `${RHODAWK_PROXY_SUBNET}`), dual-homed
  `scope-proxy` (healthcheck), `rhodawk-runner` attached ONLY to
  `pentest_net` with `cap_drop: [ALL]` + `no-new-privileges` (the
  runner never sees the private CA key or the audit chain); idempotent
  optional `host_iptables_guard.sh` (`DOCKER-USER` guard, apply|status|
  remove, nothing hardcoded); `.env.example` documents every knob.
- **CLI (`rhodawk/engine.py`)** — new `rhodawk proxy` group:
  `start` (local PEP), `up`/`down`/`status`/`exec` (Docker enclave),
  `verify-audit <chain.jsonl> [--json]` (exit 0 valid / 1 tampered),
  `chaos-test [--mode hermetic|enclave]`; `rhodawk recon|hunt` gained
  `--sandbox` (runs the pipeline inside the enclave; `$RHODAWK_SANDBOX=1`
  equivalent for the MCP/Claude Code path; manifest resolved fail-closed
  exit 3 before Docker is touched; recon/findings outputs mapped back;
  audit chain verified with a containment summary) and `--proxy <url>`
  (http/https only, stamped onto the `safe_scanner_env()` child env).
- **`tools/credentials.py`** — `PROXY_TRANSPORT_VARS` exact-name
  allowlist pins `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`
  (+ lowercase) and `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/
  `CURL_CA_BUNDLE`/`NODE_EXTRA_CA_CERTS` through
  `safe_scanner_env()` while all secret-pattern stripping continues
  unchanged (a hypothetical `*_PROXY_TOKEN` secret is still stripped).
- **`scripts/verify_zero_leakage.sh`** — one-command VPS/host
  receipt: auto-detects the external interface (never hardcodes
  `eth0`), compiles a synthetic RFC 2606/5737 fixture manifest, brings
  the enclave up, captures host-side `tcpdump` on the forbidden test
  destinations + any raw pentest_net egress, runs
  `chaos_egress_test.py --mode enclave` inside the runner, verifies the
  audit chain, counts captured packets, and issues
  `zero_leakage_receipt.json` (teardown on `trap EXIT`).
- **`rhodawk/_compat.py`** — `data_home()` helper (the shared
  `$RHODAWK_HOME` / `~/.rhodawk` contract) so the proxy modules derive
  every path from it without importing the engine.
- **Packaging** — new `[project.optional-dependencies] proxy =
  ["mitmproxy>=10.0.0", "dnspython>=2.6.0"]`; `rhodawk.proxy` ships in
  the wheel while `docker/` stays out (`tests/check_wheel_clean.py`
  remains CLEAN for both `.whl` and `.tar.gz`). Version parity bumped
  to `2.1.0` across `pyproject.toml`, `rhodawk/__init__.py`,
  `npm/package.json`, `.claude-plugin/plugin.json` and the version-pin
  tests.
- **Tests** — new `tests/test_scope_proxy.py` covering manifest
  fail-closed boot, all 9 gates + precedence, DnsGuard
  (CNAME/mapped-IPv6/rebinding/split-horizon), Gate 9 redirects,
  audit-chain tamper detection (edit/delete/swap/truncate/refuse-
  append), hermetic 100-vector harness, CLI wiring
  (`verify-audit`/`chaos-test` exit codes, `--sandbox` fail-closed
  exit 3 pre-Docker, `safe_scanner_env()` transport-var preservation),
  and a static zero-hardcoding scan over `rhodawk/proxy/`,
  `docker/enclave/` and the receipt script.

### Fixed

- **Bind-mount UID / permission failure on live Docker hosts** (PEP
  exited 1 with `PermissionError` writing `config.yaml`,
  `mitmproxy-ca.pem` and `command_history` under
  `/var/lib/rhodawk-proxy/ca/`): the container UID (10001) could not
  write the host-owned bind-mounted confdir/data dirs — a Docker bind
  mount enforces the mounted dir's OWN ownership/mode, so the sources
  must match the container identity. Production-grade fix, no root
  containers, no `chmod 777`:
  - `docker/enclave/docker-compose.yml` — `user:` directives are now
    env-driven per service: `RHODAWK_PROXY_USER` (default
    `10001:10001`) and `RHODAWK_RUNNER_USER` (default `10002:10002`),
    plus explicit writable `HOME` (`/tmp` for the PEP, `/home/hunter`
    for the runner).
  - `rhodawk/proxy/enclave.py` — `_uid_spec()` + `_prepare_ownership()`:
    root hosts keep the fixed dedicated non-root UIDs 10001/10002 and
    chown `ca-priv/` `ca-pub/` `audit/` (+ pre-existing CA material and
    `audit_chain.jsonl`) to the PEP and `runner-home/` to the runner
    (private dirs 0700, public export 0755, chain files 0600);
    non-root hosts run both containers as the invoking `uid:gid` so the
    already-user-owned bind mounts are writable with zero chown/chmod
    of user data. Stale root-owned state on a non-root host fails
    closed with an actionable `sudo chown` remediation.
  - **Scope-authority staging** — `_stage_authority()` copies the
    verified `compiled_scope.json` (+ optional policy overlay) to
    `<session>/staging/` (dir `0755`, files `0644`), mounted `:ro` into
    BOTH containers; the user's original `$RHODAWK_HOME/scope/...`
    manifest is never chmod'ed/chown'ed/bind-mounted, and the staged
    copy is re-verified against `manifest_sha256` (fail-closed).
  - `docker/enclave/entrypoint-proxy.sh` — `--set command_history=false`
    (headless PEP has no interactive history) plus a fail-fast
    confdir-writability probe with an actionable error instead of bare
    `PermissionError` tracebacks. `RHODAWK_PROXY_CA_DIR` /
    `confdir` / compose mount path verified consistent
    (`/var/lib/rhodawk-proxy/ca`).
  - `scripts/verify_zero_leakage.sh` — same UID mapping + staged
    0644 manifest copy for root and non-root receipt runs.


## [2.0.8] — 2026-11-29

Closes the final three live-audit defects (§3.1–§3.3). No fail-closed security
gate is weakened; `contracts/scope.py` schema fields and `.github/workflows/*`
are untouched.

### Fixed

- **Every `hunt.py` spawn hands its child a redacted env (§3.1)**: `run_cmd()`
  gained an optional `env=` parameter defaulting to `safe_scanner_env()`
  (caller-supplied `env` is honored verbatim), and `run_zero_day_fuzzer()`
  passes `env=safe_scanner_env()` to `subprocess.Popen` — the wordlist
  downloader, `target_selector.py`, `lead_board`, the injection-hunt runner,
  the WAF analyzer and the zero-day fuzzer previously inherited the FULL
  `os.environ`. An audit of all remaining `subprocess.Popen`/`subprocess.run`
  sites in `hunt.py`, `engine.py`, the MCP `adapters.py` and
  `rtw_adapter.py` confirmed every other spawn already routes through the
  shared redacted builder.
- **Unlisted-secret stripping is pattern-based (§3.1)**:
  `redact_env_for_scanners()` now strips ANY env var whose name carries a
  secret-like suffix (`_API_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD`, `_PASSWD`,
  `_PAT`, `_PRIVATE_KEY`, `_ACCESS_KEY`, `_CREDENTIAL`, `_CREDENTIALS`,
  `_AUTH_TOKEN`, `_CLIENT_SECRET` — case-insensitive, plus the bare exact
  forms) on top of the explicit vault/LLM/dev sets, so unlisted operator
  secrets (`STRIPE_API_KEY`, `GITLAB_TOKEN`, `DB_PASSWORD`,
  `UNLISTED_CORP_SECRET`, ...) can no longer ride into scanner subprocesses.
  The documented allowlist stays intact: `PDCP_API_KEY`, `CHAOS_API_KEY`,
  `RHODAWK_AUTH_*` / `BBHUNT_AUTH_*`, and all OS/toolchain/proxy/runtime
  vars (`PATH`, `HOME`, `LANG`, `TMPDIR`, `HTTP(S)_PROXY`, `NO_PROXY`,
  `RHODAWK_HOME`, `RHODAWK_SCOPE_MANIFEST`, `RHODAWK_CREDENTIALS_FILE`,
  `RHODAWK_RATE_LIMIT`, ...).
- **Last shell-interpolated `python3 -c` sink removed (§3.2)**: the crt.sh
  parser in `recon_engine.sh` runs as a single-quoted `python3 -c '...'` with
  the target passed via `sys.argv[1]` — `$TARGET` is never interpolated into
  the Python source, closing the quote-breaking/command-substitution vector
  under `--no-scope-check` / `RHODAWK_SCOPE_UNSAFE=1`. A tracked-`*.sh` sweep
  (`git grep -nE 'python3? +-c' -- '*.sh'`) confirms zero double-quoted
  `python3 -c` sites interpolate shell variables anywhere under
  `rhodawk/tools/` or `scripts/`.
- **Hook mirror-manifest auto-match parity (§3.3)**: `hook_scope_guard.py`'s
  data-home auto-match now discovers BOTH
  `${RHODAWK_HOME}/recon/*/scope/compiled_scope.json` AND
  `${RHODAWK_HOME}/scope/*_compiled_scope.json` (mirroring
  `scope_checker.resolve_scope_manifest()`), so a manifest compiled with a
  custom `--output` that leaves only the `scope/` mirror no longer makes
  `rhodawk recon` succeed while the `PreToolUse` hook blocks. Identical
  copies deduplicate by `manifest_sha256` with the primary `recon/<handle>/`
  copy preferred over its mirror; multi-manifest sets disambiguate by unique
  hash-verified target membership; tampered-only candidates and genuine
  ambiguity still fail closed with `exit 2`. `Path.cwd()` remains untrusted
  outside `$RHODAWK_HOME` (B-4 invariant unchanged).

### Tests

- New `tests/test_audit_sweep.py` covers all three fixes at runtime:
  injected secrets never reach `run_cmd()`/`run_zero_day_fuzzer()` children,
  pattern stripping preserves the allowlist, the crt.sh parser survives a
  quote/command-substitution target with zero command execution plus a
  static no-interpolation sweep over every tracked `.sh`, and the
  mirror-only hook path allows in-scope targets while tampered-only and
  ambiguous mirror sets still block.

## [2.0.7] — 2026-11-29

Fixes the scope-compile → recon → vuln-scanner manifest handoff (P0) plus the
wiring and doc-accuracy findings from the independent teardown (§4, §6, §7,
§8, §10). No fail-closed security gate is weakened; `contracts/scope.py`
schema fields and `.github/workflows/*` are untouched.

### Fixed

- **Scope-compile → recon → vuln_scanner manifest handoff (P0)**: a new
  shared resolver `resolve_scope_manifest()` in `tools/scope_checker.py`
  (CLI: `--resolve-manifest <target>`) gives every entrypoint one
  deterministic precedence — explicit `--scope-manifest`, then
  `$RHODAWK_SCOPE_MANIFEST` (both fail closed when missing/tampered, never
  falling back), then the target-derived path, then a unique
  program-handle auto-match under `$RHODAWK_HOME` (tampered candidates
  ignored unless they are the only match; ambiguity fails closed naming the
  matching handles; duplicates deduplicated by `manifest_sha256`, preferring
  the primary `recon/<handle>/scope` copy over the mirror).
  `rhodawk scope-compile acme` → `rhodawk recon acme.example` now works out
  of the box. `rhodawk recon` / `rhodawk hunt` gained `--scope-manifest`
  and forward the resolved path via argv plus `RHODAWK_SCOPE_MANIFEST` in
  the child env; `recon_engine.sh` honors the env var and the resolver
  fallback; `_scope_gate.sh` (all 10 scanners incl. `vuln_scanner.sh`) uses
  the same resolver; `hook_scope_guard.py` honors handle-to-target
  auto-matching under the data home (target-derived path only authoritative
  while it exists; >1 manifests disambiguated by unique hash-verified
  target membership; ambiguity still blocks; `Path.cwd()` is never a
  trust root outside the data home).
- **`/recon` command path** (`commands/recon.md`): the installed CLI
  (`rhodawk recon ...`) is the primary invocation; the direct-script
  fallback resolves the engine through the installed package (works outside
  repo checkouts). Output-path claims now match what `recon_engine.sh`
  actually writes (`urls/api_endpoints.txt`, `nuclei/findings.jsonl`,
  `recon_truth.json`, `delta.json`) and phantom tool steps were removed.
- **`katana` install** (`install_tools.sh`): added to the Homebrew list and
  the no-brew `go install` fallback, matching the engine's Phase 4 crawler
  and the `/recon` doc.
- **`rhodawk hunt --quick` / `rhodawk recon --quick`** (`engine.py`, revised
  after an external review of the first 2.0.7 candidate): `--quick` is now
  forwarded as a plain argv flag to `recon_engine.sh` and `vuln_scanner.sh`,
  which natively define quick mode (skip amass, shrink ffuf/dalfox budgets).
  The first candidate delegated the whole pipeline to `tools/hunt.py --quick`
  with only `--target`; that dropped `--scope-domain`, `--scope-exclude`,
  `--no-scope-check` and `--js-crawl`, ran httpx WITH `-follow-redirects`
  (an in-scope host could 302 the probe out of scope), skipped AI analysis,
  and exited 0 even when the run had been scope-blocked. The forwarded-flag
  design keeps the scope gates, the redirect suppression (`SCOPE_ENFORCED=1`)
  and the AI phases on; a scope-blocked hunt now aborts with `exit 3` in BOTH
  phases (the vuln-scan phase previously never checked the gate's verdict).
  `rhodawk recon` also gained the previously missing `--quick` argparse flag
  (the `/recon` doc advertised it; argparse exited 2 "unrecognized
  arguments").
- **Default Claude install links the `rhodawk` CLI** (`install.sh`): the CLI
  symlink + PATH-check block moved into a shared `install_cli_commands()`
  that every mode now calls — the default Claude install used to copy
  skills/commands but never link `rhodawk`, so the documented primary
  command was "command not found" for Claude-only users.
- **`/recon` command path** (`commands/recon.md`): the installed CLI
  (`rhodawk recon ...`) is the primary invocation; the direct-script
  fallback resolves the engine through the installed package (works outside
  repo checkouts) — preferring the managed-venv interpreter
  (`${RHODAWK_HOME:-$HOME/.rhodawk}/venv/bin/python`) because the system
  `python3` usually cannot import the private package. Runnable examples now
  expand `${RHODAWK_HOME:-$HOME/.rhodawk}` instead of breaking to `/recon/...`
  when `RHODAWK_HOME` is unset. Output-path claims now match what
  `recon_engine.sh` actually writes (`urls/api_endpoints.txt`,
  `nuclei/findings.jsonl`, `recon_truth.json`, `delta.json`) and phantom tool
  steps were removed.
- **Scanner-env redaction** (`tools/credentials.py`): the stripped-secret
  set now covers common developer/VCS/cloud/registry tokens —
  `GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_PAT`, `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `NPM_TOKEN`,
  `PYPI_API_TOKEN`, `TWINE_PASSWORD` — while keeping the recon-provider
  allowlist (`PDCP_API_KEY`, `CHAOS_API_KEY`) and `RHODAWK_AUTH_*` intact.
- **Doc & prompt truthfulness**: `README.md` limitation lines updated to
  current behavior (manifest-less shell gate fails closed with `exit 3`
  unless `RHODAWK_SCOPE_UNSAFE=1`; unscoped non-loopback `curl`/`wget`
  blocked unless `RHODAWK_HOOK_ALLOW_UNSCOPED_FETCH=1`; the `PreToolUse`
  hook described as a command-level guardrail, not a network boundary;
  `safe_scanner_env()` coverage stated). Per the external review, the
  limitations now name the hook's KNOWN classifier bypasses concretely
  (scheme-less `curl`, `node -e fetch(...)`, write-a-script-then-run-it,
  variable-built `curl` URLs, the agent setting its own unsafe-scope env
  vars) and state plainly that the MCP policy accepts caller-supplied scope
  with approval (audited, not independently verified). No path in this
  release should be described as fully fail-closed. `rhodawk/prompts/kernel.md`
  header says honestly that it is the shared prompt specification
  referenced by the coding-agent harnesses rather than claiming every
  Python runtime loads it dynamically.

## [2.0.6] — 2026-11-29

Closes the final blind-audit findings (B-1, B-3, B-7, B-9, B-10, B-14) on
top of Track 1 (B-1..B-12, merged via PR #13/#14) and bumps version parity
to 2.0.6. No fail-closed security gate is weakened; `agent.py`,
`verifiers/*`, the `recon_truth.json` schema and `contracts/scope.py` are
untouched.

### Fixed

- **Track 1 (B-1..B-12) released here** (unreleased since PR #13): unified
  scanner-subprocess env redaction (`safe_scanner_env`), MCP serverInfo
  version parity, PreToolUse hook hardening (nc/openssl/python one-liners
  classify ACTIVE; unscoped non-loopback curl/wget fails closed with the
  `RHODAWK_HOOK_ALLOW_UNSCOPED_FETCH` opt-in; CWD manifests trusted only
  inside the data home), no `os.environ` mutation in `cmd_hunt`,
  `RHODAWK_HOME`-aware scope/config resolution, quoted `js_crawl.py` argv
  array, `rhodawk_get_finding` vault containment, explicit legacy-alias
  constants, H1 auth `UNREACHABLE` verdict, wheel-cleanliness `build/`
  droppings guard.
- **OpenCode uninstall orphan** (`uninstall.sh`): `uninstall_opencode()`
  still globbed the nonexistent root `$SCRIPT_DIR/agents`, orphaning every
  installed OpenCode agent file on uninstall. It now resolves the
  package-aware agent source (`$SCRIPT_DIR/rhodawk/agents`) exactly like
  `uninstall_claude()` — installed agents are removed, unrelated user
  agent files are preserved.
- **reconFTW install cost & opt-out** (`install.sh`): the full-history
  `git clone` on every fresh install is replaced by a shallow fetch of the
  exact pinned commit (`git init` + `git fetch --depth 1 origin <pin>` +
  `checkout FETCH_HEAD`, clean full-fetch fallback when the remote rejects
  direct-SHA fetches), with `git rev-parse HEAD` verified against the pin
  immediately after checkout. New `--no-rtw` flag (documented in
  `--help`) and `RHODAWK_SKIP_RTW=1` env var let offline / air-gapped
  installs skip the external reconFTW clone cleanly (gap-fill stays
  disabled, never fatal).
- **`rhodawk/brain.py` legacy env alias**: the report gate read
  `RHODAWK_ALLOW_UNVALIDATED_REPORT` with a bare `os.environ.get()`,
  silently breaking the `BBHUNT_ALLOW_UNVALIDATED_REPORT` /
  `BUGHUNTER_ALLOW_UNVALIDATED_REPORT` compatibility contract — the read
  now routes through `_compat.get_env(...)`.
- **Retired `.cache/bbhunt` cache path** (`rhodawk/tools/scope_aggregator.sh`):
  the default cache dir is now `${RHODAWK_HOME:-$HOME/.rhodawk}/cache/scope`
  (explicit `RHODAWK_CACHE_DIR` override preserved); the stale doc
  reference in `commands/scope-aggregate.md` is updated.
- **Hook empty-stdin contract audited & documented**
  (`rhodawk/tools/hook_scope_guard.py`): empty stdin stays an intentional
  Claude Code no-op (nothing to classify → exit 0, mandated by
  `tests/test_prompts_and_hooks.py::TestHookScopeGuard::
  test_unparseable_stdin_treated_as_non_target`); non-empty unparseable
  JSON still fails closed (exit 2 + `SCOPE_HOOK_BLOCK`). The contract is
  now spelled out in-source and locked by regression tests.
- **Minimal-host test resilience (B-14)**: venv-spawning tests
  (`test_install_polish.py`, `test_plugin_mcp_tools.py`) skip
  cleanly with `ensurepip/python3-venv not installed on host` when
  `ensurepip` is absent instead of dying with `CalledProcessError`;
  `test_wheel_cleanliness.py` falls back to `python -m build
  --no-isolation` ONLY when `ensurepip` is missing (isolated builds stay
  the default on every host that has it).

### Changed

- Version parity bumped to **2.0.6** across `pyproject.toml`,
  `rhodawk/__init__.py`, `npm/package.json` and
  `.claude-plugin/plugin.json`.

### Added

- `tests/test_blind_audit_fixes.py` — regression coverage for the
  OpenCode uninstall, the `--no-rtw` / `RHODAWK_SKIP_RTW` opt-out, the
  `brain.py` legacy env alias, the scope-aggregator cache path, and the
  locked hook empty-stdin contract.

## [2.0.5] — 2026-11-27

Post-PR-#6 verification pass (fresh clone of `af8e88b`): ships PR #6's
features, closes one fail-open security bug it left behind, and hardens
test isolation so a production VPS / GPU host can never leak real host
secrets or provider configs into pytest output.

### Added (PR #6, merged in `af8e88b`, first released here)

- Scope compilation for **Bugcrowd / Intigriti / YesWeHack** (keyless,
  exact-match lookup in the bounty-targets-data dumps; full program URL
  auto-detection, bare handles still compile as HackerOne).
- Opt-in **headless JS crawl layer** (Phase 5.75, `--js-crawl`) so runtime
  SPA `fetch()` endpoints reach `recon_truth.json`.
- Internal fail-closed **scope gate for the spray modules**.
- **Scanner subprocess environments** no longer receive vault secrets.
- `doctor` treats a missing reconFTW checkout as **WARN, not FAIL**.

### Fixed

- **SECURITY — PreToolUse hook: fail-open curl/wget scope gate on a
  tampered or unverifiable manifest** (`rhodawk/tools/hook_scope_guard.py`).
  When a manifest resolved but `verify_manifest()` returned `(False, err)`,
  execution fell through `if ok:` (no else) and `if ScopeChecker is not
  None:` (no else) straight to `return 0` — ALLOW with the scope gate
  silently disabled. Both paths now fail closed (exit 2 +
  `SCOPE_HOOK_BLOCK` on stderr): a manifest that fails verification blocks
  the fetch, and an unavailable scope checker blocks the fetch. The
  manifest-less behavior (no resolvable manifest ⇒ allow) is unchanged.
  The masked test (`assert proc.returncode in (0, 2)`) is replaced with
  strict fail-closed assertions, plus a new regression test proving a
  verified manifest with an unavailable ScopeChecker still blocks.
- **credentials: the legacy `/root/.secrets/h1_api` fallback could displace
  the managed vault's `H1_TOKEN`** (`rhodawk/tools/credentials.py`). The
  legacy bare `user:token` branch used `setdefault` while vault
  `H1_TOKEN=user:token` was only derived after ALL files were read, so on a
  VPS the host file's credentials won the pair and leaked over
  `$RHODAWK_HOME/.env` in test diffs. The pair is now derived immediately
  after each file (earlier files win per variable), and the legacy branch
  never fires once any `H1_*` value is already resolved. The legacy path
  is overridable via `$RHODAWK_ROOT_SECRETS_FILE`; the shared conftest
  points it at an isolated nonexistent path for every test (in-process and
  subprocess), so pytest can never read the real host file. New precedence
  tests cover both the bare-line and env-style legacy forms.
- **tests: host NVIDIA config leaked into the LiteLLM auto-detect test**
  (`tests/test_brain_litellm.py`). The `brain_module` fixture now clears
  every key in `LLMClient.PROVIDER_KEY_ENV` plus `NVIDIA_NIM_BASE_URL`,
  `LITELLM_API_BASE`, `LITELLM_BASE_URL`, `BRAIN_PROVIDER`, `BRAIN_MODEL`
  and `OLLAMA_HOST`, and pins `HOME`/`RHODAWK_HOME` to tmp_path so the
  host's `~/.rhodawk/config.json` and `~/.rhodawk/.env` cannot leak either.
- **CLI help drift:** `rhodawk scope-compile --help` and
  `python3 -m rhodawk.tools.scope_compiler --help` still described the
  command as HackerOne-only after PR #6. Both now document all four
  platforms and the URL auto-detection contract; a regression test asserts
  Bugcrowd, Intigriti and YesWeHack appear in both help outputs.
- **recon summary stderr on missing files** (`rhodawk/tools/recon_engine.sh`).
  The summary's optional-file counters used `wc -l < file 2>/dev/null ||
  echo 0`, which still leaked `No such file or directory` to stderr —
  redirections apply left-to-right, so the failed `< file` redirect prints
  before `2>/dev/null` is in effect. The summary's `Subdomains` /
  `Live hosts` / `URLs collected` lines and all `live/urls.txt` counting
  sites now apply `2>/dev/null` BEFORE the input redirect: missing files
  count as 0 with zero stderr noise (regression tests execute the exact
  summary lines against a nonexistent recon directory).

## [2.0.4] — 2026-11-26

Live-sandbox fixes: three bugs observed running v2.0.3 in a fresh sandbox.

### Fixed

- **recon: `.run_incomplete` directory race.** The B6 marker
  (`touch "$RECON_DIR/.run_incomplete"`) ran before the recon directory
  existed on a brand-new target — live failure: `touch: cannot touch
  '/sandbox/home/.rhodawk/recon/target.local/.run_incomplete': No such file
  or directory`. `recon_engine.sh` now runs `mkdir -p "$RECON_DIR"`
  immediately before the touch; the `.prev_run` rotation of a leftover
  incomplete run is unchanged.
- **recon: ffuf soft-200 false-positive flood.** SPA targets (Angular, OWASP
  Juice Shop) answer every nonexistent route with HTTP 200 and a constant
  body (e.g. Size: 9831 / Words: 468 / Lines: 34), flooding ffuf with 100%
  false positives until timeout. The Phase 6 ffuf invocation now passes
  `-ac` (auto-calibration) so catch-all responses are filtered; scope,
  rate-limit, header and output flags are unchanged.
- **mcp: `rhodawk mcp doctor` stale CWD-relative memory path.** Doctor still
  reported `RHODAWK_MEMORY_DIR=hunt-memory exists=False` after v2.0.3
  unified adapters onto the data home. It now resolves through
  `adapters._memory_root()` (explicit `RHODAWK_MEMORY_DIR` wins, else
  `$RHODAWK_HOME`/`~/.rhodawk` + `hunt-memory`), reporting the exact path
  the runtime reads and writes.

## [2.0.3] — 2026-11-26

Pre-launch audit fixes: one state root for every runtime, data-home auto
validation, OAuth compat, and honest launch documentation.

### Fixed — one state root (pre-launch audit G1)

- `mcp/rhodawk-mcp/adapters.py` rooted all runtime reads/writes at the package
  install tree (`REPO/recon`, `REPO/findings`, `REPO/reports`) while the CLI,
  agent and shell runtimes write under `$RHODAWK_HOME`. MCP tools now resolve
  `recon/`, `findings/`, `reports/`, `recon_truth.json` and `RECON_OUT_DIR`
  through `_data_home()` (mirrors `engine._data_home()`), so CLI-generated
  artifacts are visible to `rhodawk_attack_surface`, `rhodawk_subdomains`,
  `rhodawk_list_findings`, `rhodawk_get_report` and
  `rhodawk_prioritized_surface`, and MCP-run reconFTW results land where
  `recon_fusion.py` and `brain.py` read them. `REPO` remains the CODE root
  (scripts, tools, mcp servers).
- `rhodawk_get_finding` in `mcp/rhodawk-mcp/server.py` resolved artifact paths
  against the install tree too; it now resolves under the data home (with the
  same containment guarantee, via a parents-based check instead of a string
  prefix).

### Fixed — MCP memory reads (G2)

- `memory_patterns` / `memory_search` defaulted to a CWD-relative
  `"hunt-memory"` directory the writers never populate. They now resolve
  through `_memory_root()`: explicit `$RHODAWK_MEMORY_DIR` wins, else
  `$RHODAWK_HOME/hunt-memory` — matching `memory/hunt_journal.py
  ::default_memory_root()`.

### Fixed — `validate --auto` output path (G3)

- The `--auto` default output dir was package-relative
  (`<site-packages>/rhodawk/findings/auto-<ts>`), so a global pipx install
  wrote runtime findings into site-packages. It now defaults to
  `<RHODAWK_HOME>/findings/auto-<ts>` via `_default_auto_out_dir()`.

### Fixed — legacy OAuth env compat (G18)

- `RHODAWK_GOOGLE_CLIENT_ID` / `RHODAWK_GOOGLE_CLIENT_SECRET` were read with
  plain `os.environ.get`, silently dropping the pre-2.0
  `BUGHUNTER_GOOGLE_CLIENT_ID` / `_SECRET` overrides. They now resolve through
  `_compat.get_env` like every other `RHODAWK_*` variable.

### Changed — docs (G16 + launch blueprint)

- `BENCHMARKS.md`: edition labels reconciled to the release line
  (`v6.1.1`/`v2.0.0` → `v2.0.3`) and "Original Rhodawk" renamed to "Upstream
  Agentic-Bug-Hunter" so fork reviewers are not confused.
- `README.md`: honest platform coverage (scope compilation is HackerOne-only;
  Bugcrowd/Intigriti/YesWeHack are vault rows; any scope pinnable via
  `--scope-domain`), a "What Changed from Upstream" comparison table, the
  Security Architecture split into code-enforced vs LLM-assisted boundaries,
  npm-wrapper/toolchain/no-Docker install reality, and a new Honest
  Limitations & Responsible Use section.

## [Unreleased]

Release-audit Sprint 1 — P0 hardening (security review of the v2.0.0
standalone tree). All findings carry their audit IDs.

### Fixed — runtime artifacts and wheel pollution (R-01)

- Output-home resolution no longer falls back to the install directory:
  `engine._data_home()`, `hunt._bh_home()`, `rtw_adapter._default_recon_dir()`
  and the memory modules resolve `$RHODAWK_HOME` → `~/.rhodawk` and never the
  package directory. A plain `pytest` run (or a hunt from a git clone) used to
  write `recon/`, `findings/`, `hunt-memory/` INTO the source tree.
- `tests/conftest.py` pins `RHODAWK_HOME`, `RECON_OUT_DIR` and `XDG_DATA_HOME`
  into `tmp_path` for every test (autouse).
- Packaging: `MANIFEST.in` prunes runtime directories; the `**/*` package-data
  wildcard is replaced by explicit data subtrees; new
  `tests/test_wheel_cleanliness.py` + `tests/check_wheel_clean.py` gate (also
  a CI step) asserts a built wheel contains zero runtime artifacts.

### Fixed — dependencies (R-03)

- `requirements.txt` is runtime-only; `pytest` moved to the new
  `requirements-dev.txt` (with `build`), and CI installs the dev set.

### Fixed — release identity (R-02, R-10, R-24)

- Console entry points (`rhodawk`, `rhodawk-agent`) are regression-tested to
  exist and resolve.
- Version parity test across pyproject / `__init__.py` / `plugin.json` /
  npm `package.json` (all 2.0.0); SECURITY.md supported-versions table now
  tracks 2.x.
- Issue templates no longer declare an organization login as assignee.

### Fixed — TLS (R-04)

- `_spray_http_form.py` mirrors `_spray_oauth.py`: on missing certifi it
  falls back to the verifying system-CA context instead of disabling
  verification; it joins the TLS regression scan list.

### Fixed — secret handling (R-08, R-09, R-14, L-10)

- `h1_run.sh`: `set -euo pipefail`; tokens come from `RHODAWK_H1_TOKEN_A/B`
  env vars or a 0600 token file; curl auth headers go through 0600 temp files
  (no token on argv); scanners read tokens from the environment; no token
  material (not even prefixes) reaches stdout or the scan log; findings land
  in the data home.
- `graphql_audit.sh` banner prints `cookie set` / `header set` / `(none)`
  instead of the raw credential values.
- `credentials.write_env_file` and `google_oauth._save_json_secure` write
  atomically via a 0600 temp file + `os.replace` — pre-existing loose files
  can no longer hold fresh secrets, and the swallowed chmod failure is gone.
- Credential values containing CR/LF are rejected (newline could inject an
  extra `KEY=` line into the .env vault).

### Fixed — shell/python injection (R-15)

- All seven `python3 -c` call sites that interpolated shell variables into
  the Python source (secrets_hunter, takeover_scanner, cve_scan,
  param_discovery, osint_employees, full_hunt ×2, vuln_scanner) now pass
  values as `sys.argv` arguments; a regression gate bans the pattern.

### Fixed — paths and wiring (R-12, R-13)

- `.claude/settings.json` Stop hook and every doc/docstring referencing
  `python3 -m tools.…` now use `python3 -m rhodawk.tools.…` (the old module
  path stopped resolving after the package rename).
- `install_tools.sh --with-cicd-scanner` and `tests/test_cicd_scanner.sh`
  point at `rhodawk/tools/cicd_scanner.sh` (the path they referenced never
  existed in this repo); the shell suite is wired into pytest via
  `tests/test_shell_test_suites.py` so it runs in CI.

## [2.0.1] — 2026-11-26

Polish pass for global (pipx / npm / npx) installs: the CLI must never speak
in repo-checkout terms, doctor fixes must work from any directory, and the
release gate must cover sdists.

### Fixed — CLI help identity (prog names + examples)

- `rhodawk --help` now prints `usage: rhodawk ...` (top-level parser
  `prog="rhodawk"`) and every epilog example uses `rhodawk setup` /
  `rhodawk recon target.com` instead of `./engine.py ...` — pipx and npx
  users have no `engine.py` file to run.
- `rhodawk-agent --help` now prints `usage: rhodawk-agent ...` and its
  examples read `rhodawk-agent --target ...` instead of
  `python3 agent.py --target ...`.
- Runtime error hints in `engine.py` ("Run: ./engine.py setup",
  "./engine.py providers", ...) use the installed `rhodawk` command.

### Fixed — doctor fix hints are location-independent

- All `fix:` lines emitted by `rhodawk doctor` that pointed at repo-relative
  paths now work from any working directory:
  `python3 rhodawk/tools/credentials.py --setup|--verify` became
  `python3 -m rhodawk.tools.credentials --setup|--verify`,
  `python3 rhodawk/engine.py setup` became `rhodawk setup`, and the MCP hint
  became `rhodawk mcp doctor`.
- Repo-only scripts (`install.sh`, `install_tools.sh`) are now explicitly
  labeled `# repo checkout` so users on pipx/npm installs are not sent
  hunting for files they do not have.
- The credential vault header and module docstring advertise the
  module-invocable form too.

### Fixed — scope-compile H1 credential auto-load + silent-fallback warning

- `rhodawk scope-compile` loads the credential vault
  (`credentials.load_credentials()`: `$RHODAWK_CREDENTIALS_FILE` ->
  `~/.rhodawk/.env` -> `/root/.secrets/h1_api`) BEFORE checking
  `H1_USERNAME` / `H1_API_TOKEN`, and gains a second-chance loader for
  relocated data homes: `$RHODAWK_HOME/.env`.
- The authenticated-REST path now accepts the combined `H1_TOKEN=user:token`
  form directly (plus the bare-token form), so a vault that only recorded
  `H1_TOKEN` still drives authenticated mode instead of dropping to
  `keyless_public` (GraphQL).
- When authenticated REST fails (HTTP 401/403/404/...) and the compiler
  falls back to public sources, the CLI prints a one-line warning carrying
  the redacted reason (HTTP status code, never the token); the manifest
  summary records it as `auth_fallback_reason` too.

### Fixed — sdist coverage in the wheel-cleanliness gate

- `tests/check_wheel_clean.py` inspects `.tar.gz` / `.tgz` sdists via
  `tarfile.open(..., "r:gz")` alongside `.whl` / `.zip` via
  `zipfile.ZipFile`, so `python3 tests/check_wheel_clean.py dist/*` checks
  wheel AND sdist in one pass instead of crashing with
  `zipfile.BadZipFile` on the sdist (its usage line already advertised
  `<wheel-or-sdist>`).
- The memory-stray detector now handles the versioned top-level directory of
  an sdist (`rhodawk-2.0.1/rhodawk/memory/...`), and unreadable archives are
  reported as `ERROR:` lines instead of tracebacks.

### Changed — version

- 2.0.0 -> 2.0.1 across `pyproject.toml`, `rhodawk/__init__.py`,
  `.claude-plugin/plugin.json` and `npm/package.json`
  (`@rhodawkai/bounty-hunter` stays aligned with `npm/README.md`).

## [2.0.0] — 2026-11-25

Initial **standalone** release of **RhodawkAI Bounty Hunter** — the first
version published as its own product (`rhodawk-bounty-hunter`), with its own
package identities, its own data home, and zero upstream sponsor wiring.

### Added

- **MIT attribution layer** — root and `npm/` `NOTICE` files crediting the
  upstream framework; LICENSE carries both copyright lines.
- **Environment compat shim** — `rhodawk/_compat.py` with `get_env()`:
  `RHODAWK_*` variables are read first, pre-2.0 spellings are honored with a
  one-line stderr deprecation notice; `ensure_home_migrated()` performs the
  one-time migration of the pre-2.0 data home to `~/.rhodawk` (chmod
  `0700`/`0600` re-enforced after the move). `install.sh` performs the same
  migration in shell form.
- **Go module identity** — `go.mod` pins
  `github.com/Rhodawk-AI/rhodawk-bounty-hunter` for GitHub's dependency graph.

### Changed

- **Package identities** — PyPI `rhodawk-bounty-hunter` v2.0.0
  (console scripts `rhodawk` / `rhodawk-agent`), npm `@rhodawk-ai/bounty-hunter`
  v2.0.0 (single `rhodawk` bin), Claude plugin `rhodawk-bounty-hunter` v2.0.0.
- **Python package layout** — the legacy package directory moved to `rhodawk/`;
  the MCP server directory and its config key moved to the rhodawk namespace;
  all 29 MCP tool functions and the policy allowlist keys now carry the
  `rhodawk_*` prefix; PreToolUse matchers and the hook command path were
  updated atomically with the server key (`rhodawk`).
- **Environment variable families collapsed** — every pre-2.0 variable family
  (the long package-prefix family and the short BB-derived families) unified
  into `RHODAWK_*` across Python and Bash; shell helper prefixes moved to the
  `_rhodawk_*` form; the demo-lab quiet flag renamed to `DEMO_LAB_QUIET`.
- **Data home** — the pre-2.0 data home moved to `~/.rhodawk/` everywhere
  (vault, config, capabilities, OAuth, audit, workspace), with automatic
  one-time migration.
- **Demo lab rebrand** — the local vulnerable demo target is now
  `demo-lab.rhodawkai.test` (was a personal-domain lookalike) across
  `demo/`, `rhodawk/serve.py`, docs, benchmarks, and issue templates.
- **Visual identity** — block-letter banners regenerated with the rhodawk
  wordmark (`rhodawk/tools/banner.py`, `banner.sh`, engine startup banner);
  tag line set to `rhodawkai.com · github.com/Rhodawk-AI/rhodawk-bounty-hunter`.
- **Project site** — upstream Product Hunt widget and `.fun` domain removed;
  clone/install commands and footer updated to the new repository.
- **CI** — `.github/workflows/ci.yml` cleaned: script paths fixed and stale
  comments referencing the retired `docs/` workflow template removed;
  `docs/workflow-ci.yml` deleted (single source of truth in `.github/`).

### Removed

- **Sponsor-gateway LLM provider** — the third-party multi-model gateway that
  shipped in pre-2.0 releases was removed end to end: provider branch, env
  mapping, setup-menu entry, model catalog, config example entry, and its
  tests. The supported provider set is unchanged otherwise.
- **Dead weight** — `BUILD-MANIFEST.txt`, the eight upstream phase-validation
  dev diaries (`docs/phase1-…` – `docs/phase10-…`), the duplicate docs
  workflow template, and upstream sponsor/funding artwork references.

### Security

- No change to the core guarantees: `chmod 600 ~/.rhodawk/.env` credential
  vault, paginated SHA-256-verified `CompiledScopeManifest`, pre-probe dnsx
  3rd-party SaaS CNAME quarantine, fail-closed `ScopeChecker`, deterministic
  `PreToolUse` scope hooks, and `<untrusted_target_data>` isolation all remain
  in force and are covered by the test suite (1,482 tests green at release).

# A → Z Tutorial — Finding Real Bugs with the rhodawkai.com Toolkit

This is the short, record-it-once walkthrough that takes you from
zero to a submission-ready report.

You will:

1. Install the toolkit
2. Start a real, pinned AgentScope service locally as your authorized practice
   target (loopback-only: http://127.0.0.1:3028)
3. Compile a scope manifest and run a full scoped recon against it
4. Watch the fail-closed scope gates work (hunt refuses without a manifest)
5. Walk the 4-gate validate checklist + generate a HackerOne-format report

**Total runtime:** ~3 minutes. Recommended terminal width: ≥ 100 cols.

---

## Prerequisites

| Thing       | Why                                    | How                          |
|-------------|----------------------------------------|------------------------------|
| Python 3.11+ | Toolkit CLI is stdlib-only; the AgentScope lab SDK needs ≥ 3.11 | `python3 --version`          |
| `git`       | Cloning the repo                       | `git --version`              |
| `curl`      | Manual verification of each bug        | preinstalled on macOS/Linux  |
| **Optional**: `nuclei`, `httpx`, `ffuf`, `katana` | Speed up scanning when available | `./tools/external_arsenal.sh` |

The lab target installs into its own isolated venv (PEP 668-safe — the system
Python is never touched). The toolkit picks the strongest scanner available
and skips the rest gracefully.

---

## A. Install (30 sec)

```bash
git clone https://github.com/Rhodawk-AI/rhodawk-bounty-hunter.git
cd rhodawk-bounty-hunter
chmod +x install.sh && ./install.sh
```

That copies the skills, commands, and agents into `~/.claude/` so the slash
commands (`/recon`, `/hunt`, `/validate`, `/report`) show up next time you
open Claude Code.

## B. Verify the arsenal (15 sec)

```bash
bash rhodawk/tools/external_arsenal.sh
```

You'll see the **RHODAWK** banner, then a table of ~50 external tools with
their install status. Green rows are ready; red rows just print an install
hint. **Nothing red blocks the rest of the tutorial** — the toolkit works on
stdlib alone.

## C. Start the AgentScope lab target (30 sec)

In a **second terminal**, provision and launch the lab (first run installs
the pinned `agentscope==2.0.13` SDK into an isolated venv — needs network
once; Python ≥ 3.11 required):

```bash
./install_tools.sh --agentscope-lab   # provision only — isolated venv, PEP 668-safe
./lab/agentscope/start.sh             # or: python3 rhodawk/serve.py
```

Output:

```
[agentscope-lab] AgentScope 2.0.13 lab target on http://127.0.0.1:3028  (OpenAPI: /docs, spec: /openapi.json)
[agentscope-lab] authorized LOCAL target — loopback-only bind, data under .../lab/agentscope/data
```

Open `http://127.0.0.1:3028/docs` in your browser — the live **OpenAPI
(Swagger) UI** of the official AgentScope service. That's the target: a real,
pinned third-party service running on your own machine as the authorized
practice target.

> Bound to `127.0.0.1` only. Port `3028` by default — override with `--port N`
> or `AGENTSCOPE_PORT=N`; port `8080` is refused (`rhodawk proxy start` owns
> it). Docker alternative:
> `docker compose -f lab/agentscope/docker-compose.yml up -d --build`
> (host exposure stays `127.0.0.1`-only via the port mapping).

---

## D. Scope it, then recon it (60 sec)

Practice targets still need paperwork — even your own. Compile a scope
manifest for the lab, then run fast recon with the `host:port` pinning:

```bash
rhodawk scope-compile --domain '127.0.0.1' --handle agentscope-lab
rhodawk recon 127.0.0.1:3028 --fast
```

`scope-compile` writes the manifest plus a SHA-256-verified mirror:

```
[+] manifest: ~/.rhodawk/recon/agentscope-lab/scope/compiled_scope.json
[*] mirror:   ~/.rhodawk/scope/agentscope-lab_compiled_scope.json
[*] sha256:   e16cbaf01f846750…
```

`recon 127.0.0.1:3028 --fast` pins the hop-0 target (nmap treats `host:port`
as the pinned service) and writes `recon_truth.json` under
`~/.rhodawk/recon/127.0.0.1_3028/`. On an API target the OpenAPI spec IS the
attack-surface map — no robots.txt folklore needed:

```bash
curl -s http://127.0.0.1:3028/openapi.json | python3 -m json.tool | head -30
```

AgentScope 2.0.13 documents ~97 API paths (sessions, agents, messages,
knowledge bases, workspaces …) — exactly the inventory you would want in
hand before touching a real authorized program.

> Pro tip: for web (non-API) targets the recon engine extracts the same kind
> of surface via `katana` + `gau` + `waybackurls`. For real targets:
> ```bash
> bash rhodawk/tools/recon_engine.sh target.com
> ```

---

## E. See the fail-closed gates (30 sec)

The lab has **no planted bugs** — it is a real, hardened service. What it
gives you is a safe place to watch Rhodawk's fail-closed containment behave
exactly as it will on a real engagement. Try to hunt WITHOUT a scope
manifest first:

```bash
rhodawk hunt nonexistent.example --fast
```

Expected — the scan does not start:

```
[-] SCOPE BLOCK: no scope authority for hunt — the vuln scanner requires a
    compiled scope manifest, so the recon phase was NOT started
    (0 packets sent, 0 tools executed).
```

Now with the lab manifest from step D in place:

```bash
rhodawk hunt 127.0.0.1:3028 --fast
```

```
[*] Scope gate: compiled manifest verified (~/.rhodawk/recon/agentscope-lab/scope/compiled_scope.json)
```

That contrast is the whole containment contract in two commands: **no
manifest → zero packets; verified manifest → the scanner runs, rate-limited
to the ceiling exported from the manifest**. The same gates hold everywhere —
the SHA-256 scope manifest check, the loopback SSRF denylist, and the
3-plane enclave containment are never weakened for the lab (or for anything
else).

## F. Validate a finding — the 4-gate checklist

When your first real bug lands (from an authorized program — never from the
lab; there is nothing planted to find there), the validator turns a raw
finding into a submission-ready report:

```bash
python3 rhodawk/tools/validate.py --program agentscope-lab
```

The validator walks you through the **4-gate checklist** and **CVSS 3.1**
scoring. Honest answers or the report is trash:

| Gate          | Answer honestly                                                       |
|---------------|------------------------------------------------------------------------|
| Is it real?   | Reproduce it end-to-end before answering yes                           |
| In scope?     | Check the program policy — main webapp vs. exclusions                  |
| Exploitable?  | Impact beats mechanism: what can an attacker actually do?              |
| Not a dup?    | Search the program's Hacktivity / disclosed reports first              |
| Vuln type     | The program's taxonomy (e.g. "Sensitive Information Disclosure")       |
| Endpoint      | Full URL + parameter                                                   |

It writes a report skeleton (`findings/<vuln>-<endpoint>.md`) with CVSS
metrics already filled in.

## G. Generate the report (30 sec)

If you're inside Claude Code, the fastest path is the `/report` slash command —
it picks the right template (HackerOne / Bugcrowd / Intigriti / Immunefi),
applies the human-tone rules from `skills/report-writing/`, and outputs a
submission-ready markdown file:

```
/report
```

When asked, paste the skeleton from step F and tell it the program is
HackerOne. The output is **submission-ready** — title, summary, steps to
reproduce, impact, suggested fix, CVSS vector, and references.

If you prefer a one-shot CLI:

```bash
# Treat the skeleton as your draft; final polish happens in /report.
$EDITOR findings/sensitive-disclosure-env.md
```

---

## H. Tear down (5 sec)

```bash
# In the lab terminal:
Ctrl+C

# (Docker variant)
docker compose -f lab/agentscope/docker-compose.yml down
```

Lab state lives only under `lab/agentscope/data/` (gitignored — the SQLite db
and agent workspaces). Remove it any time with `./uninstall_tools.sh` or
`rm -rf lab/agentscope/data`; re-run `./lab/agentscope/start.sh` whenever you
want to repeat the walkthrough.

---

## Recap — the 6-step loop you'll use on real targets

```
1.  /scope <program>          # confirm what you're allowed to touch
2.  /recon target.com         # subdomain + URL surface
3.  /hunt target.com          # vuln scanner over the recon output
4.  /validate                 # 4-gate checklist + CVSS
5.  /report                   # H1/Bugcrowd-ready submission
6.  /remember                 # log the finding to hunt memory
```

Same banner, same workflow line, every step.

## Where to go next

- `bash rhodawk/tools/external_arsenal.sh --install-hint <tool>` to add scanners
  the lab walkthrough skipped (nuclei, ffuf, dalfox — see the install table).
- `/scope-aggregate <program>` to pull every in-scope asset across H1,
  Bugcrowd, Intigriti, YWH, and Immunefi in one shot.
- `skills/bb-methodology/SKILL.md` for the 5-phase hunting workflow
  to use between sessions.

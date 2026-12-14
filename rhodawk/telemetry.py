#!/usr/bin/env python3
"""
telemetry.py — append-only token/USD-cost ledger + <$5/day budget gate
(v2.3.0, Pillar A).

What this module guarantees
───────────────────────────
* Every LLM call (agent turns, brain phases, validation, chain) appends ONE
  JSONL row to ``$RHODAWK_HOME/telemetry/<target_slug>/token_ledger.jsonl`` —
  0700 directory, 0600 file, ``fcntl.flock``-serialized atomic appends.
* Cost math is deterministic: built-in per-provider pricing table
  (``MODEL_PRICING_PER_1M``), user overrides via
  ``$RHODAWK_HOME/pricing_overrides.json``, and a ``ceil(len/4)`` fallback
  estimate (``usage_estimated: true``) when a provider omits usage.
* The pre-turn budget circuit breaker compares rolling 24h spend for the
  target (plus the current run's spend) against ``max_cost_usd`` (default
  $5.00/day, ``--max-cost-usd`` / ``RHODAWK_MAX_DAILY_COST_USD``) and raises
  :class:`BudgetExceededError` BEFORE the over-budget LLM call is sent.

All state lives strictly under ``$RHODAWK_HOME`` — never CWD, never
site-packages.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from rhodawk._compat import get_env
except ImportError:  # flat / script execution — resolve package dir
    import os as _compat_os, sys as _compat_sys
    _compat_dir = _compat_os.path.abspath(__file__)
    for _ in range(1):
        _compat_dir = _compat_os.path.dirname(_compat_dir)
    if _compat_dir not in _compat_sys.path:
        _compat_sys.path.insert(0, _compat_dir)
    from _compat import get_env  # noqa: F401

# ── Pricing table ────────────────────────────────────────────────────────────
# USD per 1,000,000 tokens as (input, output). These are DEFAULT ESTIMATES for
# budget-gating purposes only — providers change prices constantly and model
# variants differ, so every row is overridable via
# $RHODAWK_HOME/pricing_overrides.json:
#   {"provider": [in, out]}            e.g. {"deepseek": [0.27, 1.10]}
#   {"provider:model": [in, out]}      e.g. {"openai:gpt-4o": [2.50, 10.00]}
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "ollama": (0.0, 0.0),          # local runtime — $0 by definition
    "nvidia": (0.6, 0.6),          # NIM estimate (varies per model)
    "deepseek": (0.27, 1.10),
    "groq": (0.59, 0.79),
    "openrouter": (1.0, 3.0),      # router midpoint estimate
    "claude": (3.0, 15.0),         # Sonnet-class
    "openai": (2.5, 10.0),         # gpt-4o class
    "gemini": (1.25, 10.0),
    "mistral": (2.0, 6.0),
    "cerebras": (2.5, 3.5),
    "kimi": (0.6, 2.5),
    "together": (0.88, 0.88),
    "perplexity": (1.0, 1.0),
    "grok": (3.0, 15.0),
    "orcarouter": (2.5, 10.0),
    "requesty": (3.0, 15.0),
    "litellm": (2.5, 10.0),
}
# Any provider missing from the table bills at this conservative default so
# unknown models still count against the budget.
DEFAULT_PRICING_PER_1M: tuple[float, float] = (1.0, 3.0)

# Default daily hard budget per target.
DEFAULT_MAX_DAILY_COST_USD = 5.00
# Ledgers older than this are ignored by the 24h rolling window query.
ROLLING_WINDOW_HOURS = 24

_LEDGER_FILENAME = "token_ledger.jsonl"


class BudgetExceededError(RuntimeError):
    """Raised BEFORE an LLM call when 24h target spend + current run spend
    has reached ``max_cost_usd``. Halts the run cleanly (exit 4) — never
    mid-call, never after the over-budget request was sent."""


def estimate_tokens(text: str) -> int:
    """Deterministic token estimate: ceil(len(chars) / 4).

    The single fallback estimator used across the ledger, the agent loop and
    brain.py when a provider omits usage data (flagged
    ``usage_estimated=True`` downstream). Mirrored in
    agent_providers.estimate_tokens so the provider adapter stays
    dependency-free."""
    if not text:
        return 0
    return math.ceil(len(str(text)) / 4)


def format_cost_usd(value: float) -> str:
    """Human USD amount for banners/reports: 2 decimals normally, but small
    non-zero costs (< $0.01) get up to 6 decimals so a tiny spend or a
    micro-budget (--max-cost-usd 0.000001) never renders as $0.00.

    Fix 5 (v2.3.0): the BUDGET_HALTED banner used ``:.4f`` / ``:.2f`` and
    showed $0.0000 / $0.00 for a real $0.0063 spend against a $0.000001
    threshold."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        v = 0.0
    if 0 < abs(v) < 0.01:
        text = f"{v:.6f}".rstrip("0")
        if text.endswith("."):
            text += "00"
        return f"${text}"
    return f"${v:.2f}"


def data_home() -> Path:
    """``$RHODAWK_HOME`` (default ``~/.rhodawk``) — the ONLY state root."""
    env = (get_env("RHODAWK_HOME") or "").strip()
    return Path(env).expanduser() if env else Path.home() / ".rhodawk"


def target_slug(target: str) -> str:
    """Filesystem-safe ledger bucket name for a target (host_port style)."""
    raw = str(target or "unknown").strip()
    if not raw:
        return "unknown"
    raw = raw.removeprefix("http://").removeprefix("https://")
    raw = re.split(r"[/?#]", raw, maxsplit=1)[0]
    raw = raw.split("@")[-1]
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._") or "unknown"
    return slug[:120]


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:  # noqa: BLE001
        return None


def load_pricing_overrides(home: Path | str | None = None) -> dict[str, tuple[float, float]]:
    """Load user pricing overrides: ``{"provider" | "provider:model": [in,out]}``."""
    root = Path(home) if home else data_home()
    path = root / "pricing_overrides.json"
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:  # noqa: BLE001 - overrides are optional
        return {}
    out: dict[str, tuple[float, float]] = {}
    if isinstance(data, dict):
        for key, val in data.items():
            try:
                if isinstance(val, (list, tuple)) and len(val) == 2:
                    out[str(key)] = (float(val[0]), float(val[1]))
            except (TypeError, ValueError):
                continue
    return out


def compute_cost_usd(
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
    home: Path | str | None = None,
) -> float:
    """Deterministic USD estimate for one LLM call.

    Pricing precedence: ``pricing_overrides.json["provider:model"]`` >
    ``["provider"]`` > ``MODEL_PRICING_PER_1M[provider]`` > default. Cached
    prompt tokens are billed at the input rate like the rest of the prompt
    (conservative for budget gating); the raw count is still recorded so
    reports can subtract it later."""
    provider = (provider or "unknown").lower()
    overrides = load_pricing_overrides(home)
    key_model = f"{provider}:{model}" if model else provider
    pricing = (
        overrides.get(key_model)
        or overrides.get(provider)
        or MODEL_PRICING_PER_1M.get(provider)
        or DEFAULT_PRICING_PER_1M
    )
    in_rate, out_rate = float(pricing[0]), float(pricing[1])
    cost = (max(0, int(prompt_tokens)) * in_rate
            + max(0, int(completion_tokens)) * out_rate) / 1_000_000.0
    # Never report negative or absurd float artifacts.
    return round(max(0.0, cost), 6)


class TokenLedger:
    """Append-only JSONL cost ledger for one target slug.

    Layout: ``$RHODAWK_HOME/telemetry/<target_slug>/token_ledger.jsonl``
    (0700 dir, 0600 file, flock-serialized appends)."""

    def __init__(self, target_slug_or_target: str, home: Path | str | None = None):
        self.slug = target_slug(target_slug_or_target)
        self.home = Path(home) if home else data_home()
        self.dir = self.home / "telemetry" / self.slug
        self.path = self.dir / _LEDGER_FILENAME

    # ── persistence ──────────────────────────────────────────────────────

    def _ensure_file(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        # 0700 on BOTH the telemetry root and the per-target bucket.
        try:
            os.chmod(self.dir.parent, 0o700)
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def append(
        self,
        *,
        run_id: str,
        target: str,
        component: str,
        provider: str,
        model: str,
        tier: str = "workhorse",
        turn: int = 0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cached_tokens: int = 0,
        usage_estimated: bool = False,
        latency_ms: int = 0,
        ts_utc: str | None = None,
        error: str | None = None,
    ) -> dict:
        """Compute cost, serialize with flock, append one JSON row, and
        return the row as written (with cumulative fields).

        BUG-007 (v2.3.3 QA): ``error`` marks a FAILED LLM call (HTTP 4xx/5xx,
        SSL/connection error, timeout, empty error payload). Failed calls are
        still recorded (observability) but with ``estimated_cost_usd: 0.0``
        — an outage must never accrue billable spend, so a transient provider
        failure can no longer trip the pre-turn $5/day budget breaker
        prematurely. Failed rows carry an ``error`` field; successful rows
        keep the exact previous schema (no ``error`` key)."""
        self._ensure_file()
        cost = 0.0 if error else compute_cost_usd(
            provider, model, prompt_tokens, completion_tokens,
            cached_tokens, home=self.home)
        ts = ts_utc or now_utc().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        with open(self.path, "a", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                run_cost = self._scan_spend(run_id=run_id)
                day_cost = self._scan_spend(target_slug=self.slug, window_hours=ROLLING_WINDOW_HOURS)
                row = {
                    "ts_utc": ts,
                    "run_id": run_id,
                    "target": target,
                    "component": component,       # agent | brain | validate | chain
                    "provider": provider,
                    "model": model,
                    "tier": tier,                 # workhorse | reasoning
                    "turn": int(turn),
                    "prompt_tokens": int(prompt_tokens),
                    "completion_tokens": int(completion_tokens),
                    "cached_tokens": int(cached_tokens),
                    "usage_estimated": bool(usage_estimated),
                    "estimated_cost_usd": cost,
                    "cumulative_run_cost_usd": round(run_cost + cost, 6),
                    "cumulative_24h_target_cost_usd": round(day_cost + cost, 6),
                    "latency_ms": int(latency_ms),
                }
                if error:
                    row["error"] = str(error)
                fh.write(json.dumps(row, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return row

    # ── queries ──────────────────────────────────────────────────────────

    def _rows(self) -> list[dict]:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                out = []
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                return out
        except OSError:
            return []

    def _scan_spend(self, run_id: str | None = None,
                    target_slug: str | None = None,
                    window_hours: int | None = None,
                    now: datetime | None = None) -> float:
        """Sum estimated_cost_usd over the matching rows (this run and/or the
        rolling 24h window). All scans run INSIDE the caller's flock when
        invoked from append(); standalone callers see a consistent-enough
        snapshot for gating purposes."""
        rows = self._rows()
        cutoff = None
        if window_hours is not None:
            base = now or now_utc()
            cutoff = base - timedelta(hours=window_hours)
        total = 0.0
        for row in rows:
            if run_id is not None and row.get("run_id") != run_id:
                continue
            if target_slug is not None and target_slug != self.slug:
                continue
            if cutoff is not None:
                ts = _parse_ts(row.get("ts_utc", ""))
                if ts is None or ts < cutoff:
                    continue
            total += float(row.get("estimated_cost_usd") or 0.0)
        return round(total, 6)

    def query_24h_spend(self, now: datetime | None = None) -> float:
        """Rolling 24h spend for this target (the circuit-breaker window)."""
        return self._scan_spend(target_slug=self.slug,
                                window_hours=ROLLING_WINDOW_HOURS, now=now)

    def query_run_spend(self, run_id: str) -> float:
        return self._scan_spend(run_id=run_id)

    def check_budget(self, max_cost_usd: float, current_run_cost: float = 0.0,
                     now: datetime | None = None) -> tuple[bool, float]:
        """Return (within_budget, spent_24h). Spent includes the rolling 24h
        window PLUS the current run's spend so a long-lived run cannot hide
        past the window edge."""
        spent = round(self.query_24h_spend(now=now) + max(0.0, current_run_cost), 6)
        return (spent < max_cost_usd, spent)

    def assert_budget(self, max_cost_usd: float, current_run_cost: float = 0.0,
                      now: datetime | None = None) -> float:
        """Raise BudgetExceededError when over budget; return spent_24h."""
        ok, spent = self.check_budget(max_cost_usd, current_run_cost, now)
        if not ok:
            err = BudgetExceededError(
                f"24h spend for '{self.slug}' is {format_cost_usd(spent)} — "
                f"budget {format_cost_usd(max_cost_usd)} reached. Halting "
                f"BEFORE the next LLM call (no over-budget request was sent). "
                f"Raise --max-cost-usd or wait for the rolling 24h window "
                f"to drain.")
            # Fix 5 (v2.3.0): carry the REAL rolling 24h numbers on the
            # exception so the BUDGET_HALTED banner can print them — the
            # run-scoped run_cost_usd is $0.0000 when prior 24h spend (not
            # this run) tripped the breaker.
            err.spent_24h = spent
            err.budget_limit = float(max_cost_usd)
            err.target_slug = self.slug
            raise err
        return spent

    def summary(self, days: int = 1, now: datetime | None = None) -> dict:
        """Aggregate report for `rhodawk telemetry`."""
        base = now or now_utc()
        cutoff = base - timedelta(days=max(1, int(days)))
        rows = [r for r in self._rows()
                if (ts := _parse_ts(r.get("ts_utc", ""))) and ts >= cutoff]
        totals = {
            "target": self.slug,
            "window_days": int(days),
            "turns": len(rows),
            "prompt_tokens": sum(int(r.get("prompt_tokens") or 0) for r in rows),
            "completion_tokens": sum(int(r.get("completion_tokens") or 0) for r in rows),
            "cached_tokens": sum(int(r.get("cached_tokens") or 0) for r in rows),
            "estimated_usage_rows": sum(1 for r in rows if r.get("usage_estimated")),
            "estimated_cost_usd": round(sum(float(r.get("estimated_cost_usd") or 0.0)
                                            for r in rows), 6),
            "runs": len({r.get("run_id") for r in rows}),
            "by_component": {},
            "by_provider": {},
        }
        for r in rows:
            comp = r.get("component") or "unknown"
            prov = r.get("provider") or "unknown"
            totals["by_component"][comp] = round(
                totals["by_component"].get(comp, 0.0)
                + float(r.get("estimated_cost_usd") or 0.0), 6)
            totals["by_provider"][prov] = round(
                totals["by_provider"].get(prov, 0.0)
                + float(r.get("estimated_cost_usd") or 0.0), 6)
        totals["avg_cost_per_turn_usd"] = round(
            totals["estimated_cost_usd"] / totals["turns"], 6) if totals["turns"] else 0.0
        totals["within_budget"] = totals["estimated_cost_usd"] < DEFAULT_MAX_DAILY_COST_USD
        totals["budget_status"] = ("WITHIN_BUDGET" if totals["within_budget"]
                                   else "OVER_BUDGET")
        totals["daily_budget_usd"] = DEFAULT_MAX_DAILY_COST_USD
        return totals


def summarize(home: Path | str | None = None, target: str | None = None,
              days: int = 1, include_all: bool = False) -> dict:
    """Aggregate telemetry across targets (or one target) for the CLI.

    Zero-turn ledgers (a directory created before the first row landed, or
    whose rows aged out of the window) are stale noise — excluded unless
    include_all is set."""
    root = (Path(home) if home else data_home()) / "telemetry"
    if not root.is_dir():
        return {"targets": [], "total_cost_usd": 0.0, "days": int(days)}
    slugs = [target_slug(target)] if target else sorted(p.name for p in root.iterdir() if p.is_dir())
    targets = []
    for slug in slugs:
        ledger = TokenLedger(slug, home=home)
        if not ledger.path.exists():
            continue
        summary = ledger.summary(days=days)
        if not include_all and not summary.get("turns"):
            continue
        targets.append(summary)
    return {
        "targets": targets,
        "total_cost_usd": round(sum(t["estimated_cost_usd"] for t in targets), 6),
        "days": int(days),
    }


def format_spend_line(target: str | None = None, days: int = 1,
                      home: Path | str | None = None) -> str | None:
    """One-line 24h spend summary for `rhodawk status` (None when no data)."""
    data = summarize(home=home, target=target, days=days, include_all=True)
    if not data["targets"]:
        return None
    total = data["total_cost_usd"]
    status = "WITHIN_BUDGET" if total < DEFAULT_MAX_DAILY_COST_USD else "OVER_BUDGET"
    parts = []
    for t in data["targets"][:3]:
        parts.append(f"{t['target']}: ${t['estimated_cost_usd']:.4f} ({t['turns']} turns)")
    suffix = f" (+{len(data['targets']) - 3} more)" if len(data["targets"]) > 3 else ""
    return (f"Token spend (last {days}d): ${total:.4f} [{status}] — "
            + "; ".join(parts) + suffix)

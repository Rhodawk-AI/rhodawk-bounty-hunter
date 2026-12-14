#!/usr/bin/env python3
"""
agent_providers.py — native multi-provider REST tool-calling client for
rhodawk-agent (v2.3.0, Pillar A).

Why this exists
───────────────
`rhodawk-agent` was hardcoded to the `ollama` Python package and crashed when
the package (or server) was missing, while `brain.py` / `rhodawk setup`
already support 13+ cloud providers via `$RHODAWK_HOME/config.json`. This
module gives the ReAct loop ONE clean, stdlib + `requests` adapter that speaks
the native tool-calling dialect of every configured provider:

  * OpenAI-compatible `/chat/completions` (`tools` / `tool_calls`):
      nvidia (NIM), openai, openrouter, groq, deepseek, grok, cerebras,
      mistral, litellm, orcarouter, requesty, together, perplexity, kimi,
      plus any custom ``--base-url``.
  * Ollama: native ``POST /api/chat`` over HTTP (tool calling, usage counts)
      — the `ollama` pip package is NO LONGER REQUIRED.
  * Anthropic: native ``POST /v1/messages`` (``tools`` / ``tool_use`` /
      ``tool_result`` blocks).
  * Google: native ``generateContent`` (``functionDeclarations`` /
      ``functionCall`` / ``functionResponse``).

Resilience
──────────
  * Reasoning models (NVIDIA Nemotron / DeepSeek-R1) legitimately return
    ``content: null`` alongside ``reasoning_content`` + ``tool_calls`` — every
    adapter normalizes that instead of crashing.
  * Bounded exponential backoff + jitter on HTTP 429 / 502 / 503 / 504,
    honoring ``Retry-After`` when the provider sends it.
  * Every reply is normalized into typed dataclasses (``TokenUsage`` /
    ``AgentTurnResponse``) so the ReAct loop, the telemetry ledger and the
    budget circuit breaker never see provider-specific shapes.

Provider/model/key resolution mirrors brain.py's contract:
``BRAIN_PROVIDER`` / ``RHODAWK_PROVIDER`` env → saved `$RHODAWK_CONFIG_FILE`
(or ``$RHODAWK_HOME/config.json``) ``provider`` + ``models`` keys → API keys
read from the env var, ``env.lower()``, or ``f"{provider}_api_key"`` config
keys. The client NEVER assumes Ollama when a cloud provider is configured.

No heavy SDK dependencies — `requests` only (core wheel stays clean; see
tests/check_wheel_clean.py).
"""

from __future__ import annotations

import json
import math
import os
import random
import re
import time
from dataclasses import dataclass, field
from typing import Any

try:
    import requests
    _REQUESTS_OK = True
except ImportError:  # pragma: no cover - core wheel always ships requests
    requests = None
    _REQUESTS_OK = False

# ── Provider registry ────────────────────────────────────────────────────────

# Aliases accepted on the CLI / config, mirroring brain.py's NIM alias map.
PROVIDER_ALIASES = {
    "nim": "nvidia",
    "nvidia-nim": "nvidia",
    "nvidia_nim": "nvidia",
    "xai": "grok",
    "google": "gemini",
}

# OpenAI-compatible providers → default REST base URLs (override with
# --base-url, the provider's saved ``*_base_url`` config key, or env).
OPENAI_COMPAT_BASE_URLS = {
    "nvidia": "https://integrate.api.nvidia.com/v1",
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq": "https://api.groq.com/openai/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "grok": "https://api.x.ai/v1",
    "cerebras": "https://api.cerebras.ai/v1",
    "mistral": "https://api.mistral.ai/v1",
    "together": "https://api.together.xyz/v1",
    "perplexity": "https://api.perplexity.ai",
    "kimi": "https://api.moonshot.cn/v1",
    "litellm": "http://localhost:4000/v1",
    "orcarouter": "https://api.orcarouter.ai/v1",
    "requesty": "https://router.requesty.ai/v1",
}

# Providers that need a dedicated (non-OpenAI) REST dialect.
NATIVE_PROVIDERS = ("ollama", "claude", "gemini", "gemini-oauth", "antigravity")

# All provider names the CLI/config may legally name.
KNOWN_PROVIDERS = sorted(set(OPENAI_COMPAT_BASE_URLS) | set(NATIVE_PROVIDERS))

# API key env var per provider — mirrors brain.LLMClient.PROVIDER_KEY_ENV.
PROVIDER_KEY_ENV = {
    "nvidia": "NVIDIA_API_KEY",
    "openai": "OPENAI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "groq": "GROQ_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "grok": "XAI_API_KEY",
    "cerebras": "CEREBRAS_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "together": "TOGETHER_API_KEY",
    "perplexity": "PERPLEXITY_API_KEY",
    "kimi": "MOONSHOT_API_KEY",
    "litellm": "LITELLM_API_KEY",
    "orcarouter": "ORCAROUTER_API_KEY",
    "requesty": "REQUESTY_API_KEY",
    "claude": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "gemini-oauth": None,      # OAuth-proxied; no static key
    "antigravity": None,
    "ollama": None,            # local runtime; no key
}

# Sensible default models when config.json / CLI give none. Mirrors
# brain.LLMClient.DEFAULT_MODELS where the two layers overlap.
DEFAULT_MODELS = {
    "nvidia": "nvidia/nemotron-3-ultra-550b-a55b",
    "openai": "gpt-4o",
    "openrouter": "anthropic/claude-sonnet-4.6",
    "groq": "openai/gpt-oss-20b",
    "deepseek": "deepseek-v4-flash",
    "grok": "grok-4.5",
    "cerebras": "llama3.3-70b",
    "mistral": "mistral-large-latest",
    "together": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
    "perplexity": "sonar-pro",
    "kimi": "moonshot-v1-128k",
    "litellm": "gpt-4o",
    "orcarouter": "openai/gpt-4o",
    "requesty": "anthropic/claude-sonnet-4-6",
    "claude": "claude-sonnet-4-6",
    "gemini": "gemini-3.8-flash-high",
    "gemini-oauth": "gemini-3.8-flash-high",
    "antigravity": "gemini-3.8-flash-high",
}

RETRYABLE_STATUS = {429, 502, 503, 504}
MAX_RETRY_SLEEP_SECS = 30.0


class ProviderError(RuntimeError):
    """Raised for configuration / auth / provider-protocol failures.

    The message is always actionable — it names the env var, config key or
    command that fixes the problem, so `rhodawk-agent` can print ONE line and
    exit instead of a traceback."""


@dataclass
class TokenUsage:
    """Normalized per-turn token usage (never provider-specific)."""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    usage_estimated: bool = False


@dataclass
class AgentTurnResponse:
    """One normalized LLM turn, identical shape across all providers."""
    text: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    # Each entry: {"id": str, "name": str, "arguments": dict}
    usage: TokenUsage = field(default_factory=TokenUsage)
    provider: str = ""
    model: str = ""
    latency_ms: int = 0
    raw: Any = None


def estimate_tokens(text: str) -> int:
    """Deterministic token estimate: ceil(len(chars) / 4).

    Used only when a provider omits usage data (flagged
    ``usage_estimated=True`` downstream)."""
    if not text:
        return 0
    return math.ceil(len(str(text)) / 4)


def _normalize_provider_name(name: str | None) -> str | None:
    if not name:
        return name
    p = str(name).strip().lower()
    return PROVIDER_ALIASES.get(p, p)


def _saved_config_value(cfg: dict, provider: str, env_name: str) -> str:
    """Read a saved key/base-url from config.json the same way brain.py does:
    the uppercase env-name key, its lowercase form, or ``f"{provider}_api_key"``."""
    for key in (env_name, env_name.lower(), f"{provider}_api_key"):
        val = cfg.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        # base-url style lookups (non-key fields) accept any string
        if isinstance(val, str) and val.strip() == "" and key == env_name:
            continue
    return ""


def load_saved_config(config_path: str | None = None) -> dict:
    """Load `$RHODAWK_CONFIG_FILE` (default `$RHODAWK_HOME/config.json`).

    Never raises — a missing/corrupt config simply yields {}."""
    path = config_path or os.environ.get("RHODAWK_CONFIG_FILE", "").strip()
    if not path:
        home = os.environ.get("RHODAWK_HOME", "").strip() or os.path.expanduser("~/.rhodawk")
        path = os.path.join(home, "config.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001 - config is optional
        return {}


def resolve_provider_config(
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    config_path: str | None = None,
) -> dict:
    """Resolve provider / model / base_url / api_key with the brain.py
    precedence chain and ACTIONABLE errors:

      1. explicit CLI flags,
      2. ``RHODAWK_PROVIDER`` (then legacy ``BRAIN_PROVIDER``) env,
      3. saved config ``provider`` key,
      4. fall back to local ``ollama``.

    Returns ``{"provider", "model", "base_url", "api_key", "key_env"}``.
    Raises :class:`ProviderError` when a cloud provider is named but has no
    usable API key (never silently falls back to Ollama)."""
    cfg = load_saved_config(config_path)
    name = _normalize_provider_name(
        provider
        or os.environ.get("RHODAWK_PROVIDER", "").strip()
        or os.environ.get("BRAIN_PROVIDER", "").strip()
        or cfg.get("provider")
    )
    if not name:
        # No provider anywhere: local-first default. The server probe happens
        # at preflight; this is NOT a silent cloud fallback.
        name = "ollama"

    if name == "ollama":
        models_cfg = cfg.get("models") if isinstance(cfg.get("models"), dict) else {}
        resolved_model = (
            model
            or os.environ.get("BRAIN_MODEL", "").strip()
            or models_cfg.get("ollama")
            or ""
        )
        return {
            "provider": "ollama",
            "model": resolved_model,
            "base_url": base_url or os.environ.get("OLLAMA_HOST", "http://localhost:11434"),
            "api_key": "",
            "key_env": None,
        }

    key_env = PROVIDER_KEY_ENV.get(name, "")
    if name not in KNOWN_PROVIDERS:
        raise ProviderError(
            f"Unknown provider '{name}'. Known providers: {', '.join(KNOWN_PROVIDERS)}. "
            f"Set --provider to one of them or fix the provider key in "
            f"$RHODAWK_CONFIG_FILE."
        )

    api_key = ""
    if key_env:
        api_key = os.environ.get(key_env, "").strip()
        if not api_key:
            # brain.py contract: saved config may store the key under the
            # uppercase env name, its lowercase form, or f"{provider}_api_key".
            api_key = _saved_config_value(cfg, name, key_env)
        if not api_key:
            raise ProviderError(
                f"Provider '{name}' is selected but no API key is configured. "
                f"Fix: export {key_env}=<key>  OR  run `rhodawk setup --provider {name}`."
            )

    models_cfg = cfg.get("models") if isinstance(cfg.get("models"), dict) else {}
    resolved_model = model or models_cfg.get(name) or DEFAULT_MODELS.get(name)
    if not resolved_model:
        raise ProviderError(
            f"Provider '{name}' has no model configured. Fix: pass --model  OR  "
            f"run `rhodawk setup` / set models.{name} in $RHODAWK_CONFIG_FILE."
        )

    # base_url precedence: CLI flag > saved config > registry default.
    saved_base = ""
    for key in (f"{name}_base_url", f"{name.upper()}_BASE_URL"):
        saved_base = str(cfg.get(key) or "").strip()
        if saved_base:
            break
    if name == "nvidia":  # brain.py honors NVIDIA_NIM_BASE_URL for NIM
        saved_base = (
            saved_base
            or os.environ.get("NVIDIA_NIM_BASE_URL", "").strip()
            or _saved_config_value(cfg, "nvidia", "NVIDIA_NIM_BASE_URL")
        )
    if name in ("gemini", "gemini-oauth", "antigravity"):
        resolved_base = base_url or saved_base or "https://generativelanguage.googleapis.com/v1beta"
    else:
        resolved_base = base_url or saved_base or OPENAI_COMPAT_BASE_URLS.get(name, "")

    return {
        "provider": name,
        "model": resolved_model,
        "base_url": resolved_base.rstrip("/"),
        "api_key": api_key,
        "key_env": key_env,
    }


# ── Message / tool schema translation helpers ────────────────────────────────

def _coerce_arguments(raw: Any) -> dict:
    """Tool-call arguments arrive as dict (Ollama/Gemini) or JSON string
    (OpenAI-compat/Anthropic). Normalize to dict, never raise."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {"_raw": raw}
        except Exception:  # noqa: BLE001
            return {"_raw": raw}
    return {}


def _text_of(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # Anthropic-style block lists
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))
        return "".join(parts)
    return str(content)


# Chat read-timeout resolution mirrors brain.py's precedence chain.
HTTP_TIMEOUT_DEFAULT_S = 120
HTTP_TIMEOUT_REASONING_FLOOR_S = 300
REASONING_MODEL_RE = re.compile(
    r"nemotron.*reasoning|ultra|r1|o1|thinking|omni", re.IGNORECASE)


def resolve_http_timeout(model: str | None = None,
                         config_path: str | None = None) -> float:
    """Resolve the chat POST read timeout like brain.py's chat contract.

    Precedence: $RHODAWK_BRAIN_TIMEOUT env → config.json ``brain_timeout``
    (then the legacy ``BRAIN_TIMEOUT`` spelling) → reasoning-model floor →
    default. ReadTimeout still gets the bounded backoff retry inside
    ``_request`` (max_retries), never an unbounded stall.
    """
    raw = os.environ.get("RHODAWK_BRAIN_TIMEOUT", "").strip()
    if not raw:
        cfg = load_saved_config(config_path)
        raw = str(cfg.get("brain_timeout") or cfg.get("BRAIN_TIMEOUT") or "").strip()
    if raw:
        try:
            explicit = float(raw)
        except (TypeError, ValueError):
            explicit = None
        if explicit is not None and explicit > 0:
            return explicit
    if model and REASONING_MODEL_RE.search(str(model).lower()):
        return float(max(HTTP_TIMEOUT_DEFAULT_S, HTTP_TIMEOUT_REASONING_FLOOR_S))
    return float(HTTP_TIMEOUT_DEFAULT_S)


class ToolCallingClient:
    """One provider-agnostic tool-calling client for the ReAct loop.

    HTTP transport goes through ``self.session`` (a ``requests.Session``);
    tests inject a fake session instead of spinning up real HTTP servers.
    """

    family: str = "openai-compat"  # overridden per provider in __init__

    def __init__(
        self,
        provider: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        config_path: str | None = None,
        timeout: float | None = None,
        max_retries: int = 4,
        session: Any = None,
    ):
        cfg = resolve_provider_config(provider, model, base_url, config_path)
        self.provider      = cfg["provider"]
        self.model         = cfg["model"]
        self.base_url      = cfg["base_url"]
        self.api_key       = cfg["api_key"]
        self.key_env       = cfg["key_env"]
        self.timeout       = (
            float(timeout) if timeout is not None
            else resolve_http_timeout(self.model, config_path)
        )
        self.max_retries   = max(1, int(max_retries))
        self.session       = session if session is not None else (
            requests.Session() if _REQUESTS_OK else None
        )
        if self.provider in ("ollama",):
            self.family = "ollama"
        elif self.provider in ("claude",):
            self.family = "anthropic"
        elif self.provider in ("gemini", "gemini-oauth", "antigravity"):
            self.family = "gemini"
        else:
            self.family = "openai-compat"
        if self.session is None:
            raise ProviderError(
                "The `requests` package is required for provider REST calls. "
                "Fix: pip install requests (it is a core dependency)."
            )

    # ── public API ───────────────────────────────────────────────────────

    def chat(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> AgentTurnResponse:
        """One normalized LLM turn. Raises ProviderError after bounded
        retries on transport / 5xx / 429 failures."""
        t0 = time.time()
        if self.family == "ollama":
            resp_raw, usage = self._chat_ollama(messages, tools, temperature, max_tokens)
        elif self.family == "anthropic":
            resp_raw, usage = self._chat_anthropic(messages, tools, temperature, max_tokens)
        elif self.family == "gemini":
            resp_raw, usage = self._chat_gemini(messages, tools, temperature, max_tokens)
        else:
            resp_raw, usage = self._chat_openai_compat(messages, tools, temperature, max_tokens)

        text, tool_calls = self._extract_content_and_tools(resp_raw)
        latency_ms = int((time.time() - t0) * 1000)
        if usage is None:
            usage = TokenUsage(
                prompt_tokens=estimate_tokens(self._prompt_chars(messages)),
                completion_tokens=estimate_tokens(text) + sum(
                    estimate_tokens(json.dumps(tc.get("arguments", {}))) for tc in tool_calls
                ),
                usage_estimated=True,
            )
        return AgentTurnResponse(
            text=text,
            tool_calls=tool_calls,
            usage=usage,
            provider=self.provider,
            model=self.model,
            latency_ms=latency_ms,
            raw=resp_raw,
        )

    def list_models(self) -> list[str]:
        """Best-effort model listing for `rhodawk-agent --list-models`.

        B6-04: the bare list swallowed connection/auth failures (the CLI then
        printed "Available models via <provider> (0):" and exited 0). Use
        list_models_detailed() when the failure reason must be surfaced."""
        models, _reason = self.list_models_detailed()
        return models

    def list_models_detailed(self) -> tuple[list[str], str | None]:
        """Return (models, failure_reason) — reason is None on success.

        B6-04: distinguishes a genuinely empty model list from an
        unreachable provider or an HTTP 401, so `--list-models` can exit
        non-zero with a clear error instead of pretending success."""
        try:
            if self.family == "ollama":
                status, body, _ = self._request(
                    "GET", f"{self.base_url}/api/tags", headers={}, payload=None)
                if status != 200:
                    return [], (f"provider returned HTTP {status} for "
                                f"{self.base_url}/api/tags")
                return ([m.get("name", "") for m in body.get("models", [])
                         if m.get("name")], None)
            if self.family == "gemini":
                status, body, _ = self._request(
                    "GET",
                    f"{self.base_url}/models",
                    headers={"x-goog-api-key": self.api_key},
                    payload=None,
                )
                if status != 200:
                    return [], (f"provider returned HTTP {status} for "
                                f"{self.base_url}/models (check the API key)")
                return ([m.get("name", "").removeprefix("models/")
                         for m in body.get("models", []) if m.get("name")], None)
            # openai-compat + anthropic both expose GET /models
            headers = self._auth_headers()
            status, body, _ = self._request("GET", f"{self.base_url}/models",
                                            headers=headers, payload=None)
            if status != 200:
                return [], (f"provider returned HTTP {status} for "
                            f"{self.base_url}/models (check the API key)")
            data = body.get("data", body.get("models", []))
            return ([m.get("id") or m.get("name", "") for m in data
                     if isinstance(m, dict)], None)
        except Exception as exc:  # noqa: BLE001 - listing is best-effort
            return [], str(exc)

    # ── HTTP core with bounded backoff ───────────────────────────────────

    def _auth_headers(self) -> dict:
        if self.family == "ollama":
            return {}
        if self.family == "anthropic":
            return {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
        if self.family == "gemini":
            return {"x-goog-api-key": self.api_key, "content-type": "application/json"}
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _request(self, method: str, url: str, headers: dict,
                 payload: dict | None, stream: bool = False) -> tuple[int, dict, dict]:
        """Single HTTP request → (status, parsed-json-or-{}, headers).

        Retries 429/502/503/504 with bounded exponential backoff + jitter,
        honoring Retry-After. Non-retryable failures raise ProviderError."""
        attempt = 0
        last_err = ""
        while attempt < self.max_retries:
            attempt += 1
            try:
                if method == "GET":
                    resp = self.session.get(url, headers=headers, timeout=self.timeout)
                else:
                    resp = self.session.post(url, json=payload, headers=headers,
                                             timeout=self.timeout, stream=stream)
            except Exception as exc:  # transport-level (ConnectionError, timeout)
                last_err = f"{type(exc).__name__}: {exc}"
                if attempt >= self.max_retries:
                    break
                time.sleep(self._backoff_sleep(attempt, None))
                continue
            if resp.status_code in RETRYABLE_STATUS:
                last_err = f"HTTP {resp.status_code}"
                if attempt >= self.max_retries:
                    break
                time.sleep(self._backoff_sleep(attempt, resp.headers.get("Retry-After")))
                continue
            if resp.status_code >= 400:
                detail = ""
                try:
                    detail = json.dumps(resp.json())[:300]
                except Exception:  # noqa: BLE001
                    detail = str(resp.text)[:300]
                raise ProviderError(
                    f"{self.provider} request failed: HTTP {resp.status_code} {detail}")
            try:
                return resp.status_code, resp.json(), dict(resp.headers or {})
            except Exception:  # noqa: BLE001
                return resp.status_code, {}, dict(resp.headers or {})
        raise ProviderError(
            f"{self.provider} request failed after {self.max_retries} attempts "
            f"(bounded exponential backoff): {last_err}")

    @staticmethod
    def _backoff_sleep(attempt: int, retry_after: str | None) -> float:
        """Bounded exponential backoff + jitter; Retry-After wins when valid."""
        if retry_after:
            try:
                return min(float(retry_after), MAX_RETRY_SLEEP_SECS)
            except (TypeError, ValueError):
                pass
        base = min(2 ** (attempt - 1), MAX_RETRY_SLEEP_SECS / 2)
        return min(base + random.uniform(0, 0.5), MAX_RETRY_SLEEP_SECS)

    # ── OpenAI-compatible family ─────────────────────────────────────────

    def _chat_openai_compat(self, messages, tools, temperature, max_tokens):
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "messages": [self._openai_message(m) for m in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if tools:
            payload["tools"] = [self._openai_tool(t) for t in tools]
        status, body, _ = self._request("POST", url, self._auth_headers(), payload)
        choices = body.get("choices") or []
        if not choices:
            raise ProviderError(f"{self.provider} returned no choices: {json.dumps(body)[:300]}")
        msg = choices[0].get("message") or {}
        # Reasoning models (NVIDIA Nemotron / DeepSeek-R1) legitimately return
        # `{"content": null, "reasoning_content": "...", "tool_calls": [...]}`.
        # Keep tool_calls; fall back to reasoning_content ONLY when there is no
        # content and no tool calls (same rule as brain.py:821-827).
        text = _text_of(msg.get("content"))
        if not text and not msg.get("tool_calls"):
            text = _text_of(msg.get("reasoning_content"))
        usage = self._openai_usage(body.get("usage") or {})
        # stash the raw assistant message for the loop's tool_calls path
        resp = {"message": msg, "usage": body.get("usage") or {}}
        return resp, usage

    @staticmethod
    def _openai_message(m: dict) -> dict:
        role = m.get("role", "user")
        if role == "assistant" and m.get("tool_calls"):
            return {
                "role": "assistant",
                "content": m.get("content") or None,
                "tool_calls": [
                    {
                        "id": tc.get("id") or f"call_{i}",
                        "type": "function",
                        "function": {
                            "name": tc["name"],
                            "arguments": json.dumps(tc.get("arguments", {})),
                        },
                    }
                    for i, tc in enumerate(m["tool_calls"])
                ],
            }
        if role == "tool":
            out = {"role": "tool", "content": str(m.get("content", ""))}
            if m.get("tool_call_id"):
                out["tool_call_id"] = m["tool_call_id"]
            if m.get("name"):
                out["name"] = m["name"]
            return out
        return {"role": role, "content": _text_of(m.get("content"))}

    @staticmethod
    def _openai_tool(spec: dict) -> dict:
        # TOOLS entries are already {"type":"function","function":{...}} —
        # pass through, but tolerate bare {"name","description","parameters"}.
        if spec.get("type") == "function" and "function" in spec:
            return spec
        return {
            "type": "function",
            "function": {
                "name": spec.get("name"),
                "description": spec.get("description", ""),
                "parameters": spec.get("parameters", {"type": "object", "properties": {}}),
            },
        }

    @staticmethod
    def _openai_usage(usage: dict) -> TokenUsage | None:
        if not usage:
            return None
        prompt = int(usage.get("prompt_tokens") or 0)
        completion = int(usage.get("completion_tokens") or 0)
        if prompt == 0 and completion == 0:
            return None
        cached = 0
        details = usage.get("prompt_tokens_details") or {}
        if isinstance(details, dict):
            cached = int(details.get("cached_tokens") or 0)
        return TokenUsage(prompt_tokens=prompt, completion_tokens=completion,
                          cached_tokens=cached, usage_estimated=False)

    # ── Ollama native /api/chat ──────────────────────────────────────────

    def _chat_ollama(self, messages, tools, temperature, max_tokens):
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [self._ollama_message(m) for m in messages],
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_ctx": 16384,
                "num_predict": max_tokens,
            },
        }
        if tools:
            payload["tools"] = [self._openai_tool(t) for t in tools]
        status, body, _ = self._request("POST", url, {}, payload)
        if status != 200:
            raise ProviderError(f"ollama chat failed: HTTP {status}")
        msg = body.get("message") or {}
        if body.get("error"):
            raise ProviderError(f"ollama chat error: {body['error']}")
        prompt_n = int(body.get("prompt_eval_count") or 0)
        eval_n = int(body.get("eval_count") or 0)
        usage = None
        if prompt_n or eval_n:
            usage = TokenUsage(prompt_tokens=prompt_n, completion_tokens=eval_n,
                               usage_estimated=False)
        return {"message": msg}, usage

    @staticmethod
    def _ollama_message(m: dict) -> dict:
        role = m.get("role", "user")
        if role == "assistant" and m.get("tool_calls"):
            return {
                "role": "assistant",
                "content": _text_of(m.get("content")) or None,
                "tool_calls": [
                    {"function": {"name": tc["name"],
                                  "arguments": _coerce_arguments(tc.get("arguments"))}}
                    for tc in m["tool_calls"]
                ],
            }
        if role == "tool":
            return {"role": "tool", "content": str(m.get("content", ""))}
        return {"role": role, "content": _text_of(m.get("content"))}

    # ── Anthropic /v1/messages ───────────────────────────────────────────

    def _chat_anthropic(self, messages, tools, temperature, max_tokens):
        url = f"{self.base_url.rstrip('/')}/v1/messages" \
            if not self.base_url.rstrip("/").endswith("/v1/messages") else self.base_url
        system, convo = self._anthropic_convo(messages)
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": convo,
        }
        if system:
            payload["system"] = system
        if tools:
            payload["tools"] = [
                {
                    "name": spec["function"]["name"] if "function" in spec else spec.get("name"),
                    "description": (spec["function"]["description"] if "function" in spec
                                    else spec.get("description", "")),
                    "input_schema": (spec["function"]["parameters"] if "function" in spec
                                     else spec.get("parameters",
                                                   {"type": "object", "properties": {}})),
                }
                for spec in tools
            ]
        status, body, _ = self._request("POST", url, self._auth_headers(), payload)
        if body.get("type") == "error":
            raise ProviderError(f"anthropic error: {json.dumps(body)[:300]}")
        usage = None
        u = body.get("usage") or {}
        if u:
            usage = TokenUsage(
                prompt_tokens=int(u.get("input_tokens") or 0),
                completion_tokens=int(u.get("output_tokens") or 0),
                cached_tokens=int((u.get("cache_read_input_tokens") or 0)),
                usage_estimated=False,
            )
        return {"content": body.get("content") or []}, usage

    @staticmethod
    def _anthropic_convo(messages):
        """OpenAI-ish canonical messages → Anthropic messages (+system).

        Consecutive tool-role messages are merged into ONE user turn with
        multiple tool_result blocks (Anthropic requires tool results to live
        in user turns)."""
        system_parts = []
        convo: list[dict] = []
        pending_results: list[dict] = []

        def flush_results():
            if pending_results:
                convo.append({"role": "user", "content": list(pending_results)})
                pending_results.clear()

        for m in messages:
            role = m.get("role", "user")
            if role == "system":
                system_parts.append(_text_of(m.get("content")))
                continue
            if role == "tool":
                pending_results.append({
                    "type": "tool_result",
                    "tool_use_id": m.get("tool_call_id") or m.get("name") or "tool",
                    "content": str(m.get("content", "")),
                })
                continue
            flush_results()
            if role == "assistant" and m.get("tool_calls"):
                blocks: list[dict] = []
                text = _text_of(m.get("content"))
                if text:
                    blocks.append({"type": "text", "text": text})
                for i, tc in enumerate(m["tool_calls"]):
                    blocks.append({
                        "type": "tool_use",
                        "id": tc.get("id") or f"toolu_{i}",
                        "name": tc["name"],
                        "input": _coerce_arguments(tc.get("arguments")),
                    })
                convo.append({"role": "assistant", "content": blocks})
            else:
                convo.append({"role": "user", "content": _text_of(m.get("content"))})
        flush_results()
        return "\n".join(system_parts), convo

    def _extract_anthropic(self, raw) -> tuple[str, list[dict], TokenUsage | None]:
        blocks = raw.get("content") or []
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        tool_calls = [
            {"id": b.get("id") or f"toolu_{i}", "name": b["name"],
             "arguments": _coerce_arguments(b.get("input"))}
            for i, b in enumerate(blocks) if b.get("type") == "tool_use"
        ]
        return text, tool_calls, None

    # ── Gemini generateContent ───────────────────────────────────────────

    def _chat_gemini(self, messages, tools, temperature, max_tokens):
        url = f"{self.base_url}/models/{self.model}:generateContent"
        system, contents = self._gemini_contents(messages)
        payload: dict = {
            "contents": contents,
            "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            decls = []
            for spec in tools:
                fn = spec.get("function", spec)
                decls.append({
                    "name": fn.get("name"),
                    "description": fn.get("description", ""),
                    "parameters": fn.get("parameters", {"type": "object", "properties": {}}),
                })
            payload["tools"] = [{"functionDeclarations": decls}]
        status, body, _ = self._request("POST", url, self._auth_headers(), payload)
        if body.get("error"):
            raise ProviderError(f"gemini error: {json.dumps(body)[:300]}")
        usage = None
        um = body.get("usageMetadata") or {}
        if um:
            usage = TokenUsage(
                prompt_tokens=int(um.get("promptTokenCount") or 0),
                completion_tokens=int(um.get("candidatesTokenCount") or 0),
                cached_tokens=int(um.get("cachedContentTokenCount") or 0),
                usage_estimated=False,
            )
        return {"candidates": body.get("candidates") or []}, usage

    @staticmethod
    def _gemini_contents(messages):
        system_parts = []
        contents: list[dict] = []
        pending_fn: list[dict] = []

        def flush_fn():
            if pending_fn:
                contents.append({"role": "user", "parts": list(pending_fn)})
                pending_fn.clear()

        for m in messages:
            role = m.get("role", "user")
            if role == "system":
                system_parts.append(_text_of(m.get("content")))
                continue
            if role == "tool":
                pending_fn.append({
                    "functionResponse": {
                        "name": m.get("name") or m.get("tool_call_id") or "tool",
                        "response": {"result": str(m.get("content", ""))},
                    }
                })
                continue
            flush_fn()
            if role == "assistant" and m.get("tool_calls"):
                parts: list[dict] = []
                text = _text_of(m.get("content"))
                if text:
                    parts.append({"text": text})
                for tc in m["tool_calls"]:
                    parts.append({"functionCall": {"name": tc["name"],
                                                   "args": _coerce_arguments(tc.get("arguments"))}})
                contents.append({"role": "model", "parts": parts})
            else:
                contents.append({"role": "user", "parts": [{"text": _text_of(m.get("content"))}]})
        flush_fn()
        return "\n".join(system_parts), contents

    def _extract_gemini(self, raw) -> tuple[str, list[dict], TokenUsage | None]:
        cands = raw.get("candidates") or []
        text = ""
        tool_calls: list[dict] = []
        if cands:
            parts = (cands[0].get("content") or {}).get("parts") or []
            texts = []
            for i, part in enumerate(parts):
                if "text" in part:
                    texts.append(part["text"])
                elif "functionCall" in part:
                    fc = part["functionCall"]
                    tool_calls.append({
                        "id": f"gemini_fc_{i}",
                        "name": fc.get("name", ""),
                        "arguments": _coerce_arguments(fc.get("args")),
                    })
            text = "".join(texts)
        return text, tool_calls, None

    # ── shared response normalization ────────────────────────────────────

    def _extract_content_and_tools(self, raw: dict) -> tuple[str, list[dict]]:
        """Return (text, tool_calls) from a family-specific raw payload.

        Reasoning models may send `content: null` WITH tool_calls — tool
        calls always win and empty content stays empty (never crashes)."""
        if self.family == "anthropic":
            text, tool_calls, _ = self._extract_anthropic(raw)
            return text, tool_calls
        if self.family == "gemini":
            text, tool_calls, _ = self._extract_gemini(raw)
            return text, tool_calls
        msg = raw.get("message") or {}
        tool_calls = []
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            name = fn.get("name") or tc.get("name") or ""
            if not name:
                continue
            tool_calls.append({
                "id": tc.get("id") or f"call_{i}",
                "name": name,
                "arguments": _coerce_arguments(fn.get("arguments", tc.get("arguments"))),
            })
        return _text_of(msg.get("content")), tool_calls

    @staticmethod
    def _prompt_chars(messages: list[dict]) -> str:
        return " ".join(_text_of(m.get("content")) for m in messages[-2:])

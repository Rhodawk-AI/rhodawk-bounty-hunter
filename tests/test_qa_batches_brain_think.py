"""QA Batches 1-5 (Issue 5, LLM half) — Ollama reasoning models vs the Gate.

Batch 5 ran validate/triage with Ollama qwen3-heretic:4b (CPU, <think>
tokens at ~1.3 tok/s). Three defects found at source level:

1. `_REASONING_MODEL_RE` had no qwen3 branch → the gate's completion budget
   stayed at 1,000 tokens and Ollama's num_predict truncated mid-`<think>`
   (a reasoning model routinely burns >1,000 tokens BEFORE the answer).
2. `_parse_gate_verdict` searched the RAW completion, so a verdict DRAFTED
   inside `<think>…</think>` ("VERDICT: DROP" mid-deliberation) outranked
   the final answer after `</think>`.
3. The truncated-completion retry (2× budget) only fired on the cloud path's
   finish_reason — the Ollama streaming path never sets it, so a `<think>`
   block that never closed (the truncation signature) never retried.
"""

import importlib
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG_DIR = str(REPO / "rhodawk")
if PKG_DIR not in sys.path:
    sys.path.insert(0, PKG_DIR)

brain = importlib.import_module("brain")


class TestReasoningModelBudget:
    def test_qwen3_models_get_4096_floor(self):
        # the exact Batch-5 model name
        assert brain._reasoning_token_budget(1000, "qwen3-heretic:4b") == 4096
        assert brain._reasoning_token_budget(1000, "qwen3:14b") == 4096
        assert brain._reasoning_token_budget(1000, "Qwen3-32B") == 4096

    def test_existing_reasoning_models_still_floored(self):
        assert brain._reasoning_token_budget(1000, "nemotron:8b") == 4096
        assert brain._reasoning_token_budget(1000, "deepseek-r1:14b") == 4096
        assert brain._reasoning_token_budget(1000, "qwq:32b") == 4096

    def test_non_reasoning_models_keep_base_budget(self):
        # qwen2.5 does NOT emit <think> — must not be swept into the floor
        assert brain._reasoning_token_budget(1000, "qwen2.5:14b") == 1000
        assert brain._reasoning_token_budget(1000, "llama3.1:8b") == 1000


class TestUnclosedThinkDetection:
    def test_unclosed_think_detected(self):
        assert brain._has_unclosed_think(
            "<think>\ndeliberating... VERDICT: DROP") is True

    def test_closed_think_not_flagged(self):
        assert brain._has_unclosed_think(
            "<think>reasoned</think>\nVERDICT: SUBMIT") is False

    def test_plain_text_not_flagged(self):
        assert brain._has_unclosed_think("VERDICT: CHAIN") is False


class TestThinkAwareVerdictParsing:
    def test_final_verdict_outranks_mid_think_draft(self):
        text = ("<think>\nMaybe DROP? Let me draft: VERDICT: DROP\n"
                "hmm, actually it passes all 7</think>\n"
                "GATE ANSWERS: Q1-Q7 YES\nVERDICT: SUBMIT")
        verdict, matched = brain._parse_gate_verdict(text)
        assert verdict == "SUBMIT", f"mid-think draft won: {matched!r}"

    def test_verdict_after_think_found(self):
        assert brain._parse_gate_verdict(
            "<think>no verdict drafted here</think>\nVERDICT: CHAIN")[0] \
            == "CHAIN"

    def test_truncated_mid_think_still_rescues_verdict(self):
        # budget died inside the deliberation after drafting a verdict on
        # its own line — the full-text fallback keeps SOMETHING instead of
        # UNKNOWN
        assert brain._parse_gate_verdict(
            "<think>\ndeliberation...\nVERDICT: DROP\nmore thoughts cut")[0] \
            == "DROP"

    def test_plain_completions_unchanged(self):
        assert brain._parse_gate_verdict("VERDICT: DROP")[0] == "DROP"
        assert brain._parse_gate_verdict("**VERDICT: SUBMIT**")[0] == "SUBMIT"
        assert brain._parse_gate_verdict("no verdict at all")[0] is None

    def test_nothing_verdict_like_untouched_by_think_split(self):
        assert brain._parse_gate_verdict(
            "<think>x</think>\nno verdict line here")[0] is None


class TestTriageRetryContract:
    def test_retry_condition_source_includes_unclosed_think(self):
        """The retry gate must treat an unclosed <think> as truncation —
        the Ollama path has no finish_reason to check."""
        src = (REPO / "rhodawk" / "brain.py").read_text(encoding="utf-8")
        assert "_has_unclosed_think(result)" in src
        assert src.index("_last_finish_reason") < src.index(
            "_has_unclosed_think(result)")

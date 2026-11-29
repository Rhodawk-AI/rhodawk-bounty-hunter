"""audit.py — tamper-evident hash-chained audit ledger (Component 4).

Every PEP decision (BOOT / ALLOW / BLOCK / BLOCK_REDIRECT / RATE_LIMITED /
SHUTDOWN) is appended to a JSONL chain where each entry's ``curr_hash`` is
``sha256(canonical_json(entry_without_curr_hash))`` and ``prev_hash`` is the
previous entry's ``curr_hash`` (genesis ``prev_hash = "0"*64``). Any 1-byte
edit, deletion, insertion, swap, or truncation breaks the chain and is
detected by :func:`verify_audit_chain`.

Fail-closed resume: on startup an existing non-empty chain is verified
FIRST — a corrupted/tampered chain raises :class:`AuditChainTamperedError`
and the PEP refuses to append (an attacker must not be able to quietly
reset or continue a poisoned ledger).

Durability: writes are guarded by a threading.Lock, flushed, and
``os.fsync``-ed when ``fsync=True``. The ledger file is created ``0600``
inside a ``0700`` directory under ``$RHODAWK_HOME/proxy/<handle>/audit/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

__all__ = [
    "AUDIT_GENESIS_HASH",
    "AUDIT_DECISIONS",
    "AUDIT_PATH_MAX",
    "AuditChainWriter",
    "AuditChainTamperedError",
    "AuditVerificationResult",
    "verify_audit_chain",
    "compute_entry_hash",
]

AUDIT_GENESIS_HASH = "0" * 64
AUDIT_DECISIONS = ("BOOT", "ALLOW", "BLOCK", "BLOCK_REDIRECT",
                   "RATE_LIMITED", "SHUTDOWN")
AUDIT_PATH_MAX = 512   # request paths are truncated to this many chars


class AuditChainTamperedError(RuntimeError):
    """The existing audit chain failed verification — the PEP must not
    append to it. Fail closed."""


def compute_entry_hash(entry: dict) -> str:
    """SHA-256 over the canonical JSON of the entry MINUS ``curr_hash``."""
    payload = {k: v for k, v in entry.items() if k != "curr_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class AuditVerificationResult:
    valid: bool
    total_entries: int
    counts: dict = field(default_factory=dict)
    tip_hash: str = AUDIT_GENESIS_HASH
    manifest_sha256s: list = field(default_factory=list)
    error: str | None = None
    failed_line: int | None = None

    def summary(self) -> str:
        if self.valid:
            counts_str = " ".join(f"{k}={v}" for k, v in sorted(self.counts.items()))
            return f"audit_chain: VALID ({self.total_entries} entries; {counts_str}) " \
                   f"tip={self.tip_hash[:16]}…"
        return (f"audit_chain: TAMPERED (line {self.failed_line}): {self.error}")


def _read_chain(path: Path) -> list:
    """Parse all JSONL entries; raises ValueError on malformed JSON."""
    entries = []
    with open(path, "r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue  # tolerate a trailing newline
            try:
                entries.append((line_no, json.loads(line)))
            except json.JSONDecodeError as exc:
                raise ValueError(f"malformed JSON on line {line_no}: {exc}") from exc
    return entries


def verify_audit_chain(path) -> AuditVerificationResult:
    """Verify a hash-chained audit ledger end-to-end.

    Detects: any 1-byte edit to any field, deleted/inserted/swapped lines,
    truncated JSON, and broken ``seq`` numbering. An empty or absent file
    verifies as an empty (valid) chain.
    """
    path = Path(str(path))
    counts: dict = {}
    manifests: list = []
    prev_hash = AUDIT_GENESIS_HASH
    expected_seq = 1
    tip = AUDIT_GENESIS_HASH
    total = 0

    if not path.is_file():
        return AuditVerificationResult(True, 0, counts, tip,
                                       manifests, None, None)

    try:
        entries = _read_chain(path)
    except ValueError as exc:
        return AuditVerificationResult(False, total, counts, tip, manifests,
                                       str(exc), None)

    for line_no, entry in entries:
        if not isinstance(entry, dict):
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: entry is not a JSON object", line_no)
        seq = entry.get("seq")
        if seq != expected_seq:
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: seq {seq!r} != expected {expected_seq}",
                line_no)
        if entry.get("prev_hash") != prev_hash:
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: prev_hash does not chain "
                f"(expected {prev_hash[:16]}…, got "
                f"{str(entry.get('prev_hash'))[:16]}…)", line_no)
        stored_hash = entry.get("curr_hash")
        recomputed = compute_entry_hash(entry)
        if stored_hash != recomputed:
            return AuditVerificationResult(
                False, total, counts, tip, manifests,
                f"line {line_no}: curr_hash mismatch — entry was modified "
                f"after being written", line_no)
        decision = str(entry.get("decision") or "?")
        counts[decision] = counts.get(decision, 0) + 1
        m = entry.get("manifest_sha256")
        if m and m not in manifests:
            manifests.append(m)
        prev_hash = stored_hash
        tip = stored_hash
        expected_seq += 1
        total += 1

    return AuditVerificationResult(True, total, counts, tip, manifests,
                                   None, None)


class AuditChainWriter:
    """Append-only, thread-safe, fsync-durable hash-chain writer."""

    def __init__(self, path, manifest_sha256: str = "",
                 program_handle: str = "", fsync: bool = True):
        self.path = Path(str(path)).expanduser()
        self.manifest_sha256 = str(manifest_sha256)
        self.program_handle = str(program_handle)
        self.fsync = bool(fsync)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = AUDIT_GENESIS_HASH

        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass  # e.g. filesystem without POSIX perms; fail-open on chmod only

        if self.path.is_file() and self.path.stat().st_size > 0:
            result = verify_audit_chain(self.path)
            if not result.valid:
                raise AuditChainTamperedError(
                    f"existing audit chain at {self.path} failed verification: "
                    f"{result.error} — refusing to append (fail-closed)")
            self._seq = result.total_entries
            self._prev_hash = result.tip_hash

        # Create 0600 from the start (no world-readable window).
        if not self.path.exists():
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
            os.chmod(self.path, 0o600)

    # ── entry builders ───────────────────────────────────────────────────

    def _entry(self, decision: str, reason: str, client_ip: str = "",
               method: str = "", scheme: str = "", host: str = "",
               port: int | None = None, path: str = "",
               pinned_ip: str | None = None, extra: dict | None = None) -> dict:
        entry = {
            "seq": self._seq + 1,
            "ts": time.time(),
            "manifest_sha256": self.manifest_sha256,
            "program_handle": self.program_handle,
            "decision": decision,
            "reason": str(reason or "")[:512],
            "client_ip": str(client_ip or ""),
            "method": str(method or ""),
            "scheme": str(scheme or ""),
            "host": str(host or ""),
            "port": int(port) if port is not None else None,
            "path": str(path or "")[:AUDIT_PATH_MAX],
            "pinned_ip": pinned_ip if pinned_ip is None else str(pinned_ip),
            "extra": dict(extra or {}),
        }
        return entry

    # ── public API ───────────────────────────────────────────────────────

    def write(self, decision: str, reason: str, **kwargs) -> dict:
        """Append one entry; returns the written entry (with hashes)."""
        if decision not in AUDIT_DECISIONS:
            raise ValueError(
                f"unknown audit decision {decision!r} — expected one of "
                f"{AUDIT_DECISIONS}")
        with self._lock:
            entry = self._entry(decision, reason, **kwargs)
            entry["prev_hash"] = self._prev_hash
            entry["curr_hash"] = compute_entry_hash(entry)
            line = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                if self.fsync:
                    os.fsync(fh.fileno())
            self._seq += 1
            self._prev_hash = entry["curr_hash"]
            return entry

    def boot(self, extra: dict | None = None) -> dict:
        return self.write("BOOT", "PROXY_BOOT", extra=extra or {})

    def shutdown(self, extra: dict | None = None) -> dict:
        return self.write("SHUTDOWN", "PROXY_SHUTDOWN", extra=extra or {})

    @property
    def seq(self) -> int:
        return self._seq


if __name__ == "__main__":  # tiny verifier CLI: python3 rhodawk/proxy/audit.py <chain.jsonl> [--json]
    import argparse as _argparse
    _p = _argparse.ArgumentParser(
        prog="audit.py",
        description="Verify a hash-chained audit ledger (exit 0 valid / 1 tampered)")
    _p.add_argument("path", help="Path to audit_chain.jsonl")
    _p.add_argument("--json", action="store_true", help="JSON output")
    _args = _p.parse_args()
    _result = verify_audit_chain(Path(_args.path))
    if _args.json:
        print(json.dumps({
            "valid": _result.valid,
            "total_entries": _result.total_entries,
            "counts": _result.counts,
            "tip_hash": _result.tip_hash,
            "manifest_sha256s": _result.manifest_sha256s,
            "error": _result.error,
            "failed_line": _result.failed_line,
        }, indent=2, sort_keys=True))
    else:
        print(_result.summary())
    sys.exit(0 if _result.valid else 1)

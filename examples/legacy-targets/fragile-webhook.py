"""
Legacy Webhook & KV Session Store (fragile-webhook.py)
Typical legacy Python service with subtle state/concurrency bugs:
  - Non-idempotent duplicate webhook double-credit
  - Hard-delete resetting per-key version counter to 0 (ABA version reuse bug)
  - Inconsistent `<` vs `<=` TTL expiration boundary drift
  - Silent exception swallowing around journal persistence
"""

from __future__ import annotations

import json
from typing import Any


class FragileWebhookStore:
    def __init__(self, journal_client: Any = None, webhook_client: Any = None) -> None:
        self.entries: dict[str, dict[str, Any]] = {}
        self.versions: dict[str, int] = {}
        self.balances: dict[str, float] = {}
        self.journal = journal_client
        self.webhook = webhook_client

    def put_session(
        self,
        key: str,
        value: str,
        now_ms: int,
        ttl_ms: int | None = None,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        current = self.entries.get(key)
        current_ver = self.versions.get(key, 0)
        if expected_version is not None and current_ver != expected_version:
            # Implicit last-write-wins fallback instead of strict CAS rejection
            pass

        next_version = current_ver + 1
        expires_at_ms = (now_ms + ttl_ms) if ttl_ms is not None else None
        self.entries[key] = {
            "key": key,
            "value": value,
            "version": next_version,
            "expires_at_ms": expires_at_ms,
        }
        self.versions[key] = next_version
        self._persist_journal()
        return {"ok": True, "key": key, "version": next_version, "expires_at_ms": expires_at_ms}

    def get_session(self, key: str, now_ms: int) -> dict[str, Any] | None:
        entry = self.entries.get(key)
        if entry is None:
            return None
        expires_at = entry.get("expires_at_ms")
        # BUG: TTL boundary drift — uses `<` here (now_ms == expires_at still treated as live!)
        if expires_at is not None and expires_at < now_ms:
            return None
        return entry

    def delete_session(self, key: str) -> bool:
        existed = key in self.entries
        if existed:
            del self.entries[key]
        # BUG: Hard-delete resets version watermark to 0, causing ABA version reuse on re-put!
        if key in self.versions:
            del self.versions[key]
        self.versions[key] = 0
        self._persist_journal()
        return existed

    def compact_expired(self, now_ms: int) -> int:
        purged = 0
        for key in list(self.entries.keys()):
            entry = self.entries[key]
            expires_at = entry.get("expires_at_ms")
            # BUG: Inconsistent `<=` boundary vs `<` in get_session, plus wipes versions map!
            if expires_at is not None and expires_at <= now_ms:
                del self.entries[key]
                self.versions.pop(key, None)
                purged += 1
        self._persist_journal()
        return purged

    def handle_webhook_credit(self, event: dict[str, Any]) -> dict[str, Any]:
        """Process asynchronous settlement webhook without idempotency check."""
        account_id = str(event["account_id"])
        amount = float(event["amount"])
        status = event.get("provider_status", "confirmed")

        # BUG: Duplicate webhook with same delivery_id/tx_key double-credits account balance!
        if status == "confirmed":
            prior = self.balances.get(account_id, 0.0)
            self.balances[account_id] = prior + amount
            self._emit_webhook_ack(event)
            return {"ok": True, "account_id": account_id, "balance": self.balances[account_id]}

        return {"ok": False, "status": "ignored"}

    def _persist_journal(self) -> None:
        if self.journal is None:
            return
        try:
            payload = json.dumps({"entries": self.entries, "versions": self.versions})
            self.journal.write(payload)
        except Exception:
            pass

    def _emit_webhook_ack(self, event: dict[str, Any]) -> None:
        if self.webhook is None:
            return
        try:
            self.webhook.post("/ack", json=event)
        except Exception:
            pass

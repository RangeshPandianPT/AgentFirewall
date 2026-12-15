from __future__ import annotations

import hashlib
import hmac
import json
from datetime import timezone
from typing import Any

from backend.app.schemas.audit import AuditChainVerificationResponse, AuditEvent

GENESIS_HASH = "sha256:" + ("0" * 64)


def compute_event_hash(
    *,
    payload: dict[str, Any],
    prev_event_hash: str,
    hmac_key: str | None = None,
) -> str:
    """Compute a deterministic HMAC-SHA256 (or SHA-256) digest over canonical event fields."""
    canonical_body = {
        **payload,
        "prev_event_hash": prev_event_hash,
    }
    encoded = json.dumps(
        canonical_body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    if hmac_key:
        digest = hmac.new(hmac_key.encode("utf-8"), encoded, hashlib.sha256).hexdigest()
        return f"hmac-sha256:{digest}"

    digest = hashlib.sha256(encoded).hexdigest()
    return f"sha256:{digest}"


def event_to_hashable_payload(event: AuditEvent) -> dict[str, Any]:
    """Extract the canonical hashable fields from an AuditEvent."""
    ts = event.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)

    return {
        "seq_num": event.seq_num,
        "event_id": event.event_id,
        "timestamp": ts.isoformat(),
        "request_id": event.request_id,
        "session_id": event.session_id,
        "event_type": event.event_type,
        "tool": event.tool,
        "action_hash": event.action_hash,
        "decision": event.decision,
        "policy_version": event.policy_version,
        "model_tag": event.model_tag,
        "model_status": event.model_status,
        "approval_status": event.approval_status,
        "execution_status": event.execution_status,
        "verification_status": event.verification_status,
        "redactions_applied": event.redactions_applied,
        "detail": event.detail,
    }


def verify_audit_chain(
    events: list[AuditEvent],
    *,
    hmac_key: str | None = None,
) -> AuditChainVerificationResponse:
    """Verify hash-chain continuity and per-event cryptographic integrity."""
    if not events:
        return AuditChainVerificationResponse(valid=True, total_events=0)

    expected_prev = GENESIS_HASH
    for idx, event in enumerate(events):
        if event.prev_event_hash != expected_prev:
            return AuditChainVerificationResponse(
                valid=False,
                total_events=len(events),
                broken_at_index=idx,
                broken_event_id=event.event_id,
                reason="Previous event hash mismatch (possible deletion or reordering).",
            )

        recomputed = compute_event_hash(
            payload=event_to_hashable_payload(event),
            prev_event_hash=event.prev_event_hash,
            hmac_key=hmac_key,
        )
        if recomputed != event.event_hash:
            return AuditChainVerificationResponse(
                valid=False,
                total_events=len(events),
                broken_at_index=idx,
                broken_event_id=event.event_id,
                reason="Event hash mismatch (content tampering detected).",
            )

        expected_prev = event.event_hash

    return AuditChainVerificationResponse(valid=True, total_events=len(events))

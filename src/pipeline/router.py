"""Triage router — dispatches findings to Jira or dry-run log based on priority."""
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

from src.clients.jira import JiraClient, build_ticket_payload
from src.config import settings

logger = logging.getLogger(__name__)

_jira = JiraClient()


async def route(record: dict[str, Any]) -> dict[str, Any]:
    """Route a scored VulnRecord to Jira/log based on priority tier.

    Returns the record updated with jira_ticket_key, jira_ticket_url,
    and jira_status.
    """
    priority = record.get("priority_tier", "LOW")
    is_kev = record.get("is_kev", False)

    # LOW with no KEV → DB log only, no ticket
    if priority == "LOW" and not is_kev:
        record["jira_status"] = "SKIPPED"
        logger.info(
            "Finding below ticket threshold",
            extra={"priority": priority, "cve_id": record.get("cve_id")},
        )
        return record

    if settings.dry_run:
        return await _dry_run_route(record)
    else:
        return await _live_route(record)


async def _dry_run_route(record: dict[str, Any]) -> dict[str, Any]:
    payload = build_ticket_payload(record)
    base = record.get("base_composite_score")
    adjusted = record.get("chain_adjusted_score", base)
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dry_run": True,
        "action": "would_create_jira_ticket",
        "priority": record.get("priority_tier"),
        "cve_id": record.get("cve_id"),
        "asset_hostname": record.get("asset_hostname"),
        "base_composite_score": base,
        "chain_adjustment": record.get("chain_adjustment", 0.0),
        "chain_adjusted_score": adjusted,
        "chain_potential_tier": record.get("chain_potential_tier"),
        "jira_payload": payload,
    }
    _write_output_log(log_entry)
    logger.info(
        "[DRY RUN] Would create Jira ticket: %s",
        json.dumps({"summary": payload["fields"]["summary"]}),
    )
    record["jira_status"] = "DRY_RUN"
    return record


async def _live_route(record: dict[str, Any]) -> dict[str, Any]:
    cve_id = record.get("cve_id", "")
    asset_id = record.get("asset_id", "")

    existing = await _jira.find_open_ticket(cve_id, asset_id)
    if existing:
        logger.info(
            "Duplicate ticket skipped",
            extra={"existing_key": existing, "cve_id": cve_id},
        )
        record["jira_ticket_key"] = existing
        record["jira_status"] = "EXISTING"
        return record

    payload = build_ticket_payload(record)
    result = await _jira.create_ticket(payload)

    if result:
        record["jira_ticket_key"] = result["key"]
        record["jira_ticket_url"] = result["url"]
        record["jira_status"] = "CREATED"
    else:
        record["jira_status"] = "PENDING"

    return record


def _write_output_log(entry: dict[str, Any]) -> None:
    path = settings.triage_output_log
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError as exc:
        logger.error("Failed to write triage output log", extra={"error": str(exc)})

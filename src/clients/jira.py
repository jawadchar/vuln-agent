"""Async Jira REST v3 client."""
import logging
from typing import Any

import httpx

from src.config import settings

logger = logging.getLogger(__name__)


class JiraClient:
    """Creates Jira issues and checks for existing tickets by label."""

    def __init__(self) -> None:
        self._base = settings.jira_base_url.rstrip("/")
        self._auth = (settings.jira_user_email, settings.jira_api_token)
        self._headers = {"Accept": "application/json", "Content-Type": "application/json"}

    async def find_open_ticket(self, cve_id: str, asset_id: str) -> str | None:
        """Return existing open ticket key for this CVE+asset, or None."""
        label = f"vuln-agent-{cve_id}-{asset_id}"
        jql = f'project = "{settings.jira_project_key}" AND labels = "{label}" AND statusCategory != Done'

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    f"{self._base}/rest/api/3/search",
                    auth=self._auth,
                    headers=self._headers,
                    params={"jql": jql, "maxResults": 1, "fields": "key"},
                )
                resp.raise_for_status()
                issues = resp.json().get("issues", [])
                if issues:
                    return issues[0]["key"]
        except httpx.HTTPStatusError as exc:
            logger.error(
                "Jira search error",
                extra={"cve_id": cve_id, "asset_id": asset_id, "status": exc.response.status_code},
            )
        except httpx.RequestError as exc:
            logger.error("Jira request error", extra={"error": str(exc)})
        return None

    async def create_ticket(self, payload: dict[str, Any]) -> dict[str, str] | None:
        """Create a Jira issue. Returns {"key": "VULN-123", "url": "..."} or None."""
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    f"{self._base}/rest/api/3/issue",
                    auth=self._auth,
                    headers=self._headers,
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                key = data["key"]
                url = f"{self._base}/browse/{key}"
                logger.info("Jira ticket created", extra={"key": key})
                return {"key": key, "url": url}
        except httpx.HTTPStatusError as exc:
            logger.error(
                "Jira ticket creation failed",
                extra={"status": exc.response.status_code},
            )
        except httpx.RequestError as exc:
            logger.error("Jira request error", extra={"error": str(exc)})
        return None


def build_ticket_payload(record: dict[str, Any]) -> dict[str, Any]:
    """Build Jira issue payload from a VulnRecord dict."""
    cve = record.get("cve_id", "N/A")
    host = record.get("asset_hostname", "unknown")
    ip = record.get("asset_ip", "")
    tier = record.get("asset_criticality", "?")
    plugin = record.get("plugin_name", "")
    priority = record.get("priority_tier", "MEDIUM")
    cvss = record.get("cvss_base_score", "N/A")
    epss = record.get("epss_score", "N/A")
    epss_pct = record.get("epss_percentile", "N/A")
    kev = "Yes" if record.get("is_kev") else "No"
    kev_date = record.get("kev_due_date", "N/A")
    base = record.get("base_composite_score", "N/A")
    adjusted = record.get("chain_adjusted_score", base)
    chain_adj = record.get("chain_adjustment", 0.0)
    chain_tier = record.get("chain_potential_tier") or "—"
    first_seen = record.get("first_seen", "N/A")
    owner = record.get("owner_team", "N/A")
    label = f"vuln-agent-{cve}-{record.get('asset_id', '')}"

    description = {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "table",
                "content": [
                    _table_row("CVE", cve),
                    _table_row("Asset", f"{host} ({ip})"),
                    _table_row("Asset Criticality", f"Tier {tier}"),
                    _table_row("CVSS v3.1 Score", str(cvss)),
                    _table_row("EPSS Probability", f"{epss} ({epss_pct}%ile)"),
                    _table_row("CISA KEV", kev),
                    _table_row("KEV Due Date", str(kev_date)),
                    _table_row("Base Composite Score", str(base)),
                    _table_row("Chain Adjustment", f"+{chain_adj}"),
                    _table_row("Chain-Adjusted Score", str(adjusted)),
                    _table_row("Chain Potential Tier", chain_tier),
                    _table_row("First Seen", str(first_seen)),
                    _table_row("Asset Owner", str(owner)),
                ],
            },
            {"type": "paragraph", "content": [{"type": "text", "text": "Recommended Action: Apply vendor patch per advisory. Verify with Tenable rescan after patching."}]},
            {"type": "paragraph", "content": [{"type": "text", "text": f"NVD: https://nvd.nist.gov/vuln/detail/{cve}"}]},
        ],
    }

    return {
        "fields": {
            "project": {"key": settings.jira_project_key},
            "issuetype": {"name": settings.jira_issue_type},
            "summary": f"[{priority}] {cve} on {host} — {plugin}",
            "description": description,
            "labels": [label, "vuln-agent"],
        }
    }


def _table_row(field: str, value: str) -> dict[str, Any]:
    return {
        "type": "tableRow",
        "content": [
            {"type": "tableCell", "content": [{"type": "paragraph", "content": [{"type": "text", "text": field}]}]},
            {"type": "tableCell", "content": [{"type": "paragraph", "content": [{"type": "text", "text": value}]}]},
        ],
    }

"""Unit tests for the triage router."""
import json
import os
import pytest
from unittest.mock import AsyncMock, patch

import src.pipeline.router as router_module


@pytest.fixture(autouse=True)
def force_dry_run(tmp_path, monkeypatch):
    monkeypatch.setattr(router_module.settings, "dry_run", True)
    log_path = str(tmp_path / "triage_output.jsonl")
    monkeypatch.setattr(router_module.settings, "triage_output_log", log_path)
    yield log_path


@pytest.fixture
def sample_critical_record():
    return {
        "tenable_plugin_id": "11111",
        "asset_id": "asset-abc",
        "asset_hostname": "web01.example.com",
        "asset_ip": "10.0.1.20",
        "cve_id": "CVE-2021-44228",
        "plugin_name": "Apache Log4j RCE",
        "cvss_base_score": 10.0,
        "epss_score": 0.97,
        "is_kev": True,
        "base_composite_score": 10.0,
        "chain_adjusted_score": 10.0,
        "chain_adjustment": 0.0,
        "priority_tier": "CRITICAL",
        "asset_criticality": 1,
        "owner_team": "web-team",
    }


@pytest.mark.asyncio
async def test_dry_run_writes_log(force_dry_run, sample_critical_record):
    await router_module.route(sample_critical_record)
    with open(force_dry_run) as f:
        entry = json.loads(f.readline())
    assert entry["dry_run"] is True
    assert entry["action"] == "would_create_jira_ticket"
    assert entry["priority"] == "CRITICAL"


@pytest.mark.asyncio
async def test_low_non_kev_skipped(force_dry_run):
    record = {
        "tenable_plugin_id": "22222",
        "asset_id": "asset-xyz",
        "cve_id": "CVE-2020-1234",
        "plugin_name": "Low finding",
        "priority_tier": "LOW",
        "is_kev": False,
        "base_composite_score": 1.5,
        "chain_adjusted_score": 1.5,
    }
    result = await router_module.route(record)
    assert result["jira_status"] == "SKIPPED"
    # No log entry written
    assert not os.path.exists(force_dry_run)


@pytest.mark.asyncio
async def test_low_kev_gets_ticket(force_dry_run, sample_critical_record):
    sample_critical_record["priority_tier"] = "LOW"
    sample_critical_record["is_kev"] = True
    result = await router_module.route(sample_critical_record)
    assert result["jira_status"] == "DRY_RUN"
    assert os.path.exists(force_dry_run)


@pytest.mark.asyncio
async def test_duplicate_ticket_skipped(monkeypatch, sample_critical_record):
    monkeypatch.setattr(router_module.settings, "dry_run", False)
    monkeypatch.setattr(router_module._jira, "find_open_ticket", AsyncMock(return_value="VULN-42"))
    monkeypatch.setattr(router_module._jira, "create_ticket", AsyncMock())

    result = await router_module.route(sample_critical_record)

    router_module._jira.create_ticket.assert_not_called()
    assert result["jira_ticket_key"] == "VULN-42"
    assert result["jira_status"] == "EXISTING"

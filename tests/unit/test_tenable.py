"""Unit tests for Tenable client — pagination and normalization."""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.clients.tenable import TenableClient, _normalize


def _make_vuln(plugin_id: str, asset_id: str, cve: str | None = "CVE-2021-44228") -> dict:
    return {
        "plugin": {
            "id": plugin_id,
            "name": f"Test Plugin {plugin_id}",
            "cve": [cve] if cve else [],
            "cvss3_base_score": 9.8,
        },
        "asset": {"uuid": asset_id, "hostname": f"host-{asset_id}", "ipv4": "10.0.0.1"},
    }


def _make_mock_client(pages: list[list[dict]]) -> MagicMock:
    """Return a mock httpx.AsyncClient that serves pages of results."""
    responses = []
    for page in pages:
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = MagicMock(return_value={"vulnerabilities": page})
        responses.append(mock_resp)

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(side_effect=responses)
    return mock_client


@pytest.mark.asyncio
async def test_pagination_fetches_all_pages():
    # page1 is full (100 items) → continue; page2 is partial (50) → stop early
    page1 = [_make_vuln(str(i), f"asset-{i}") for i in range(100)]
    page2 = [_make_vuln(str(i), f"asset-{i}") for i in range(100, 150)]

    mock_http = _make_mock_client([page1, page2])

    with patch("src.clients.tenable.httpx.AsyncClient", return_value=mock_http):
        client = TenableClient()
        findings = await client.fetch_vulnerabilities()

    assert len(findings) == 150
    assert mock_http.get.call_count == 2  # stops on partial page, no 3rd request


@pytest.mark.asyncio
async def test_pagination_stops_on_partial_page():
    page1 = [_make_vuln(str(i), f"asset-{i}") for i in range(100)]
    page2 = [_make_vuln(str(i), f"asset-{i}") for i in range(100, 140)]  # partial → stop

    mock_http = _make_mock_client([page1, page2])

    with patch("src.clients.tenable.httpx.AsyncClient", return_value=mock_http):
        client = TenableClient()
        findings = await client.fetch_vulnerabilities()

    assert len(findings) == 140
    assert mock_http.get.call_count == 2


def test_normalize_maps_fields():
    raw = _make_vuln("12345", "uuid-abc", "CVE-2021-44228")
    result = _normalize(raw)

    assert result is not None
    assert result["tenable_plugin_id"] == "12345"
    assert result["asset_id"] == "uuid-abc"
    assert result["cve_id"] == "CVE-2021-44228"
    assert result["plugin_name"] == "Test Plugin 12345"
    assert result["cvss_base_score"] == 9.8


def test_normalize_no_cve():
    raw = _make_vuln("99999", "uuid-xyz", cve=None)
    result = _normalize(raw)

    assert result is not None
    assert result["cve_id"] is None


def test_normalize_missing_ids_returns_none():
    result = _normalize({"plugin": {}, "asset": {}})
    assert result is None

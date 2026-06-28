"""Unit tests for Tenable client — export API flow and normalization."""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.clients.tenable import TenableClient, _normalize


def _make_export_finding(plugin_id: str, asset_id: str, cve: str | None = "CVE-2021-44228") -> dict:
    return {
        "plugin": {
            "id": plugin_id,
            "name": f"Test Plugin {plugin_id}",
            "cve": [cve] if cve else [],
            "cvss3_base_score": 9.8,
            "cvss3_vector": {"raw": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        },
        "asset": {"uuid": asset_id, "hostname": f"host-{asset_id}", "ipv4": "10.0.0.1"},
        "state": "open",
    }


def _make_mock_export_client(chunk_findings: list[list[dict]]) -> MagicMock:
    """Return a mock httpx.AsyncClient that simulates the export API."""
    chunk_ids = list(range(1, len(chunk_findings) + 1))

    start_resp = MagicMock()
    start_resp.raise_for_status = MagicMock()
    start_resp.json = MagicMock(return_value={"export_uuid": "test-uuid-1234"})

    status_resp = MagicMock()
    status_resp.raise_for_status = MagicMock()
    status_resp.json = MagicMock(return_value={
        "status": "FINISHED",
        "chunks_available": chunk_ids,
        "total_chunks": len(chunk_ids),
        "finished_chunks": len(chunk_ids),
    })

    chunk_resps = []
    for findings in chunk_findings:
        r = MagicMock()
        r.raise_for_status = MagicMock()
        r.json = MagicMock(return_value=findings)
        chunk_resps.append(r)

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = AsyncMock(return_value=start_resp)
    mock_client.get = AsyncMock(side_effect=[status_resp] + chunk_resps)
    return mock_client


@pytest.mark.asyncio
async def test_export_fetches_single_chunk():
    findings = [_make_export_finding(str(i), f"asset-{i}") for i in range(50)]
    mock_http = _make_mock_export_client([findings])

    with patch("src.clients.tenable.httpx.AsyncClient", return_value=mock_http):
        client = TenableClient()
        result = await client.fetch_vulnerabilities()

    assert len(result) == 50
    mock_http.post.assert_called_once()   # one export start
    assert mock_http.get.call_count == 2  # one status poll + one chunk download


@pytest.mark.asyncio
async def test_export_fetches_multiple_chunks():
    chunk1 = [_make_export_finding(str(i), f"asset-{i}") for i in range(100)]
    chunk2 = [_make_export_finding(str(i), f"asset-{i}") for i in range(100, 150)]
    mock_http = _make_mock_export_client([chunk1, chunk2])

    with patch("src.clients.tenable.httpx.AsyncClient", return_value=mock_http):
        client = TenableClient()
        result = await client.fetch_vulnerabilities()

    assert len(result) == 150
    assert mock_http.get.call_count == 3  # one status poll + two chunk downloads


def test_normalize_maps_fields():
    raw = _make_export_finding("12345", "uuid-abc", "CVE-2021-44228")
    result = _normalize(raw)

    assert result is not None
    assert result["tenable_plugin_id"] == "12345"
    assert result["asset_id"] == "uuid-abc"
    assert result["cve_id"] == "CVE-2021-44228"
    assert result["plugin_name"] == "Test Plugin 12345"
    assert result["cvss_base_score"] == 9.8
    assert result["cvss_vector"] == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_normalize_no_cve():
    raw = _make_export_finding("99999", "uuid-xyz", cve=None)
    result = _normalize(raw)

    assert result is not None
    assert result["cve_id"] is None


def test_normalize_missing_ids_returns_none():
    result = _normalize({"plugin": {}, "asset": {}})
    assert result is None

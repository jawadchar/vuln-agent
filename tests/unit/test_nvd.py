"""Unit tests for NVD client CVSS parsing."""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

import src.clients.nvd as nvd_module
from src.clients.nvd import NvdClient


@pytest.fixture(autouse=True)
def reset_nvd_cache(monkeypatch):
    nvd_module._NVD_CACHE.clear()
    # Suppress the settings-driven API key so _validate_key_once does not
    # inflate the mocked call count with a probe request.
    monkeypatch.setattr(nvd_module.settings, "nvd_api_key", "")
    yield


def _make_mock_http_client(json_data: dict, status_code: int = 200) -> MagicMock:
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json = MagicMock(return_value=json_data)

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(return_value=mock_resp)
    return mock_client


@pytest.mark.asyncio
async def test_cvss_v31_parsed(nvd_log4shell_response):
    with patch("src.clients.nvd.httpx.AsyncClient", return_value=_make_mock_http_client(nvd_log4shell_response)):
        client = NvdClient()
        result = await client.get_cvss("CVE-2021-44228")

    assert result is not None
    assert result["cvss_base_score"] == 10.0
    assert result["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"


@pytest.mark.asyncio
async def test_cvss_cache_hit(nvd_log4shell_response):
    mock_http = _make_mock_http_client(nvd_log4shell_response)

    with patch("src.clients.nvd.httpx.AsyncClient", return_value=mock_http):
        client = NvdClient()
        await client.get_cvss("CVE-2021-44228")
        await client.get_cvss("CVE-2021-44228")

    assert mock_http.get.call_count == 1  # second call served from cache


@pytest.mark.asyncio
async def test_cve_not_found():
    import httpx
    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_resp.raise_for_status.side_effect = httpx.HTTPStatusError(
        "404", request=MagicMock(), response=mock_resp
    )

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(return_value=mock_resp)

    with patch("src.clients.nvd.httpx.AsyncClient", return_value=mock_client):
        client = NvdClient()
        result = await client.get_cvss("CVE-9999-99999")

    assert result is None


@pytest.mark.asyncio
async def test_v2_only_cve_returns_none_scores():
    v2_response = {
        "vulnerabilities": [
            {"cve": {"id": "CVE-2005-0001", "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}}}
        ]
    }
    with patch("src.clients.nvd.httpx.AsyncClient", return_value=_make_mock_http_client(v2_response)):
        client = NvdClient()
        result = await client.get_cvss("CVE-2005-0001")

    assert result == {"cvss_base_score": None, "cvss_vector": None, "cwe_id": None}

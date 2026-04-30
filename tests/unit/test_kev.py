"""Unit tests for CISA KEV client."""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

import src.clients.kev as kev_module
from src.clients.kev import KevClient


@pytest.fixture(autouse=True)
def reset_kev_state():
    kev_module._kev_set = set()
    kev_module._kev_due_dates = {}
    kev_module._last_downloaded = None
    yield


def _make_mock_http_client(json_data: dict) -> MagicMock:
    """Build a mock httpx.AsyncClient that returns json_data from GET."""
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json = MagicMock(return_value=json_data)

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = AsyncMock(return_value=mock_resp)
    return mock_client


@pytest.mark.asyncio
async def test_kev_lookup_found(kev_feed_response):
    with patch("src.clients.kev.httpx.AsyncClient", return_value=_make_mock_http_client(kev_feed_response)):
        client = KevClient()
        await client.ensure_loaded()

    assert client.is_kev("CVE-2021-44228") is True
    assert client.get_due_date("CVE-2021-44228") == "2021-12-24"


@pytest.mark.asyncio
async def test_kev_lookup_not_found(kev_feed_response):
    with patch("src.clients.kev.httpx.AsyncClient", return_value=_make_mock_http_client(kev_feed_response)):
        client = KevClient()
        await client.ensure_loaded()

    assert client.is_kev("CVE-2099-99999") is False
    assert client.get_due_date("CVE-2099-99999") is None


@pytest.mark.asyncio
async def test_kev_second_cve_found(kev_feed_response):
    with patch("src.clients.kev.httpx.AsyncClient", return_value=_make_mock_http_client(kev_feed_response)):
        client = KevClient()
        await client.ensure_loaded()

    assert client.is_kev("CVE-2022-26134") is True
    assert client.get_due_date("CVE-2022-26134") == "2022-06-06"

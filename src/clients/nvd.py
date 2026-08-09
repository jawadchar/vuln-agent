"""Async NVD API v2 client with 24h DB cache and exponential backoff."""
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings

logger = logging.getLogger(__name__)

_NVD_CACHE: dict[str, tuple[datetime, dict[str, Any]]] = {}
_CACHE_TTL = timedelta(hours=24)
_BACKOFF_BASE = 2.0
_BACKOFF_MAX = 60.0

# NVD rate limits: 5 req/30s without key, 50 req/30s with key.
# We pace ourselves proactively to avoid hitting 429s at all.
# These are set at import time; NvdClient reads settings.nvd_api_key.
_RATE_NO_KEY = 30.0 / 5    # 6s between requests
_RATE_WITH_KEY = 30.0 / 50  # 0.6s between requests
_nvd_last_call: float = 0.0


async def _nvd_rate_limit(has_key: bool) -> None:
    """Global NVD rate limiter — proactively paces calls to stay under quota."""
    global _nvd_last_call
    import time
    interval = _RATE_WITH_KEY if has_key else _RATE_NO_KEY
    now = time.monotonic()
    wait = interval - (now - _nvd_last_call)
    if wait > 0:
        await asyncio.sleep(wait)
    _nvd_last_call = time.monotonic()


class NvdClient:
    """Client for NVD API v2 — fetches CVSS v3.1 and CWE data per CVE."""

    def __init__(self) -> None:
        self._api_key: str | None = settings.nvd_api_key or None
        self._key_validated: bool = False

    def _headers(self) -> dict[str, str]:
        return {"apiKey": self._api_key} if self._api_key else {}

    async def get_cvss(self, cve_id: str) -> dict[str, Any] | None:
        """Return CVSS v3.1 base score, vector, and CWE for a CVE, or None.

        Uses in-process 24h cache to avoid redundant API calls.
        """
        cached = _NVD_CACHE.get(cve_id)
        if cached:
            ts, data = cached
            if datetime.now(timezone.utc) - ts < _CACHE_TTL:
                return data

        result = await self._fetch(cve_id)
        if result is not None:
            _NVD_CACHE[cve_id] = (datetime.now(timezone.utc), result)
        return result

    async def _validate_key_once(self, client: httpx.AsyncClient, cve_id: str) -> None:
        """Detect an invalid NVD API key. NVD returns 404 with a rejected key,
        which is indistinguishable from a genuine missing CVE. Probe once —
        if unauthenticated succeeds where authenticated 404s, drop the key.
        """
        if self._key_validated or not self._api_key:
            return
        try:
            probe = await client.get(
                settings.nvd_base_url,
                params={"cveId": cve_id},
                headers={"apiKey": self._api_key},
            )
            if probe.status_code == 404:
                fallback = await client.get(
                    settings.nvd_base_url, params={"cveId": cve_id}
                )
                if fallback.status_code == 200:
                    logger.warning(
                        "NVD_API_KEY rejected by NVD — continuing unauthenticated"
                    )
                    self._api_key = None
        except httpx.RequestError:
            pass
        self._key_validated = True

    async def _fetch(self, cve_id: str) -> dict[str, Any] | None:
        backoff = 1.0
        async with httpx.AsyncClient(timeout=20.0) as client:
            await self._validate_key_once(client, cve_id)
            has_key = bool(self._api_key)
            while True:
                await _nvd_rate_limit(has_key)
                try:
                    resp = await client.get(
                        settings.nvd_base_url,
                        params={"cveId": cve_id},
                        headers=self._headers(),
                    )
                    if resp.status_code == 429 or resp.status_code == 503:
                        wait = min(backoff, _BACKOFF_MAX)
                        logger.warning(
                            "NVD rate limited — backing off",
                            extra={"cve_id": cve_id, "wait": wait},
                        )
                        await asyncio.sleep(wait)
                        backoff *= _BACKOFF_BASE
                        continue

                    resp.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 404:
                        logger.warning("CVE not found in NVD", extra={"cve_id": cve_id})
                        return None
                    logger.error(
                        "NVD HTTP error",
                        extra={"cve_id": cve_id, "status": exc.response.status_code},
                    )
                    return None
                except httpx.RequestError as exc:
                    logger.error("NVD request error", extra={"cve_id": cve_id, "error": str(exc)})
                    return None

                return _parse_cvss(resp.json(), cve_id)


def _parse_cvss(data: dict[str, Any], cve_id: str) -> dict[str, Any] | None:
    """Extract CVSS v3.1 base score, vector, and CWE from NVD response."""
    try:
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return None

        cve_data = vulns[0].get("cve", {})
        metrics = cve_data.get("metrics", {})
        cwe_id = _extract_first_cwe(cve_data)

        # Prefer CVSS v3.1; fall back to v3.0
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key, [])
            if entries:
                cvss_data = entries[0].get("cvssData", {})
                return {
                    "cvss_base_score": float(cvss_data.get("baseScore", 0)),
                    "cvss_vector": cvss_data.get("vectorString"),
                    "cwe_id": cwe_id,
                }

        # v2-only CVE — no v3 score available
        logger.warning("No CVSS v3 data in NVD response", extra={"cve_id": cve_id})
        return {"cvss_base_score": None, "cvss_vector": None, "cwe_id": cwe_id}

    except Exception as exc:
        logger.error("NVD parse error", extra={"cve_id": cve_id, "error": str(exc)})
        return None


def _extract_first_cwe(cve_data: dict[str, Any]) -> str | None:
    """Return the first CWE-XXX identifier NVD associates with a CVE, or None.

    Findings without an NVD CWE mapping store NULL — per spec §Pass 1, they
    are excluded from CWE-diversity grouping rather than defaulting to a
    placeholder class.
    """
    for weakness in cve_data.get("weaknesses", []):
        for description in weakness.get("description", []):
            value = description.get("value", "")
            if value.startswith("CWE-"):
                return value
    return None

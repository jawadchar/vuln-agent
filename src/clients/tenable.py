"""Async Tenable.io API client with pagination and rate limiting."""
import asyncio
import logging
import time
from typing import Any

import httpx

from src.config import settings

logger = logging.getLogger(__name__)

_RATE_LIMIT_PER_MIN = 200
_RATE_LIMIT_INTERVAL = 60.0 / _RATE_LIMIT_PER_MIN  # seconds per token


class TokenBucket:
    """Simple token bucket rate limiter — 200 req/min."""

    def __init__(self, rate: float) -> None:
        self._rate = rate  # seconds between tokens
        self._last = time.monotonic()

    async def acquire(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last
        wait = self._rate - elapsed
        if wait > 0:
            await asyncio.sleep(wait)
        self._last = time.monotonic()


_bucket = TokenBucket(_RATE_LIMIT_INTERVAL)


class TenableClient:
    """Client for Tenable.io Workbenches vulnerabilities API."""

    BASE_URL = settings.tenable_base_url

    def __init__(self) -> None:
        self._headers = {
            "X-ApiKeys": f"accessKey={settings.tenable_access_key}; secretKey={settings.tenable_secret_key}",
            "Accept": "application/json",
        }

    async def fetch_vulnerabilities(self) -> list[dict[str, Any]]:
        """Fetch all active vulnerability findings using offset pagination.

        Returns a list of normalized VulnRecord dicts.
        """
        findings: list[dict[str, Any]] = []
        offset = 0
        limit = 100

        async with httpx.AsyncClient(timeout=30.0) as client:
            while True:
                await _bucket.acquire()
                try:
                    resp = await client.get(
                        f"{self.BASE_URL}/workbenches/vulnerabilities",
                        headers=self._headers,
                        params={
                            "offset": offset,
                            "limit": limit,
                            "filter.search_type": "and",
                        },
                    )
                    resp.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 429:
                        logger.warning("Tenable rate limited — backing off 30s")
                        await asyncio.sleep(30)
                        continue
                    logger.error(
                        "Tenable HTTP error",
                        extra={"status": exc.response.status_code, "offset": offset},
                    )
                    raise
                except httpx.RequestError as exc:
                    logger.error("Tenable request error", extra={"error": str(exc)})
                    raise

                data = resp.json()
                page = data.get("vulnerabilities", [])
                if not page:
                    break

                for raw in page:
                    normalized = _normalize(raw)
                    if normalized:
                        findings.append(normalized)

                logger.info(
                    "Tenable page fetched",
                    extra={"offset": offset, "count": len(page)},
                )
                offset += limit

                if len(page) < limit:
                    break

        logger.info("Tenable ingestion complete", extra={"total": len(findings)})
        return findings


def _normalize(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Map a raw Tenable vulnerability record to the internal VulnRecord shape."""
    try:
        plugin = raw.get("plugin", {})
        asset = raw.get("asset", {})

        plugin_id = str(plugin.get("id", ""))
        asset_id = asset.get("uuid", asset.get("id", ""))

        if not plugin_id or not asset_id:
            return None

        cve_list: list[str] = plugin.get("cve", []) or []
        cve_id = cve_list[0] if cve_list else None

        return {
            "tenable_plugin_id": plugin_id,
            "asset_id": asset_id,
            "asset_hostname": asset.get("hostname") or asset.get("fqdn"),
            "asset_ip": asset.get("ipv4") or asset.get("ip_address"),
            "cve_id": cve_id,
            "plugin_name": plugin.get("name", ""),
            "cvss_base_score": plugin.get("cvss3_base_score") or plugin.get("cvss_base_score"),
            "cvss_vector": plugin.get("cvss3_vector") or plugin.get("cvss_temporal_vector"),
        }
    except Exception as exc:
        logger.error("Tenable normalize error", extra={"error": str(exc)})
        return None

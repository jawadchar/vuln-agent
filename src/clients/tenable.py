"""Async Tenable.io API client using the Vulns Export API.

The workbenches/vulnerabilities endpoint returns plugin-level rollups only.
The exports API is the correct mechanism for bulk per-asset findings with
full CVE, CVSS, and asset metadata in a single response.

Export flow:
  1. POST /vulns/export  → export_uuid
  2. Poll GET /vulns/export/{uuid}/status until FINISHED
  3. GET /vulns/export/{uuid}/chunks/{n} for each available chunk
"""
import asyncio
import logging
import time
from typing import Any

import httpx

from src.config import settings

logger = logging.getLogger(__name__)

_POLL_INTERVAL = 5.0     # seconds between export status polls
_EXPORT_TIMEOUT = 300.0  # max seconds to wait for export to finish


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


_bucket = TokenBucket(60.0 / 200)


class TenableClient:
    """Client for Tenable.io using the Vulns Export API."""

    BASE_URL = settings.tenable_base_url

    def __init__(self) -> None:
        self._headers = {
            "X-ApiKeys": (
                f"accessKey={settings.tenable_access_key}; "
                f"secretKey={settings.tenable_secret_key}"
            ),
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def fetch_vulnerabilities(self) -> list[dict[str, Any]]:
        """Fetch all open/reopened findings via the export API.

        Returns a list of normalized VulnRecord dicts.
        """
        async with httpx.AsyncClient(timeout=60.0) as client:
            export_uuid = await self._start_export(client)
            chunks = await self._wait_for_export(client, export_uuid)
            findings: list[dict[str, Any]] = []
            for chunk_id in chunks:
                raw_findings = await self._download_chunk(client, export_uuid, chunk_id)
                for raw in raw_findings:
                    normalized = _normalize(raw)
                    if normalized:
                        findings.append(normalized)
                logger.info(
                    "Tenable chunk downloaded",
                    extra={"chunk_id": chunk_id, "count": len(raw_findings)},
                )

        logger.info("Tenable ingestion complete", extra={"total": len(findings)})
        return findings

    async def _start_export(self, client: httpx.AsyncClient) -> str:
        await _bucket.acquire()
        try:
            resp = await client.post(
                f"{self.BASE_URL}/vulns/export",
                headers=self._headers,
                json={"filters": {"state": ["open", "reopened"]}},
            )
            resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            logger.error("Tenable export start failed", extra={"status": exc.response.status_code})
            raise
        export_uuid: str = resp.json()["export_uuid"]
        logger.info("Tenable export started", extra={"export_uuid": export_uuid})
        return export_uuid

    async def _wait_for_export(self, client: httpx.AsyncClient, export_uuid: str) -> list[int]:
        deadline = time.monotonic() + _EXPORT_TIMEOUT
        while time.monotonic() < deadline:
            await asyncio.sleep(_POLL_INTERVAL)
            await _bucket.acquire()
            resp = await client.get(
                f"{self.BASE_URL}/vulns/export/{export_uuid}/status",
                headers=self._headers,
            )
            resp.raise_for_status()
            data = resp.json()
            status = data.get("status")
            chunks = data.get("chunks_available", [])
            logger.info(
                "Tenable export status",
                extra={"status": status, "chunks_available": len(chunks)},
            )
            if status == "FINISHED":
                return chunks
            if chunks:
                # Chunks stream in as they finish — return what's ready if PROCESSING stalls
                if data.get("finished_chunks", 0) == data.get("total_chunks", 0) and data["total_chunks"] > 0:
                    return chunks

        raise TimeoutError(f"Tenable export {export_uuid} did not finish within {_EXPORT_TIMEOUT}s")

    async def _download_chunk(
        self, client: httpx.AsyncClient, export_uuid: str, chunk_id: int
    ) -> list[dict[str, Any]]:
        await _bucket.acquire()
        try:
            resp = await client.get(
                f"{self.BASE_URL}/vulns/export/{export_uuid}/chunks/{chunk_id}",
                headers=self._headers,
            )
            resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 429:
                logger.warning("Tenable rate limited on chunk download — backing off 30s")
                await asyncio.sleep(30)
                return await self._download_chunk(client, export_uuid, chunk_id)
            logger.error(
                "Tenable chunk download failed",
                extra={"chunk_id": chunk_id, "status": exc.response.status_code},
            )
            raise
        return resp.json()


def _normalize(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Map a raw export finding to the internal VulnRecord shape."""
    try:
        plugin = raw.get("plugin", {})
        asset = raw.get("asset", {})

        plugin_id = str(plugin.get("id", ""))
        asset_id = asset.get("uuid", "")

        if not plugin_id or not asset_id:
            return None

        cve_list: list[str] = plugin.get("cve", []) or []
        cve_id = cve_list[0] if cve_list else None

        # cvss3_vector in export API is a dict with a 'raw' key
        cvss_vector_raw = plugin.get("cvss3_vector")
        if isinstance(cvss_vector_raw, dict):
            cvss_vector_raw = cvss_vector_raw.get("raw")

        cvss_score = plugin.get("cvss3_base_score") or plugin.get("cvss_base_score")

        return {
            "tenable_plugin_id": plugin_id,
            "asset_id": asset_id,
            "asset_hostname": asset.get("hostname") or asset.get("fqdn"),
            "asset_ip": asset.get("ipv4") or asset.get("ip_address"),
            "cve_id": cve_id,
            "plugin_name": plugin.get("name", ""),
            "cvss_base_score": float(cvss_score) if cvss_score is not None else None,
            "cvss_vector": cvss_vector_raw,
        }
    except Exception as exc:
        logger.error("Tenable normalize error", extra={"error": str(exc)})
        return None

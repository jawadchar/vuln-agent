"""CISA KEV feed client — downloads once per day, cached in memory."""
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from src.config import settings

logger = logging.getLogger(__name__)

_kev_set: set[str] = set()
_kev_due_dates: dict[str, str] = {}
_last_downloaded: datetime | None = None
_REFRESH_INTERVAL = timedelta(hours=24)


class KevClient:
    """Downloads and caches the CISA Known Exploited Vulnerabilities feed."""

    async def ensure_loaded(self) -> None:
        """Refresh KEV data if cache is stale or empty."""
        global _last_downloaded
        now = datetime.now(timezone.utc)
        if _last_downloaded and (now - _last_downloaded) < _REFRESH_INTERVAL:
            return
        await _download()

    def is_kev(self, cve_id: str) -> bool:
        """Return True if the CVE is in the CISA KEV catalog."""
        return cve_id in _kev_set

    def get_due_date(self, cve_id: str) -> str | None:
        """Return the KEV remediation due date string for the CVE, or None."""
        return _kev_due_dates.get(cve_id)


async def _download() -> None:
    global _kev_set, _kev_due_dates, _last_downloaded

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(settings.kev_feed_url)
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()

        vulns: list[dict[str, Any]] = data.get("vulnerabilities", [])

        new_set: set[str] = set()
        new_dates: dict[str, str] = {}
        for v in vulns:
            cve = v.get("cveID", "")  # CISA uses cveID (capital ID)
            if cve:
                new_set.add(cve)
                due = v.get("dueDate")
                if due:
                    new_dates[cve] = due

        _kev_set = new_set
        _kev_due_dates = new_dates
        _last_downloaded = datetime.now(timezone.utc)

        logger.info("KEV feed refreshed", extra={"count": len(_kev_set)})

    except httpx.HTTPStatusError as exc:
        logger.error("KEV download HTTP error", extra={"status": exc.response.status_code})
    except httpx.RequestError as exc:
        logger.error("KEV download request error", extra={"error": str(exc)})

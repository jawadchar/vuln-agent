"""Shared pytest fixtures."""
import json
import os
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def nvd_log4shell_response() -> dict:
    return json.loads((FIXTURES / "nvd_cve_2021_44228.json").read_text())


@pytest.fixture
def kev_feed_response() -> dict:
    return json.loads((FIXTURES / "kev_feed.json").read_text())

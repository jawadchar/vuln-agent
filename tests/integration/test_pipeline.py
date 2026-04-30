"""Integration test — full pipeline run with all external calls mocked.

Requires a real PostgreSQL instance (docker compose up postgres).
Skip with: pytest -m 'not integration'
"""
import json
import pytest

pytestmark = pytest.mark.integration

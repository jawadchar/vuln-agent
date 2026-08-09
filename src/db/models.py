"""SQLAlchemy ORM models for all database tables."""
import uuid
from datetime import datetime, date
from typing import Optional

from sqlalchemy import (
    Boolean, Column, Date, DateTime, Float, Integer,
    Numeric, String, Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class VulnRecord(Base):
    """Core finding table — one row per unique plugin_id + asset_id pair."""

    __tablename__ = "vuln_records"
    __table_args__ = (UniqueConstraint("tenable_plugin_id", "asset_id"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenable_plugin_id = Column(String(20), nullable=False)
    asset_id = Column(String(100), nullable=False)
    asset_hostname = Column(String(255))
    asset_ip = Column(INET)
    asset_criticality = Column(Integer)
    asset_internet_facing = Column(Boolean, default=False)

    cve_id = Column(String(20))
    plugin_name = Column(Text, nullable=False)

    cvss_base_score = Column(Numeric(3, 1))
    cvss_vector = Column(String(100))
    cwe_id = Column(String(20))

    epss_score = Column(Numeric(5, 4))
    epss_percentile = Column(Numeric(5, 4))

    is_kev = Column(Boolean, default=False)
    kev_due_date = Column(Date)

    # base_composite_score is the deterministic score. Once written, never
    # overwritten — the chain layer records its output in chain_adjusted_score.
    base_composite_score = Column(Numeric(4, 2))
    priority_tier = Column(String(10))

    chain_adjustment = Column(Numeric(3, 2), default=0.0)
    chain_adjusted_score = Column(Numeric(4, 2))
    chain_analysis_id = Column(UUID(as_uuid=True))
    chain_potential_tier = Column(String(10))

    first_seen = Column(DateTime(timezone=True), nullable=False, default=func.now())
    last_seen = Column(DateTime(timezone=True), nullable=False, default=func.now())
    is_active = Column(Boolean, default=True)

    jira_ticket_key = Column(String(30))
    jira_ticket_url = Column(Text)
    jira_status = Column(String(20), default="NONE")

    triage_notes = Column(Text)
    risk_accepted = Column(Boolean, default=False)
    risk_accepted_by = Column(String(100))
    risk_accepted_date = Column(DateTime(timezone=True))
    risk_accepted_reason = Column(Text)


class EnrichmentRun(Base):
    """Audit trail for each pipeline execution."""

    __tablename__ = "enrichment_runs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_started_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    run_finished_at = Column(DateTime(timezone=True))
    status = Column(String(20))  # RUNNING / SUCCESS / PARTIAL / FAILED
    findings_ingested = Column(Integer, default=0)
    findings_enriched = Column(Integer, default=0)
    tickets_created = Column(Integer, default=0)
    alerts_sent = Column(Integer, default=0)
    error_summary = Column(Text)


class ChainAnalysis(Base):
    """One row per (cve_set_hash, prompt_version) — cached chain reasoning.

    Cache key is the sha256 of the sorted CVE set, not asset_id. Two assets
    with identical CVE sets share one row.
    """

    __tablename__ = "chain_analyses"
    __table_args__ = (UniqueConstraint("cve_set_hash", "prompt_version"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve_set_hash = Column(String(64), nullable=False)
    cve_set = Column(JSONB, nullable=False)
    chain_identified = Column(Boolean, nullable=False, default=False)
    chain_narrative = Column(Text)
    chain_cve_sequence = Column(JSONB)
    capability_progression = Column(JSONB)
    confidence = Column(String(10))
    score_adjustment = Column(Numeric(3, 2), nullable=False, default=0.0)
    potential_tier = Column(String(10))
    validation_rejections = Column(JSONB)
    model = Column(String(50), nullable=False)
    prompt_version = Column(String(10), nullable=False)
    input_tokens = Column(Integer)
    output_tokens = Column(Integer)
    latency_ms = Column(Integer)
    generated_at = Column(DateTime(timezone=True), nullable=False, default=func.now())


class AssetCmdb(Base):
    """Local CMDB cache — populated from CSV or external source."""

    __tablename__ = "asset_cmdb"

    asset_id = Column(String(100), primary_key=True)
    hostname = Column(String(255))
    ip_address = Column(INET)
    criticality_tier = Column(Integer, nullable=False)
    owner_team = Column(String(100))
    owner_email = Column(String(255))
    internet_facing = Column(Boolean, default=False)
    environment = Column(String(30))
    tags = Column(JSONB)
    last_synced = Column(DateTime(timezone=True), nullable=False, default=func.now())

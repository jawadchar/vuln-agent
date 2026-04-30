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

    epss_score = Column(Numeric(5, 4))
    epss_percentile = Column(Numeric(5, 4))

    is_kev = Column(Boolean, default=False)
    kev_due_date = Column(Date)

    composite_score = Column(Numeric(4, 2))
    priority_tier = Column(String(10))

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

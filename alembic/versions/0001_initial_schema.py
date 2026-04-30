"""initial schema

Revision ID: 0001
Revises:
Create Date: 2026-04-30

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "vuln_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenable_plugin_id", sa.String(20), nullable=False),
        sa.Column("asset_id", sa.String(100), nullable=False),
        sa.Column("asset_hostname", sa.String(255)),
        sa.Column("asset_ip", postgresql.INET()),
        sa.Column("asset_criticality", sa.Integer()),
        sa.Column("asset_internet_facing", sa.Boolean(), default=False),
        sa.Column("cve_id", sa.String(20)),
        sa.Column("plugin_name", sa.Text(), nullable=False),
        sa.Column("cvss_base_score", sa.Numeric(3, 1)),
        sa.Column("cvss_vector", sa.String(100)),
        sa.Column("epss_score", sa.Numeric(5, 4)),
        sa.Column("epss_percentile", sa.Numeric(5, 4)),
        sa.Column("is_kev", sa.Boolean(), default=False),
        sa.Column("kev_due_date", sa.Date()),
        sa.Column("composite_score", sa.Numeric(4, 2)),
        sa.Column("priority_tier", sa.String(10)),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("is_active", sa.Boolean(), default=True),
        sa.Column("jira_ticket_key", sa.String(30)),
        sa.Column("jira_ticket_url", sa.Text()),
        sa.Column("jira_status", sa.String(20), default="NONE"),
        sa.Column("triage_notes", sa.Text()),
        sa.Column("risk_accepted", sa.Boolean(), default=False),
        sa.Column("risk_accepted_by", sa.String(100)),
        sa.Column("risk_accepted_date", sa.DateTime(timezone=True)),
        sa.Column("risk_accepted_reason", sa.Text()),
        sa.UniqueConstraint("tenable_plugin_id", "asset_id"),
    )

    op.create_table(
        "enrichment_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("run_started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("run_finished_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(20)),
        sa.Column("findings_ingested", sa.Integer(), default=0),
        sa.Column("findings_enriched", sa.Integer(), default=0),
        sa.Column("tickets_created", sa.Integer(), default=0),
        sa.Column("alerts_sent", sa.Integer(), default=0),
        sa.Column("error_summary", sa.Text()),
    )

    op.create_table(
        "asset_cmdb",
        sa.Column("asset_id", sa.String(100), primary_key=True),
        sa.Column("hostname", sa.String(255)),
        sa.Column("ip_address", postgresql.INET()),
        sa.Column("criticality_tier", sa.Integer(), nullable=False),
        sa.Column("owner_team", sa.String(100)),
        sa.Column("owner_email", sa.String(255)),
        sa.Column("internet_facing", sa.Boolean(), default=False),
        sa.Column("environment", sa.String(30)),
        sa.Column("tags", postgresql.JSONB()),
        sa.Column("last_synced", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("asset_cmdb")
    op.drop_table("enrichment_runs")
    op.drop_table("vuln_records")

"""chain analysis layer — cwe_id, base_composite_score rename, chain columns, chain_analyses table

Revision ID: 0002
Revises: 0001
Create Date: 2026-08-09

Migration order matters (per docs/ChainAnalysisSpec.md §15):
  1. Add cwe_id (feeds CWE-diversity selection; backfill runs separately)
  2. Rename composite_score → base_composite_score (immutable anchor)
  3. Add chain_adjustment, chain_adjusted_score, chain_analysis_id, chain_potential_tier
  4. Create chain_analyses table
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. CWE capture
    op.add_column("vuln_records", sa.Column("cwe_id", sa.String(20)))

    # 2. Rename composite_score → base_composite_score
    op.alter_column("vuln_records", "composite_score", new_column_name="base_composite_score")

    # 3. Chain adjustment columns on vuln_records
    op.add_column(
        "vuln_records",
        sa.Column("chain_adjustment", sa.Numeric(3, 2), server_default="0.0"),
    )
    op.add_column("vuln_records", sa.Column("chain_adjusted_score", sa.Numeric(4, 2)))
    op.add_column("vuln_records", sa.Column("chain_analysis_id", postgresql.UUID(as_uuid=True)))
    op.add_column("vuln_records", sa.Column("chain_potential_tier", sa.String(10)))

    # 4. chain_analyses table
    op.create_table(
        "chain_analyses",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("cve_set_hash", sa.String(64), nullable=False),
        sa.Column("cve_set", postgresql.JSONB(), nullable=False),
        sa.Column("chain_identified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("chain_narrative", sa.Text()),
        sa.Column("chain_cve_sequence", postgresql.JSONB()),
        sa.Column("capability_progression", postgresql.JSONB()),
        sa.Column("confidence", sa.String(10)),
        sa.Column(
            "score_adjustment",
            sa.Numeric(3, 2),
            nullable=False,
            server_default="0.0",
        ),
        sa.Column("potential_tier", sa.String(10)),
        sa.Column("validation_rejections", postgresql.JSONB()),
        sa.Column("model", sa.String(50), nullable=False),
        sa.Column("prompt_version", sa.String(10), nullable=False),
        sa.Column("input_tokens", sa.Integer()),
        sa.Column("output_tokens", sa.Integer()),
        sa.Column("latency_ms", sa.Integer()),
        sa.Column(
            "generated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint("cve_set_hash", "prompt_version"),
    )

    # 5. FK from vuln_records.chain_analysis_id → chain_analyses.id (added last so table exists)
    op.create_foreign_key(
        "vuln_records_chain_analysis_id_fkey",
        "vuln_records",
        "chain_analyses",
        ["chain_analysis_id"],
        ["id"],
    )


def downgrade() -> None:
    op.drop_constraint("vuln_records_chain_analysis_id_fkey", "vuln_records", type_="foreignkey")
    op.drop_table("chain_analyses")
    op.drop_column("vuln_records", "chain_potential_tier")
    op.drop_column("vuln_records", "chain_analysis_id")
    op.drop_column("vuln_records", "chain_adjusted_score")
    op.drop_column("vuln_records", "chain_adjustment")
    op.alter_column("vuln_records", "base_composite_score", new_column_name="composite_score")
    op.drop_column("vuln_records", "cwe_id")

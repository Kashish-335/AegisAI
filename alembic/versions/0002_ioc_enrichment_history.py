"""Add ioc_enrichment_history table.

Revision ID: 0002_ioc_enrichment_history
Revises: 0001_initial_schema
Create Date: 2026-03-12
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "0002_ioc_enrichment_history"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ioc_enrichment_history",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("org_id", sa.Integer(), nullable=False),
        sa.Column("ioc_type", sa.String(length=32), nullable=False),
        sa.Column("ioc_value", sa.String(length=256), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=True),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("enriched_at", sa.Float(), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "idx_ioc_hist_org_type_value",
        "ioc_enrichment_history",
        ["org_id", "ioc_type", "ioc_value"],
        unique=False,
    )
    op.create_index(
        "idx_ioc_hist_enriched_at",
        "ioc_enrichment_history",
        ["enriched_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("idx_ioc_hist_enriched_at", table_name="ioc_enrichment_history")
    op.drop_index("idx_ioc_hist_org_type_value", table_name="ioc_enrichment_history")
    op.drop_table("ioc_enrichment_history")

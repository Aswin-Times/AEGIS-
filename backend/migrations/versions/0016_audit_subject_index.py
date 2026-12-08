"""Index audit-event lookups by subject.

Revision ID: 0016
Revises: 0015
"""

from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Asset history filters by subject ID. Evidence verification also filters by subject type.
    op.create_index(
        "audit_events_subject_idx", "audit_events", ["tenant_id", "subject_id", "subject_type"],
    )


def downgrade() -> None:
    op.drop_index("audit_events_subject_idx", table_name="audit_events")

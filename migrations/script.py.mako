"""${message}

Revision ID: ${up_revision}
Revises: ${down_revision | comma,n}
"""
from migration_utils import run_sql

revision = ${repr(up_revision)}
down_revision = ${repr(down_revision)}
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("${up_revision}.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")

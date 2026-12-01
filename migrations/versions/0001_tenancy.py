"""tenancy, users, roles and sessions"""
from migration_utils import run_sql

revision = "0001_tenancy"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0001_tenancy.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")

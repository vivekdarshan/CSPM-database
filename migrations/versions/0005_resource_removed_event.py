"""record deleted resources separately from fixes"""
from migration_utils import run_sql

revision = "0005_resource_removed_event"
down_revision = "0004_scan_progress"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0005_resource_removed_event.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")

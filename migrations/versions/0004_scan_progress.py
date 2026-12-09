"""live progress for running scans"""
from migration_utils import run_sql

revision = "0004_scan_progress"
down_revision = "0003_worker_queue"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0004_scan_progress.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")

"""background job queue functions"""
from migration_utils import run_sql

revision = "0003_worker_queue"
down_revision = '0002_cloud'
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0003_worker_queue.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")

"""cloud accounts, assets, findings and scans"""
from migration_utils import run_sql

revision = "0002_cloud"
down_revision = '0001_tenancy'
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0002_cloud.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")

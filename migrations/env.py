import os
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine, pool, text

sys.path.insert(0, str(Path(__file__).parent))

config = context.config
if config.config_file_name and config.attributes.get("configure_logging", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

url = config.attributes.get("url") or os.environ.get("MIGRATION_DATABASE_URL")
if not url:
    raise SystemExit("Set MIGRATION_DATABASE_URL (see .env.example).")
if context.is_offline_mode():
    raise SystemExit("Offline mode is not supported.")

engine = create_engine(url, poolclass=pool.NullPool)
with engine.connect() as connection:
    # Two deployments running migrations at once would corrupt the schema
    connection.execute(text("SELECT pg_advisory_lock(727001)"))
    connection.commit()
    context.configure(
        connection=connection,
        version_table_schema="cspm",
        transaction_per_migration=True,
    )
    with context.begin_transaction():
        context.run_migrations()
    connection.commit()

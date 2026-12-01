"""Run a hand-written SQL file as a migration.

The schema relies on Row-Level Security, roles and SECURITY DEFINER functions,
which are much easier to review as plain SQL than as Alembic operations.
"""
from pathlib import Path

from alembic import op

SQL_DIR = Path(__file__).parent / "sql"


def run_sql(filename: str) -> None:
    sql = (SQL_DIR / filename).read_text(encoding="utf-8")
    # The raw cursor skips SQLAlchemy's ":name" and "%" parameter handling
    with op.get_bind().connection.cursor() as cursor:
        cursor.execute(sql)

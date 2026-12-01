# CSPM database

PostgreSQL 17 schema, roles and migrations. The migrations are plain SQL, run by Alembic.

## Run locally (Windows)

You need [uv](https://docs.astral.sh/uv/) (`winget install astral-sh.uv`) and the PostgreSQL 17 binaries in `.local\pgsql`. To get them, download the Windows x64 zip from [EnterpriseDB](https://www.enterprisedb.com/download-postgresql-binaries) and unpack it into `.local`.

Then, in this folder:

| Command                         | When                      |
| ------------------------------- | ------------------------- |
| `.\scripts\local-db.ps1 setup`   | First time only           |
| `.\scripts\local-db.ps1 start`   | After restarting your PC  |
| `.\scripts\local-db.ps1 migrate` | After adding a migration  |
| `.\scripts\local-db.ps1 stop`    | To stop it                |

`setup` generates random passwords and saves them in git-ignored `.env` files here and in `CSPM-api`. The server only accepts connections from this PC, on port 5433.

The bundled 17.6 is for local development only. In production, use a managed PostgreSQL with the latest 17.x release.

## Tenant isolation

1. For each transaction, the API or worker sets `app.tenant_id`.
2. Every table with a `tenant_id` uses `FORCE ROW LEVEL SECURITY`, so other tenants' rows can't be read or changed. If no tenant is set, tenant data isn't visible.
3. Foreign keys between tenant tables include `tenant_id`. PostgreSQL ignores Row-Level Security when it checks foreign keys, so without this a row could point to another tenant's row.

| Role           | Used by                                          |
| -------------- | ------------------------------------------------ |
| `cspm_owner`   | Migrations only                                  |
| `cspm_app`     | The API                                          |
| `cspm_worker`  | The worker                                       |
| `cspm_definer` | Owns the functions below. It can't sign in.      |

None of these roles is a superuser or can bypass Row-Level Security. Sign-in and claiming a scan have to happen before the tenant is known, so each uses a small `SECURITY DEFINER` function.

Row-Level Security protects against mistakes such as a missing filter. Anyone who can run their own SQL as `cspm_app` could set a different tenant, so the API must keep using bound parameters.

The audit log is append-only for the API and the worker: neither can change or delete entries.

## Tables

| Area         | Tables                                                                                 |
| ------------ | -------------------------------------------------------------------------------------- |
| Organisation | `tenants`, `users`, `tenant_members`, `roles`, `invitations`, `audit_logs`             |
| Sign-in      | `auth_sessions`, `login_attempts`                                                      |
| AWS          | `aws_connection_setups`, `cloud_accounts`, `scan_runs`, `discovery_scopes`, `assets`   |
| Results      | `check_results`, `findings`, `finding_events`, `posture_snapshots`                     |
| Other        | `alerts`, `alert_reads`, `remediations`                                                |

No table has a column for AWS credentials.

## Add a migration

1. Create `migrations/versions/0004_name.py` (copy an earlier one) and `migrations/sql/0004_name.sql`.
2. For a tenant table, add `tenant_id`, `ENABLE` and `FORCE` Row-Level Security, the `tenant_rows` policy, foreign keys that include the tenant, and only the grants it needs. Tests in `CSPM-api` fail if the security settings or tenant keys are missing.
3. Update `CSPM-api/app/models.py`, then run the API tests.

Never edit a migration that has already been used in a shared environment.

## Production setup

As an administrator, run `bootstrap.sql` once with the variables `db`, `owner_pw`, `app_pw` and `worker_pw`. Don't put the passwords on the command line. Then set `MIGRATION_DATABASE_URL` and run `uv run alembic upgrade head`. Use TLS (`sslmode=verify-full`) for every connection.

-- Live progress of a running scan, for the job-status API. Only the worker
-- that holds the scan's lease writes it. It holds counts, never customer data:
-- {"phase", "scopesDone", "scopesTotal", "resources", "checksDone",
--  "checksTotal", "findings"}
ALTER TABLE cspm.scan_runs ADD COLUMN progress jsonb;
ALTER TABLE cspm.scan_runs ADD COLUMN progress_updated_at timestamptz;

GRANT UPDATE (progress, progress_updated_at) ON cspm.scan_runs TO cspm_worker;

-- Cloud accounts, discovered assets, check results, findings and alerts.
-- No table here has anywhere to put AWS credentials: the platform only keeps
-- the role ARN and external ID, and STS sessions live in memory.

-- An external ID issued for one new connection. It can be used once.
CREATE TABLE cspm.aws_connection_setups (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES cspm.tenants (id) ON DELETE CASCADE,
    external_id text NOT NULL UNIQUE,
    created_by  uuid NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);
CREATE INDEX ON cspm.aws_connection_setups (tenant_id);

CREATE TABLE cspm.cloud_accounts (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id            uuid NOT NULL REFERENCES cspm.tenants (id) ON DELETE CASCADE,
    provider             text NOT NULL DEFAULT 'aws' CHECK (provider IN ('aws', 'azure', 'gcp')),
    name                 text NOT NULL,
    provider_account_id  text NOT NULL,
    environment          text NOT NULL CHECK (environment IN ('production', 'staging', 'development', 'shared')),
    -- true: scan every region enabled in the account, refreshed on each scan
    scan_all_regions     boolean NOT NULL DEFAULT true,
    regions              text[] NOT NULL,
    status               text NOT NULL CHECK (status IN ('connected', 'pending', 'error', 'disconnected')),
    status_message       text,
    role_arn             text NOT NULL,
    trust_external_id    text NOT NULL UNIQUE,
    connection_checks    jsonb NOT NULL DEFAULT '[]',
    connection_checked_at timestamptz NOT NULL,
    connected_at         timestamptz NOT NULL DEFAULT now(),
    last_scan_at         timestamptz,
    -- Last time every service and region was read without errors
    last_discovery_at    timestamptz,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, provider, provider_account_id)
);

-- Also the job queue: workers claim queued rows (see 0003)
CREATE TABLE cspm.scan_runs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    trigger          text NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    -- partial: finished, but some services or regions could not be read
    status           text NOT NULL DEFAULT 'queued'
                     CHECK (status IN ('queued', 'running', 'succeeded', 'partial', 'failed')),
    requested_by     uuid,
    queued_at        timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz,
    assets_scanned   integer,
    findings_found   integer,
    error            text,
    attempts         integer NOT NULL DEFAULT 0,
    locked_by        text,
    lease_expires_at timestamptz,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cspm.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX one_active_scan_per_account ON cspm.scan_runs (cloud_account_id)
    WHERE status IN ('queued', 'running');
CREATE INDEX ON cspm.scan_runs (queued_at) WHERE status IN ('queued', 'running');
CREATE INDEX ON cspm.scan_runs (tenant_id, cloud_account_id, queued_at DESC);

-- What each scan could and could not read: one row per resource type and
-- region. Assets are only marked deleted when their scope was read in full.
CREATE TABLE cspm.discovery_scopes (
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    resource_type    text NOT NULL,
    region           text NOT NULL,
    complete         boolean NOT NULL,
    error            text,
    last_attempt_at  timestamptz NOT NULL,
    last_success_at  timestamptz,
    PRIMARY KEY (cloud_account_id, resource_type, region),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cspm.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE cspm.assets (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    category         text NOT NULL,
    resource_type    text NOT NULL,
    resource_id      text NOT NULL,
    name             text NOT NULL,
    region           text NOT NULL,
    -- Region the resource was listed from: 'global' for S3, IAM and CloudTrail
    scope_region     text NOT NULL,
    tags             jsonb NOT NULL DEFAULT '{}',
    configuration    jsonb NOT NULL,
    exposure         text NOT NULL DEFAULT 'none'
                     CHECK (exposure IN ('none', 'potential', 'likely', 'confirmed', 'unknown')),
    -- deleted: its scope was read in full and it was gone
    -- not_visible: its region is no longer scanned, so its state is unknown
    lifecycle        text NOT NULL DEFAULT 'active'
                     CHECK (lifecycle IN ('active', 'deleted', 'not_visible')),
    lifecycle_changed_at timestamptz,
    first_seen_at    timestamptz NOT NULL,
    last_seen_at     timestamptz NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (cloud_account_id, resource_type, region, resource_id),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cspm.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cspm.assets (tenant_id, lifecycle, resource_type);

-- Latest outcome of each rule on each asset, including passes
CREATE TABLE cspm.check_results (
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    asset_id         uuid NOT NULL,
    rule_id          text NOT NULL,
    -- unknown: the data could not be read, so it is neither a pass nor a fail
    status           text NOT NULL CHECK (status IN ('pass', 'fail', 'not_applicable', 'unknown')),
    reason           text NOT NULL,
    evidence         jsonb NOT NULL DEFAULT '{}',
    -- Result for each compliance control this rule covers, e.g. {"5.2": "fail"}
    controls         jsonb NOT NULL DEFAULT '{}',
    evaluated_at     timestamptz NOT NULL,
    PRIMARY KEY (asset_id, rule_id),
    FOREIGN KEY (tenant_id, asset_id)
        REFERENCES cspm.assets (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cspm.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cspm.check_results (tenant_id, cloud_account_id);

CREATE TABLE cspm.findings (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    asset_id         uuid NOT NULL,
    rule_id          text NOT NULL,
    title            text NOT NULL,
    description      text NOT NULL,
    severity         text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    status           text NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'in_progress', 'resolved', 'suppressed')),
    category         text NOT NULL,
    exposure         text NOT NULL DEFAULT 'none'
                     CHECK (exposure IN ('none', 'potential', 'likely', 'confirmed', 'unknown')),
    evidence         jsonb NOT NULL DEFAULT '{}',
    compliance_refs  text[] NOT NULL DEFAULT '{}',
    cli_command      text,
    first_seen_at    timestamptz NOT NULL,
    last_seen_at     timestamptz NOT NULL,
    resolved_at      timestamptz,
    UNIQUE (tenant_id, id),
    UNIQUE (asset_id, rule_id),
    FOREIGN KEY (tenant_id, asset_id)
        REFERENCES cspm.assets (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cspm.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cspm.findings (tenant_id, status, severity);
CREATE INDEX ON cspm.findings (tenant_id, cloud_account_id);

CREATE TABLE cspm.finding_events (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL,
    finding_id uuid NOT NULL,
    type       text NOT NULL CHECK (type IN ('detected', 'status_changed', 'resolved_by_scan')),
    actor_id   uuid,
    actor_name text NOT NULL,
    status     text,
    reason     text,
    note       text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES cspm.findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cspm.finding_events (tenant_id, finding_id, created_at);

CREATE TABLE cspm.alerts (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL REFERENCES cspm.tenants (id) ON DELETE CASCADE,
    type             text NOT NULL,
    severity         text,
    title            text NOT NULL,
    message          text NOT NULL,
    finding_id       uuid,
    cloud_account_id uuid,
    created_at       timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES cspm.findings (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cspm.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cspm.alerts (tenant_id, created_at DESC);

-- Read state is per person
CREATE TABLE cspm.alert_reads (
    tenant_id uuid NOT NULL,
    alert_id  uuid NOT NULL,
    user_id   uuid NOT NULL,
    read_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (alert_id, user_id),
    FOREIGN KEY (tenant_id, alert_id)
        REFERENCES cspm.alerts (tenant_id, id) ON DELETE CASCADE
);

-- Read-only for now: the platform has no write access to customer accounts,
-- so nothing creates these rows yet. `details` follows RemediationAction.
CREATE TABLE cspm.remediations (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    finding_id       uuid NOT NULL,
    status           text NOT NULL,
    requested_by     text NOT NULL,
    requested_at     timestamptz NOT NULL DEFAULT now(),
    details          jsonb NOT NULL DEFAULT '{}',
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES cspm.findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cspm.remediations (tenant_id, requested_at DESC);

-- Daily totals behind the dashboard's trend chart
CREATE TABLE cspm.posture_snapshots (
    tenant_id     uuid NOT NULL REFERENCES cspm.tenants (id) ON DELETE CASCADE,
    day           date NOT NULL,
    score         integer NOT NULL,
    critical      integer NOT NULL,
    high          integer NOT NULL,
    medium        integer NOT NULL,
    low           integer NOT NULL,
    informational integer NOT NULL,
    PRIMARY KEY (tenant_id, day)
);

---------------------------------------------------------------- row-level security
-- The same policy on every tenant table, so none can be missed

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'aws_connection_setups', 'cloud_accounts', 'scan_runs', 'discovery_scopes',
        'assets', 'check_results', 'findings', 'finding_events', 'alerts',
        'alert_reads', 'remediations', 'posture_snapshots']
    LOOP
        EXECUTE format('ALTER TABLE cspm.%I ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_rows ON cspm.%I TO cspm_app, cspm_worker
                 USING (tenant_id = cspm.current_tenant_id())
                 WITH CHECK (tenant_id = cspm.current_tenant_id())', t);
    END LOOP;
END $$;

---------------------------------------------------------------- grants: API

GRANT SELECT, INSERT ON cspm.aws_connection_setups TO cspm_app;
GRANT UPDATE (used_at) ON cspm.aws_connection_setups TO cspm_app;
GRANT SELECT, INSERT, DELETE ON cspm.cloud_accounts TO cspm_app;
GRANT UPDATE (name, environment, scan_all_regions, regions, status, status_message,
              connection_checks, connection_checked_at) ON cspm.cloud_accounts TO cspm_app;
GRANT SELECT, INSERT ON cspm.scan_runs TO cspm_app;
GRANT SELECT ON cspm.discovery_scopes, cspm.assets, cspm.check_results,
                cspm.remediations, cspm.posture_snapshots TO cspm_app;
-- People triage findings; only scans create, resolve or rewrite them
GRANT SELECT ON cspm.findings TO cspm_app;
GRANT UPDATE (status) ON cspm.findings TO cspm_app;
GRANT SELECT, INSERT ON cspm.finding_events, cspm.alerts, cspm.alert_reads TO cspm_app;

---------------------------------------------------------------- grants: worker

GRANT SELECT ON cspm.tenants TO cspm_worker;
GRANT SELECT ON cspm.cloud_accounts TO cspm_worker;
GRANT UPDATE (regions, status, status_message, last_scan_at, last_discovery_at)
    ON cspm.cloud_accounts TO cspm_worker;
GRANT SELECT ON cspm.scan_runs TO cspm_worker;
GRANT UPDATE (status, finished_at, assets_scanned, findings_found, error, locked_by, lease_expires_at)
    ON cspm.scan_runs TO cspm_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON cspm.discovery_scopes, cspm.check_results TO cspm_worker;
GRANT SELECT, INSERT, UPDATE ON cspm.assets, cspm.findings, cspm.posture_snapshots TO cspm_worker;
GRANT SELECT, INSERT ON cspm.finding_events, cspm.alerts TO cspm_worker;

-- Claiming a job has to look across tenants. These two functions are the only
-- way to do that, and they return nothing but IDs. The worker then sets
-- app.tenant_id and does everything else under Row-Level Security.

CREATE POLICY definer ON cspm.scan_runs      TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON cspm.cloud_accounts TO cspm_definer USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON cspm.scan_runs TO cspm_definer;
GRANT SELECT ON cspm.cloud_accounts TO cspm_definer;

-- Takes the oldest waiting scan. If a worker died, its scan becomes available
-- again when the lease runs out, up to p_max_attempts times.
CREATE FUNCTION cspm.worker_claim_scan(
    p_worker text, p_lease interval, p_max_attempts integer)
    RETURNS TABLE (scan_id uuid, tenant_id uuid, cloud_account_id uuid, attempt integer)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        UPDATE cspm.scan_runs r
           SET status = 'failed', finished_at = now(), locked_by = NULL, lease_expires_at = NULL,
               error = 'The scan stopped unexpectedly several times. Try again.'
         WHERE r.status = 'running' AND r.lease_expires_at < now() AND r.attempts >= p_max_attempts;

        RETURN QUERY
        UPDATE cspm.scan_runs r
           SET status = 'running', attempts = r.attempts + 1, locked_by = p_worker,
               started_at = now(), lease_expires_at = now() + p_lease
         WHERE r.id = (
                SELECT q.id FROM cspm.scan_runs q
                 WHERE q.status = 'queued'
                    OR (q.status = 'running' AND q.lease_expires_at < now())
                 ORDER BY q.queued_at
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED)
        RETURNING r.id, r.tenant_id, r.cloud_account_id, r.attempts;
    END $$;

-- Queues a scan for each connected account not scanned (or tried) recently
CREATE FUNCTION cspm.worker_enqueue_due_scans(p_every interval)
    RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    DECLARE n integer;
    BEGIN
        INSERT INTO cspm.scan_runs (tenant_id, cloud_account_id, trigger)
        SELECT a.tenant_id, a.id, 'scheduled'
          FROM cspm.cloud_accounts a
         WHERE a.status = 'connected'
           AND a.connected_at < now() - p_every
           AND NOT EXISTS (SELECT 1 FROM cspm.scan_runs r
                            WHERE r.cloud_account_id = a.id
                              AND (r.status IN ('queued', 'running') OR r.queued_at > now() - p_every))
        ON CONFLICT DO NOTHING;
        GET DIAGNOSTICS n = ROW_COUNT;
        RETURN n;
    END $$;

GRANT CREATE ON SCHEMA cspm TO cspm_definer;
ALTER FUNCTION cspm.worker_claim_scan(text, interval, integer) OWNER TO cspm_definer;
ALTER FUNCTION cspm.worker_enqueue_due_scans(interval) OWNER TO cspm_definer;
REVOKE CREATE ON SCHEMA cspm FROM cspm_definer;

SET LOCAL ROLE cspm_definer;
REVOKE ALL ON FUNCTION cspm.worker_claim_scan(text, interval, integer),
                       cspm.worker_enqueue_due_scans(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cspm.worker_claim_scan(text, interval, integer),
                          cspm.worker_enqueue_due_scans(interval) TO cspm_worker;
RESET ROLE;

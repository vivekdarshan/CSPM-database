-- A finding whose resource was deleted is closed, but it wasn't fixed.
-- 'resource_removed' keeps those out of "fixed" counts and reports.
ALTER TABLE cspm.finding_events DROP CONSTRAINT finding_events_type_check;
ALTER TABLE cspm.finding_events ADD CONSTRAINT finding_events_type_check
    CHECK (type IN ('detected', 'status_changed', 'resolved_by_scan', 'resource_removed'));

-- Earlier scans recorded deletions as fixes, and their note says which ones.
-- FORCE row-level security applies to the owner too, so lift it for this one
-- statement. The migration is a single transaction, so no other session ever
-- sees the table without it.
ALTER TABLE cspm.finding_events NO FORCE ROW LEVEL SECURITY;
UPDATE cspm.finding_events
   SET type = 'resource_removed'
 WHERE type = 'resolved_by_scan' AND note = 'The resource was deleted.';
ALTER TABLE cspm.finding_events FORCE ROW LEVEL SECURITY;

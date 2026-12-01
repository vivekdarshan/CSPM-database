-- Tenants, users, roles, memberships, sessions and the audit log.
--
-- How tenant isolation works
--   1. The API/worker sets app.tenant_id and app.user_id for each transaction.
--   2. Every tenant table has FORCE ROW LEVEL SECURITY, so rows of any other
--      tenant are invisible and cannot be written. With nothing set, the
--      policies match no rows (fail closed).
--   3. Child tables reference parents by (tenant_id, id). Foreign key checks
--      ignore RLS, so without this a row could point at another tenant's row.

GRANT USAGE ON SCHEMA cspm TO cspm_app, cspm_worker, cspm_definer;

CREATE FUNCTION cspm.current_tenant_id() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE FUNCTION cspm.current_user_id() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;

REVOKE ALL ON FUNCTION cspm.current_tenant_id(), cspm.current_user_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cspm.current_tenant_id(), cspm.current_user_id()
    TO cspm_app, cspm_worker, cspm_definer;

---------------------------------------------------------------- tables

CREATE TABLE cspm.roles (
    key         text PRIMARY KEY,
    name        text   NOT NULL UNIQUE,
    description text   NOT NULL,
    permissions text[] NOT NULL
);

INSERT INTO cspm.roles (key, name, description, permissions) VALUES
    ('owner', 'Owner', 'Full control, including other owners.', ARRAY[
        'dashboard:read','accounts:read','accounts:manage','scans:run','assets:read',
        'findings:read','findings:manage','compliance:read','alerts:read',
        'remediations:read','settings:manage','members:read','members:manage',
        'owners:manage','audit:read']),
    ('admin', 'Administrator', 'Manages cloud accounts, settings and members, but not owners.', ARRAY[
        'dashboard:read','accounts:read','accounts:manage','scans:run','assets:read',
        'findings:read','findings:manage','compliance:read','alerts:read',
        'remediations:read','settings:manage','members:read','members:manage',
        'audit:read']),
    ('analyst', 'Security Analyst', 'Runs scans and triages findings.', ARRAY[
        'dashboard:read','accounts:read','scans:run','assets:read',
        'findings:read','findings:manage','compliance:read','alerts:read',
        'remediations:read','members:read']),
    ('viewer', 'Read-only User', 'Can view everything except the audit log and members.', ARRAY[
        'dashboard:read','accounts:read','assets:read','findings:read',
        'compliance:read','alerts:read','remediations:read']);

CREATE TABLE cspm.tenants (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name                    text NOT NULL CHECK (length(btrim(name)) BETWEEN 2 AND 100),
    require_second_approver boolean NOT NULL DEFAULT true,
    created_at              timestamptz NOT NULL DEFAULT now()
);

-- A person, who may belong to several tenants
CREATE TABLE cspm.users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email         text NOT NULL CHECK (email = lower(email)),
    full_name     text NOT NULL CHECK (length(btrim(full_name)) BETWEEN 1 AND 100),
    password_hash text NOT NULL,
    is_active     boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (email)
);

CREATE TABLE cspm.tenant_members (
    id         uuid NOT NULL PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES cspm.tenants (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES cspm.users (id) ON DELETE CASCADE,
    role_key   text NOT NULL REFERENCES cspm.roles (key),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id)
);
CREATE INDEX ON cspm.tenant_members (user_id);

CREATE TABLE cspm.invitations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES cspm.tenants (id) ON DELETE CASCADE,
    email       text NOT NULL CHECK (email = lower(email)),
    role_key    text NOT NULL REFERENCES cspm.roles (key),
    token_hash  bytea NOT NULL UNIQUE,
    invited_by  uuid NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    accepted_at timestamptz
);
CREATE INDEX ON cspm.invitations (tenant_id);

-- Refresh tokens. Only hashes are stored. A family is one sign-in.
CREATE TABLE cspm.auth_sessions (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id  uuid NOT NULL,
    user_id    uuid NOT NULL REFERENCES cspm.users (id) ON DELETE CASCADE,
    tenant_id  uuid NOT NULL REFERENCES cspm.tenants (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    rotated_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX ON cspm.auth_sessions (family_id);

CREATE TABLE cspm.login_attempts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email      text NOT NULL,
    ip         text NOT NULL,
    succeeded  boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON cspm.login_attempts (email, created_at);
CREATE INDEX ON cspm.login_attempts (ip, created_at);

-- Append-only: no role below is granted UPDATE or DELETE. actor_name is a
-- copy, so entries stay readable after a user is removed.
CREATE TABLE cspm.audit_logs (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES cspm.tenants (id),
    actor_id    uuid,
    actor_name  text NOT NULL,
    action      text NOT NULL,
    target_type text,
    target_id   text,
    ip          text,
    details     jsonb NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON cspm.audit_logs (tenant_id, created_at DESC, id);

---------------------------------------------------------------- row-level security

ALTER TABLE cspm.tenants        ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE cspm.users          ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE cspm.tenant_members ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE cspm.invitations    ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE cspm.auth_sessions  ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE cspm.login_attempts ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE cspm.audit_logs     ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

-- Members of the current tenant, plus your own memberships elsewhere (read
-- only, so the app can offer "switch organisation")
CREATE POLICY tenant_rows ON cspm.tenant_members TO cspm_app
    USING (tenant_id = cspm.current_tenant_id())
    WITH CHECK (tenant_id = cspm.current_tenant_id());
CREATE POLICY own_memberships ON cspm.tenant_members FOR SELECT TO cspm_app
    USING (user_id = cspm.current_user_id());

CREATE POLICY current_tenant ON cspm.tenants TO cspm_app, cspm_worker
    USING (id = cspm.current_tenant_id())
    WITH CHECK (id = cspm.current_tenant_id());
CREATE POLICY own_tenants ON cspm.tenants FOR SELECT TO cspm_app
    USING (EXISTS (SELECT 1 FROM cspm.tenant_members m
                   WHERE m.tenant_id = tenants.id AND m.user_id = cspm.current_user_id()));

CREATE POLICY visible_users ON cspm.users FOR SELECT TO cspm_app
    USING (id = cspm.current_user_id()
           OR EXISTS (SELECT 1 FROM cspm.tenant_members m
                      WHERE m.user_id = users.id AND m.tenant_id = cspm.current_tenant_id()));

CREATE POLICY tenant_rows ON cspm.invitations TO cspm_app
    USING (tenant_id = cspm.current_tenant_id())
    WITH CHECK (tenant_id = cspm.current_tenant_id());
CREATE POLICY tenant_rows ON cspm.audit_logs TO cspm_app, cspm_worker
    USING (tenant_id = cspm.current_tenant_id())
    WITH CHECK (tenant_id = cspm.current_tenant_id());

-- cspm_definer is only reachable through the functions below
CREATE POLICY definer ON cspm.tenants        TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON cspm.users          TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON cspm.tenant_members TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON cspm.invitations    TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON cspm.auth_sessions  TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON cspm.login_attempts TO cspm_definer USING (true) WITH CHECK (true);

---------------------------------------------------------------- grants

GRANT SELECT ON cspm.roles TO cspm_app;
GRANT SELECT ON cspm.tenants TO cspm_app;
GRANT UPDATE (require_second_approver) ON cspm.tenants TO cspm_app;
-- password_hash is deliberately missing: only auth_find_user() can read it
GRANT SELECT (id, email, full_name, is_active, created_at) ON cspm.users TO cspm_app;
GRANT SELECT, DELETE ON cspm.tenant_members TO cspm_app;
GRANT UPDATE (role_key) ON cspm.tenant_members TO cspm_app;
GRANT SELECT, INSERT, DELETE ON cspm.invitations TO cspm_app;
GRANT SELECT, INSERT ON cspm.audit_logs TO cspm_app;
GRANT INSERT ON cspm.audit_logs TO cspm_worker;

GRANT SELECT, INSERT ON cspm.tenants, cspm.users, cspm.tenant_members TO cspm_definer;
GRANT SELECT, UPDATE ON cspm.invitations TO cspm_definer;
GRANT SELECT, INSERT, UPDATE ON cspm.auth_sessions TO cspm_definer;
GRANT SELECT, INSERT, DELETE ON cspm.login_attempts TO cspm_definer;

---------------------------------------------------------------- sign-in functions
-- These run before a tenant is known. Each does one narrow thing.

CREATE FUNCTION cspm.auth_find_user(p_email text)
    RETURNS TABLE (user_id uuid, full_name text, password_hash text, is_active boolean)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT u.id, u.full_name, u.password_hash, u.is_active
        FROM cspm.users u WHERE u.email = lower(p_email)
    $$;

-- Creates a person, their organisation and an owner membership together.
-- Raises unique_violation if the email is taken.
CREATE FUNCTION cspm.auth_register(
    p_email text, p_full_name text, p_password_hash text, p_tenant_name text,
    OUT user_id uuid, OUT tenant_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        INSERT INTO cspm.users (email, full_name, password_hash)
            VALUES (lower(p_email), btrim(p_full_name), p_password_hash)
            RETURNING id INTO user_id;
        INSERT INTO cspm.tenants (name) VALUES (btrim(p_tenant_name))
            RETURNING id INTO tenant_id;
        INSERT INTO cspm.tenant_members (tenant_id, user_id, role_key)
            VALUES (auth_register.tenant_id, auth_register.user_id, 'owner');
    END $$;

CREATE FUNCTION cspm.auth_record_attempt(p_email text, p_ip text, p_succeeded boolean)
    RETURNS void
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        DELETE FROM cspm.login_attempts WHERE created_at < now() - interval '1 day';
        INSERT INTO cspm.login_attempts (email, ip, succeeded)
            VALUES (lower(p_email), p_ip, p_succeeded);
    $$;

-- Failures for this email since its last success, and for this IP, in 15 minutes
CREATE FUNCTION cspm.auth_recent_failures(
    p_email text, p_ip text, OUT by_email bigint, OUT by_ip bigint)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT
            (SELECT count(*) FROM cspm.login_attempts a
              WHERE a.email = lower(p_email) AND NOT a.succeeded
                AND a.created_at > now() - interval '15 minutes'
                AND a.created_at > coalesce(
                    (SELECT max(s.created_at) FROM cspm.login_attempts s
                      WHERE s.email = lower(p_email) AND s.succeeded), '-infinity')),
            (SELECT count(*) FROM cspm.login_attempts a
              WHERE a.ip = p_ip AND NOT a.succeeded
                AND a.created_at > now() - interval '15 minutes')
    $$;

CREATE FUNCTION cspm.auth_create_session(
    p_user_id uuid, p_tenant_id uuid, p_token_hash bytea, p_ttl interval)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM cspm.tenant_members m JOIN cspm.users u ON u.id = m.user_id
                       WHERE m.user_id = p_user_id AND m.tenant_id = p_tenant_id AND u.is_active) THEN
            RAISE EXCEPTION 'not a member' USING ERRCODE = 'insufficient_privilege';
        END IF;
        INSERT INTO cspm.auth_sessions (family_id, user_id, tenant_id, token_hash, expires_at)
            VALUES (gen_random_uuid(), p_user_id, p_tenant_id, p_token_hash, now() + p_ttl);
    END $$;

-- Swaps a refresh token for a new one. Returns no row if the token is not
-- usable. Using an already-swapped token after the grace period looks like
-- theft, so it ends the whole sign-in. The grace period covers a page reload
-- that loses the response. The new token keeps the original expiry.
CREATE FUNCTION cspm.auth_rotate_session(
    p_old_hash bytea, p_new_hash bytea, p_grace interval)
    RETURNS TABLE (user_id uuid, tenant_id uuid, expires_at timestamptz)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    DECLARE s cspm.auth_sessions;
    BEGIN
        SELECT * INTO s FROM cspm.auth_sessions a WHERE a.token_hash = p_old_hash FOR UPDATE;
        IF NOT FOUND OR s.revoked_at IS NOT NULL OR s.expires_at <= now() THEN
            RETURN;
        END IF;
        IF s.rotated_at IS NOT NULL AND s.rotated_at < now() - p_grace THEN
            UPDATE cspm.auth_sessions a SET revoked_at = now()
                WHERE a.family_id = s.family_id AND a.revoked_at IS NULL;
            RETURN;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM cspm.tenant_members m JOIN cspm.users u ON u.id = m.user_id
                       WHERE m.user_id = s.user_id AND m.tenant_id = s.tenant_id AND u.is_active) THEN
            RETURN;
        END IF;
        UPDATE cspm.auth_sessions a SET rotated_at = coalesce(a.rotated_at, now()) WHERE a.id = s.id;
        INSERT INTO cspm.auth_sessions (family_id, user_id, tenant_id, token_hash, expires_at)
            VALUES (s.family_id, s.user_id, s.tenant_id, p_new_hash, s.expires_at);
        RETURN QUERY SELECT s.user_id, s.tenant_id, s.expires_at;
    END $$;

-- Signs out: ends every token from the same sign-in
CREATE FUNCTION cspm.auth_revoke_session(p_token_hash bytea)
    RETURNS TABLE (user_id uuid, tenant_id uuid)
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        UPDATE cspm.auth_sessions a SET revoked_at = now()
         WHERE a.revoked_at IS NULL AND a.family_id =
               (SELECT s.family_id FROM cspm.auth_sessions s WHERE s.token_hash = p_token_hash);
        SELECT s.user_id, s.tenant_id FROM cspm.auth_sessions s WHERE s.token_hash = p_token_hash;
    $$;

CREATE FUNCTION cspm.auth_find_invitation(p_token_hash bytea)
    RETURNS TABLE (email text, tenant_name text)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT i.email, t.name
        FROM cspm.invitations i JOIN cspm.tenants t ON t.id = i.tenant_id
        WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.expires_at > now()
    $$;

-- Joins the invited person to the tenant, creating their user if needed. For
-- an existing user the API must have checked their password first.
CREATE FUNCTION cspm.auth_accept_invitation(
    p_token_hash bytea, p_full_name text, p_password_hash text)
    RETURNS TABLE (user_id uuid, tenant_id uuid, role_key text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    DECLARE i cspm.invitations; v_user uuid;
    BEGIN
        SELECT * INTO i FROM cspm.invitations x
            WHERE x.token_hash = p_token_hash AND x.accepted_at IS NULL AND x.expires_at > now()
            FOR UPDATE;
        IF NOT FOUND THEN RETURN; END IF;
        SELECT u.id INTO v_user FROM cspm.users u WHERE u.email = i.email;
        IF v_user IS NULL THEN
            IF p_password_hash IS NULL THEN RETURN; END IF;
            INSERT INTO cspm.users (email, full_name, password_hash)
                VALUES (i.email, btrim(p_full_name), p_password_hash) RETURNING id INTO v_user;
        ELSIF p_password_hash IS NOT NULL THEN
            -- The account appeared after the API looked; don't join it unchecked
            RETURN;
        END IF;
        INSERT INTO cspm.tenant_members (tenant_id, user_id, role_key)
            VALUES (i.tenant_id, v_user, i.role_key)
            ON CONFLICT ON CONSTRAINT tenant_members_tenant_id_user_id_key DO NOTHING;
        UPDATE cspm.invitations x SET accepted_at = now() WHERE x.id = i.id;
        RETURN QUERY SELECT v_user, i.tenant_id, i.role_key;
    END $$;

-- A tenant must always keep an owner. The per-tenant lock stops two owners
-- removing each other at the same moment.
CREATE FUNCTION cspm.keep_one_owner() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        IF OLD.role_key = 'owner' AND (TG_OP = 'DELETE' OR NEW.role_key <> 'owner') THEN
            PERFORM pg_advisory_xact_lock(hashtextextended(OLD.tenant_id::text, 1));
            IF NOT EXISTS (SELECT 1 FROM cspm.tenant_members m
                           WHERE m.tenant_id = OLD.tenant_id AND m.role_key = 'owner' AND m.id <> OLD.id) THEN
                RAISE EXCEPTION 'An organisation must have at least one owner.'
                    USING ERRCODE = 'check_violation', CONSTRAINT = 'keep_one_owner';
            END IF;
        END IF;
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END $$;
CREATE TRIGGER keep_one_owner BEFORE UPDATE OR DELETE ON cspm.tenant_members
    FOR EACH ROW EXECUTE FUNCTION cspm.keep_one_owner();

---------------------------------------------------------------- hand over the functions

GRANT CREATE ON SCHEMA cspm TO cspm_definer;
ALTER FUNCTION cspm.auth_find_user(text) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_register(text, text, text, text) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_record_attempt(text, text, boolean) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_recent_failures(text, text) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_create_session(uuid, uuid, bytea, interval) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_rotate_session(bytea, bytea, interval) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_revoke_session(bytea) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_find_invitation(bytea) OWNER TO cspm_definer;
ALTER FUNCTION cspm.auth_accept_invitation(bytea, text, text) OWNER TO cspm_definer;
REVOKE CREATE ON SCHEMA cspm FROM cspm_definer;

-- Functions are executable by everyone unless revoked. cspm_owner can act as
-- cspm_definer, so switch to it to change privileges on its functions.
SET LOCAL ROLE cspm_definer;
REVOKE ALL ON FUNCTION
    cspm.auth_find_user(text),
    cspm.auth_register(text, text, text, text),
    cspm.auth_record_attempt(text, text, boolean),
    cspm.auth_recent_failures(text, text),
    cspm.auth_create_session(uuid, uuid, bytea, interval),
    cspm.auth_rotate_session(bytea, bytea, interval),
    cspm.auth_revoke_session(bytea),
    cspm.auth_find_invitation(bytea),
    cspm.auth_accept_invitation(bytea, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    cspm.auth_find_user(text),
    cspm.auth_register(text, text, text, text),
    cspm.auth_record_attempt(text, text, boolean),
    cspm.auth_recent_failures(text, text),
    cspm.auth_create_session(uuid, uuid, bytea, interval),
    cspm.auth_rotate_session(bytea, bytea, interval),
    cspm.auth_revoke_session(bytea),
    cspm.auth_find_invitation(bytea),
    cspm.auth_accept_invitation(bytea, text, text)
    TO cspm_app;
RESET ROLE;

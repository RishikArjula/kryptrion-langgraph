-- KRYPTRION LangGraph AI Engine — Migration 003: Runtime Role Provisioning
-- Target: Supabase-hosted PostgreSQL (run BEFORE 002_rls_and_roles.sql)
--
-- Execution & Secret Handling:
--   - Execute out-of-band strictly as `postgres` (the Supabase owner role).
--   - NEVER embed a password, secret, or credential in this file or in Git.
--   - After running this script, the operator MUST set the role password separately
--     using a secure interactive `psql` prompt before configuring the application
--     connection:
--         \password kryptrion_engine_runtime
--   - Grants NO role memberships, NO table ownership, and NO access to `public` or `rag`.

BEGIN;

-- Preflight check: fail closed unless executing as `postgres`, or if the role already exists
DO $$
BEGIN
    IF current_user <> 'postgres' THEN
        RAISE EXCEPTION 'Migration 003 must be executed as postgres, not %.', current_user;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kryptrion_engine_runtime') THEN
        RAISE EXCEPTION 'Role kryptrion_engine_runtime already exists. Refusing to overwrite.';
    END IF;
END
$$;

-- Create role without an inline password; set password separately via `psql` `\password`
CREATE ROLE kryptrion_engine_runtime
    WITH LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOBYPASSRLS
    NOREPLICATION;

-- Post-creation assertions: verify least-privilege attributes and zero role memberships
DO $$
DECLARE
    v_role RECORD;
    v_membership_count INTEGER;
BEGIN
    SELECT
        oid,
        rolcanlogin,
        rolsuper,
        rolcreatedb,
        rolcreaterole,
        rolinherit,
        rolbypassrls,
        rolreplication
      INTO v_role
      FROM pg_roles
     WHERE rolname = 'kryptrion_engine_runtime';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Post-creation check failed: kryptrion_engine_runtime not found.';
    END IF;

    IF NOT v_role.rolcanlogin
        OR v_role.rolsuper
        OR v_role.rolcreatedb
        OR v_role.rolcreaterole
        OR v_role.rolinherit
        OR v_role.rolbypassrls
        OR v_role.rolreplication THEN
        RAISE EXCEPTION 'Post-creation check failed: kryptrion_engine_runtime attributes do not match least-privilege requirements.';
    END IF;

    SELECT count(*)
      INTO v_membership_count
      FROM pg_auth_members m
     WHERE m.member = v_role.oid;

    IF v_membership_count > 0 THEN
        RAISE EXCEPTION 'Post-creation check failed: kryptrion_engine_runtime has % role memberships.', v_membership_count;
    END IF;
END
$$;

COMMIT;

-- Post-creation verification query for operator inspection
SELECT
    r.rolname,
    r.rolcanlogin,
    r.rolsuper,
    r.rolcreatedb,
    r.rolcreaterole,
    r.rolinherit,
    r.rolbypassrls,
    r.rolreplication,
    (
        SELECT count(*)
        FROM pg_auth_members m
        WHERE m.member = r.oid
    ) AS role_membership_count
FROM pg_roles r
WHERE r.rolname = 'kryptrion_engine_runtime';

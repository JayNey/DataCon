BEGIN;

-- Serialize concurrent migration runs, matching 005-013. All DDL and trigger
-- replacements below are idempotent so 001..014 can be applied twice in a row.
SELECT pg_advisory_xact_lock(hashtext('datacon:migrations'));

-- T17a (v0.3): extend job contract version constraints and parent/demotion
-- guards to IN (2, 3) with same-generation enforcement, add additive nullable
-- v3 columns on jobs, and create the intake_records table. Existing v1/v2
-- exception substrings are preserved for zero regression on historical tests.
ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS ecosystem text,
    ADD COLUMN IF NOT EXISTS toolchain_profile text,
    ADD COLUMN IF NOT EXISTS intake_digest text;

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_job_contract_version_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_job_contract_version_check
    CHECK (job_contract_version IN (1, 2, 3));

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_identity_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_identity_check
    CHECK (
        (job_contract_version = 1
         AND family_id IS NULL AND job_kind IS NULL
         AND parent_job_id IS NULL AND round_no IS NULL)
        OR
        (job_contract_version IN (2, 3) AND (
            (job_kind = 'family' AND parent_job_id IS NULL
             AND round_no IS NULL AND family_id = job_id)
            OR
            (job_kind = 'campaign' AND parent_job_id IS NOT NULL
             AND round_no IS NULL AND family_id = parent_job_id
             AND parent_job_id <> job_id)
            OR
            (job_kind = 'round' AND parent_job_id IS NOT NULL
             AND round_no IS NOT NULL AND round_no >= 1
             AND family_id = parent_job_id
             AND parent_job_id <> job_id)
        ))
    );

CREATE OR REPLACE FUNCTION datacon_jobs_parent_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    parent_kind text;
    parent_version integer;
    parent_state text;
BEGIN
    IF NEW.parent_job_id IS NULL THEN
        RETURN NEW;
    END IF;

    SELECT job_kind, job_contract_version, state
      INTO parent_kind, parent_version, parent_state
      FROM jobs
     WHERE job_id = NEW.parent_job_id
       FOR KEY SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'jobs_parent_job_id_must_reference_v2_family'
            USING ERRCODE = '23514';
    END IF;

    IF parent_version IS NULL
       OR parent_version NOT IN (2, 3)
       OR NEW.job_contract_version IS DISTINCT FROM parent_version
       OR parent_kind IS DISTINCT FROM 'family' THEN
        RAISE EXCEPTION 'jobs_parent_job_id_must_reference_v2_family'
            USING ERRCODE = '23514';
    END IF;

    IF parent_state IS DISTINCT FROM 'AGGREGATING' THEN
        RAISE EXCEPTION 'jobs_parent_job_id_must_be_aggregating_family'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS jobs_parent_guard ON jobs;
CREATE TRIGGER jobs_parent_guard
    BEFORE INSERT OR UPDATE OF parent_job_id, job_contract_version ON jobs
    FOR EACH ROW EXECUTE FUNCTION datacon_jobs_parent_guard();

CREATE OR REPLACE FUNCTION datacon_jobs_parent_demotion_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.job_contract_version IN (2, 3) AND OLD.job_kind = 'family' THEN
        IF NEW.job_contract_version IS DISTINCT FROM OLD.job_contract_version
           OR NEW.job_kind IS DISTINCT FROM 'family' THEN
            IF EXISTS (
                SELECT 1 FROM jobs WHERE parent_job_id = OLD.job_id
            ) THEN
                RAISE EXCEPTION 'jobs_family_parent_demotion_with_live_child'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS jobs_parent_demotion_guard ON jobs;
CREATE TRIGGER jobs_parent_demotion_guard
    BEFORE UPDATE OF job_contract_version, job_kind, family_id ON jobs
    FOR EACH ROW EXECUTE FUNCTION datacon_jobs_parent_demotion_guard();

CREATE TABLE IF NOT EXISTS intake_records (
    intake_id uuid PRIMARY KEY,
    family_id uuid NOT NULL REFERENCES jobs(job_id),
    cve_id text NOT NULL,
    ecosystem text NOT NULL,
    intake_digest text NOT NULL,
    manifest_json jsonb NOT NULL,
    bundle_digest text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT intake_records_family_unique UNIQUE (family_id),
    CONSTRAINT intake_records_digest_format
        CHECK (intake_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT intake_records_bundle_digest_format
        CHECK (bundle_digest ~ '^sha256:[0-9a-f]{64}$')
);

COMMIT;

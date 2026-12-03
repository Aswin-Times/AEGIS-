"""Shared login attempt limits.

Revision ID: 0015
Revises: 0014
"""

from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE login_attempt_buckets (
            scope smallint NOT NULL CHECK (scope IN (1, 2)),
            bucket_key text NOT NULL CHECK (length(bucket_key) = 64),
            window_start timestamptz NOT NULL,
            attempts integer NOT NULL CHECK (attempts > 0),
            PRIMARY KEY (scope, bucket_key)
        )
    """)
    op.execute("CREATE INDEX login_attempt_expiry ON login_attempt_buckets (window_start)")
    op.execute("""
        CREATE FUNCTION aegis_admit_login_attempt(
            source_key text, account_key text, source_limit integer, account_limit integer
        ) RETURNS boolean
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            minute_start timestamptz := date_trunc('minute', clock_timestamp());
        BEGIN
            -- Take the source bucket first so a refused source cannot create account buckets.
            FOR bucket_scope IN 1..2 LOOP
                INSERT INTO public.login_attempt_buckets AS bucket
                    (scope, bucket_key, window_start, attempts)
                VALUES (
                    bucket_scope, CASE WHEN bucket_scope = 1 THEN source_key ELSE account_key END,
                    minute_start, 1
                )
                ON CONFLICT (scope, bucket_key) DO UPDATE SET
                    window_start = greatest(bucket.window_start, excluded.window_start),
                    attempts = CASE WHEN bucket.window_start < excluded.window_start
                        THEN 1 ELSE bucket.attempts + 1 END
                WHERE bucket.window_start < excluded.window_start
                    OR bucket.attempts < CASE WHEN bucket_scope = 1
                        THEN source_limit ELSE account_limit END;
                IF NOT FOUND THEN
                    RETURN false;
                END IF;
            END LOOP;

            -- Bound cleanup work and skip any buckets another worker is changing.
            WITH expired AS (
                SELECT scope, bucket_key FROM public.login_attempt_buckets
                WHERE window_start < minute_start - interval '1 day'
                ORDER BY window_start
                LIMIT 32 FOR UPDATE SKIP LOCKED
            )
            DELETE FROM public.login_attempt_buckets AS bucket USING expired
            WHERE (bucket.scope, bucket.bucket_key) = (expired.scope, expired.bucket_key);
            RETURN true;
        END;
        $$
    """)
    op.execute("REVOKE ALL ON FUNCTION aegis_admit_login_attempt(text, text, integer, integer) "
               "FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION aegis_admit_login_attempt(text, text, integer, integer) "
               "TO aegis_app")


def downgrade() -> None:
    raise NotImplementedError("Downgrading would remove login throttling")

-- ADR-AUTH-03-A1 Batch 1: Complete clusters.status Trigger Enforcement (PostgreSQL 17)
-- Matches actual repository ck_clusters_status constraint (app/database.py:114):
--   ('pending', 'enrolling', 'connecting', 'connected', 'disconnected', 'revoked')

CREATE OR REPLACE FUNCTION public.trg_enforce_cluster_status_transitions()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_approved_op TEXT;
    v_tx_id       UUID;
    v_tx_ok       BOOLEAN := FALSE;
BEGIN
    -- Immutable identity fields
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.connection_method IS DISTINCT FROM OLD.connection_method THEN
        RAISE EXCEPTION 'immutable cluster identity field modified'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Terminal revocation lock (irreversible)
    IF OLD.status = 'revoked' OR OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'cluster is terminally revoked'
            USING ERRCODE = 'check_violation';
    END IF;

    -- Monotonic updated_at
    IF NEW.updated_at IS NULL OR NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION 'updated_at must be non-null and monotonic'
            USING ERRCODE = 'check_violation';
    END IF;

    -- Path 1: Direct runtime DML (current_user must equal session_user)
    IF current_user = session_user THEN
        IF session_user = 'svc_enrollment_admin' THEN
            IF (NEW.status = 'revoked' AND NEW.revoked_at IS NOT NULL)
               OR (OLD.status = 'pending' AND NEW.status = 'enrolling' AND NEW.revoked_at IS NULL) THEN
                IF NEW.last_seen_at IS NOT DISTINCT FROM OLD.last_seen_at
                   AND NEW.kubernetes_version IS NOT DISTINCT FROM OLD.kubernetes_version THEN
                    RETURN NEW;
                END IF;
            END IF;
            RAISE EXCEPTION 'unauthorized enrollment admin cluster transition'
                USING ERRCODE = 'insufficient_privilege';

        ELSIF session_user = 'svc_central_agent' THEN
            IF NEW.status = 'revoked' OR NEW.revoked_at IS NOT NULL THEN
                RAISE EXCEPTION 'central agent cannot revoke cluster'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF (OLD.status IN ('pending', 'enrolling') AND NEW.status = OLD.status)
               OR (OLD.status IN ('connecting', 'connected')
                   AND NEW.status IN ('connected', 'disconnected'))
               OR (OLD.status = 'disconnected'
                   AND NEW.status IN ('connected', 'disconnected')) THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'disallowed central agent cluster status transition'
                USING ERRCODE = 'check_violation';
        ELSE
            RAISE EXCEPTION 'unauthorized role for cluster status update'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    -- Path 2: Approved SECURITY DEFINER mark_cluster_connecting() only
    v_approved_op := pg_catalog.current_setting('kiai.approved_op', true);
    IF session_user = 'svc_ca_signer'
       AND current_user = 'svc_db_migrator'
       AND v_approved_op ~ '^mark_cluster_connecting:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
       AND OLD.status IN ('pending', 'enrolling', 'connecting')
       AND NEW.status = 'connecting'
       AND NEW.revoked_at IS NULL
       AND NEW.last_seen_at IS NOT DISTINCT FROM OLD.last_seen_at
       AND NEW.kubernetes_version IS NOT DISTINCT FROM OLD.kubernetes_version THEN

        v_tx_id := pg_catalog.substring(v_approved_op FROM '^mark_cluster_connecting:(.+)$')::uuid;
        SELECT TRUE INTO v_tx_ok
        FROM public.enrollment_transactions et
        WHERE et.id = v_tx_id
          AND et.cluster_id = NEW.id
          AND et.state = 'PROCESSING'
          AND et.lease_token_hash IS NOT NULL
          AND et.lease_expires_at > pg_catalog.clock_timestamp()
          AND et.expires_at > pg_catalog.clock_timestamp();

        IF v_tx_ok THEN
            RETURN NEW;
        END IF;
    END IF;

    RAISE EXCEPTION 'unauthorized cluster status mutation'
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

ALTER FUNCTION public.trg_enforce_cluster_status_transitions() OWNER TO svc_db_migrator;
REVOKE ALL ON FUNCTION public.trg_enforce_cluster_status_transitions() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_clusters_status_guard ON public.clusters;
CREATE TRIGGER trg_clusters_status_guard
    BEFORE UPDATE ON public.clusters
    FOR EACH ROW
    EXECUTE FUNCTION public.trg_enforce_cluster_status_transitions();

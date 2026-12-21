-- ADR-AUTH-03-A1 Batch 1: PostgreSQL 17 Security Functions
-- Zero pgcrypto dependency (uses built-in pg_catalog functions only).
-- NOTE: Standard PostgreSQL BYTEA comparison (= / IS DISTINCT FROM) is NOT constant-time.

CREATE OR REPLACE FUNCTION public.hash_lease_token_v1(p_lease_token TEXT)
RETURNS BYTEA
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_lease_token !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid lease token format'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    RETURN pg_catalog.sha256(pg_catalog.decode(p_lease_token, 'hex'));
END;
$$;

ALTER FUNCTION public.hash_lease_token_v1(TEXT) OWNER TO svc_db_migrator;
REVOKE ALL ON FUNCTION public.hash_lease_token_v1(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.hash_lease_token_v1(TEXT) TO svc_ca_signer;


CREATE OR REPLACE FUNCTION public.cert_revocation_lock_key(
    p_issuer_cert_sha256   TEXT,
    p_serial_canonical_hex TEXT
)
RETURNS BIGINT
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_digest BYTEA;
BEGIN
    IF p_issuer_cert_sha256 !~ '^[0-9a-f]{64}$'
       OR p_serial_canonical_hex !~ '^(0|[1-9a-f][0-9a-f]{0,39})$' THEN
        RAISE EXCEPTION 'invalid canonical certificate identifier'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    v_digest := pg_catalog.sha256(
        pg_catalog.convert_to(p_issuer_cert_sha256 || ':' || p_serial_canonical_hex, 'UTF8')
    );
    RETURN ('x' || pg_catalog.substr(pg_catalog.encode(v_digest, 'hex'), 1, 16))::bit(64)::bigint;
END;
$$;

ALTER FUNCTION public.cert_revocation_lock_key(TEXT, TEXT) OWNER TO svc_db_migrator;
REVOKE ALL ON FUNCTION public.cert_revocation_lock_key(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cert_revocation_lock_key(TEXT, TEXT) TO svc_ca_signer, svc_enrollment_admin;


CREATE OR REPLACE FUNCTION public.lock_cluster_for_enrollment(p_cluster_id UUID)
RETURNS TABLE (status TEXT, revoked_at TIMESTAMPTZ, connection_method TEXT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF session_user <> 'svc_ca_signer' THEN
        RAISE EXCEPTION 'unauthorized caller'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_cluster_id IS NULL THEN
        RAISE EXCEPTION 'cluster_id must not be null'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    SELECT c.status::TEXT, c.revoked_at, c.connection_method::TEXT
    FROM public.clusters AS c
    WHERE c.id = p_cluster_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'cluster not found'
            USING ERRCODE = 'no_data_found';
    END IF;
END;
$$;

ALTER FUNCTION public.lock_cluster_for_enrollment(UUID) OWNER TO svc_db_migrator;
REVOKE ALL ON FUNCTION public.lock_cluster_for_enrollment(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lock_cluster_for_enrollment(UUID) TO svc_ca_signer;


CREATE OR REPLACE FUNCTION public.mark_cluster_connecting(
    p_tx_id       UUID,
    p_cluster_id  UUID,
    p_lease_token TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_presented_hash BYTEA;
    v_tx             RECORD;
    v_cluster        RECORD;
BEGIN
    IF session_user <> 'svc_ca_signer' THEN
        RAISE EXCEPTION 'unauthorized caller'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_tx_id IS NULL OR p_cluster_id IS NULL OR p_lease_token IS NULL THEN
        RAISE EXCEPTION 'missing required enrollment parameter'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    v_presented_hash := public.hash_lease_token_v1(p_lease_token);

    SELECT id, cluster_id, state, lease_token_hash, lease_expires_at, expires_at
    INTO v_tx
    FROM public.enrollment_transactions
    WHERE id = p_tx_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_tx.cluster_id IS DISTINCT FROM p_cluster_id
       OR v_tx.state IS DISTINCT FROM 'PROCESSING'
       OR v_tx.lease_expires_at <= pg_catalog.clock_timestamp()
       OR v_tx.expires_at <= pg_catalog.clock_timestamp()
       OR v_tx.lease_token_hash IS DISTINCT FROM v_presented_hash THEN
        RAISE EXCEPTION 'invalid or expired enrollment lease'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT id, status, revoked_at
    INTO v_cluster
    FROM public.clusters
    WHERE id = p_cluster_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_cluster.status = 'revoked'
       OR v_cluster.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'cluster is missing or revoked'
            USING ERRCODE = 'check_violation';
    END IF;

    IF v_cluster.status = 'connecting' THEN
        RETURN;
    END IF;

    IF v_cluster.status NOT IN ('pending', 'enrolling') THEN
        RAISE EXCEPTION 'cluster is not eligible for connecting transition'
            USING ERRCODE = 'check_violation';
    END IF;

    BEGIN
        PERFORM pg_catalog.set_config(
            'kiai.approved_op',
            'mark_cluster_connecting:' || p_tx_id::text,
            true
        );

        UPDATE public.clusters
        SET status     = 'connecting',
            updated_at = pg_catalog.clock_timestamp()
        WHERE id = p_cluster_id
          AND status IN ('pending', 'enrolling')
          AND revoked_at IS NULL;

        PERFORM pg_catalog.set_config('kiai.approved_op', '', true);
    EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('kiai.approved_op', '', true);
        RAISE;
    END;
END;
$$;

ALTER FUNCTION public.mark_cluster_connecting(UUID, UUID, TEXT) OWNER TO svc_db_migrator;
REVOKE ALL ON FUNCTION public.mark_cluster_connecting(UUID, UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mark_cluster_connecting(UUID, UUID, TEXT) TO svc_ca_signer;


CREATE OR REPLACE FUNCTION public.purge_expired_internal_request_nonces()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_deleted INTEGER;
BEGIN
    IF session_user <> 'svc_ca_signer' THEN
        RAISE EXCEPTION 'unauthorized caller'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM public.internal_request_nonces
    WHERE expires_at < pg_catalog.clock_timestamp() - INTERVAL '1 minute';
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;

ALTER FUNCTION public.purge_expired_internal_request_nonces() OWNER TO svc_db_migrator;
REVOKE ALL ON FUNCTION public.purge_expired_internal_request_nonces() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.purge_expired_internal_request_nonces() TO svc_ca_signer;


CREATE OR REPLACE FUNCTION public.purge_expired_admin_auth_nonces()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_deleted INTEGER;
BEGIN
    IF session_user <> 'svc_enrollment_admin' THEN
        RAISE EXCEPTION 'unauthorized caller'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM public.admin_auth_nonces
    WHERE expires_at < pg_catalog.clock_timestamp() - INTERVAL '1 minute';
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;

ALTER FUNCTION public.purge_expired_admin_auth_nonces() OWNER TO svc_db_migrator;
REVOKE ALL ON FUNCTION public.purge_expired_admin_auth_nonces() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.purge_expired_admin_auth_nonces() TO svc_enrollment_admin;

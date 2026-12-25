-- Offline PostgreSQL 17 DDL equivalent for Alembic revision 20261225_0009.
-- Generated offline for DBA review (alembic CLI not installed in sandbox).
-- DO NOT run automatically in application startup, Jenkins, or deploy scripts.
-- Prerequisite: alembic_version is at 20261225_0008.

BEGIN;

ALTER TABLE public.remediation_proposals
    ADD COLUMN action_params JSONB NULL,
    ADD COLUMN approval_binding_hash VARCHAR(64) NULL,
    ADD COLUMN risk_level VARCHAR(20) NULL,
    ADD COLUMN pre_state JSONB NULL,
    ADD COLUMN verification_status VARCHAR(30) NULL,
    ADD COLUMN verification_evidence JSONB NULL,
    ADD COLUMN expires_at TIMESTAMPTZ NULL,
    ADD COLUMN parent_proposal_id INTEGER NULL;

CREATE INDEX ix_remediation_proposals_parent_proposal_id
    ON public.remediation_proposals (parent_proposal_id);

ALTER TABLE public.remediation_proposals
    ADD CONSTRAINT fk_remediation_proposals_parent_proposal_id
    FOREIGN KEY (parent_proposal_id)
    REFERENCES public.remediation_proposals (id)
    ON DELETE SET NULL;

ALTER TABLE public.approval_decisions
    ADD COLUMN approval_stage INTEGER NULL,
    ADD COLUMN binding_hash VARCHAR(64) NULL;

UPDATE public.alembic_version
    SET version_num = '20261225_0009'
    WHERE version_num = '20261225_0008';

COMMIT;

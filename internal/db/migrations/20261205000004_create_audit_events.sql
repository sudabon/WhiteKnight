-- +goose Up
CREATE TABLE audit_events (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id uuid NOT NULL UNIQUE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    type text NOT NULL CHECK (
        type IN (
            'http_exchange',
            'scope_decision',
            'approval',
            'tool_invocation',
            'state_transition',
            'auth_context_change'
        )
    ),
    occurred_at timestamptz NOT NULL,
    actor_kind text NOT NULL CHECK (actor_kind IN ('operator', 'system')),
    actor_id text,
    summary jsonb NOT NULL,
    detail_ciphertext bytea NOT NULL,
    detail_key_id text NOT NULL,
    CONSTRAINT audit_events_actor_check CHECK (
        (actor_kind = 'operator' AND actor_id IS NOT NULL AND actor_id <> '')
        OR (actor_kind = 'system' AND actor_id IS NULL)
    )
);

CREATE INDEX idx_audit_events_project_seq ON audit_events (project_id, seq);
CREATE INDEX idx_audit_events_project_type_occurred ON audit_events (project_id, type, occurred_at);

-- +goose StatementBegin
CREATE FUNCTION audit_events_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only: % is not allowed', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_reject_mutation();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_mutation();

-- +goose Down
DROP TABLE IF EXISTS audit_events;
DROP FUNCTION IF EXISTS audit_events_reject_mutation();

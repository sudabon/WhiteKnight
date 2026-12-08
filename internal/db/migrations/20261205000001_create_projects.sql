-- +goose Up
CREATE TABLE projects (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    start_url text NOT NULL,
    allowed_api_domains text[] NOT NULL,
    allowed_internal_cidrs cidr[] NOT NULL DEFAULT '{}',
    rate_limit_rps double precision NOT NULL,
    max_concurrency integer NOT NULL,
    request_timeout_seconds integer NOT NULL,
    state text NOT NULL CHECK (
        state IN (
            'created',
            'investigating',
            'awaiting_approval',
            'verifying',
            'reporting',
            'done',
            'failed',
            'cancelled'
        )
    ),
    failure_code text,
    failure_message text,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    state_changed_at timestamptz NOT NULL,
    CONSTRAINT projects_failure_code_check CHECK (
        (state = 'failed' AND failure_code IS NOT NULL AND failure_code <> '')
        OR (state <> 'failed' AND failure_code IS NULL AND failure_message IS NULL)
    )
);

CREATE INDEX idx_projects_created_at_id ON projects (created_at DESC, id DESC);
CREATE INDEX idx_projects_state ON projects (state);

CREATE TABLE project_state_transitions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    from_state text,
    to_state text NOT NULL CHECK (
        to_state IN (
            'created',
            'investigating',
            'awaiting_approval',
            'verifying',
            'reporting',
            'done',
            'failed',
            'cancelled'
        )
    ),
    actor text NOT NULL,
    at timestamptz NOT NULL
);

CREATE INDEX idx_project_state_transitions_project_id_id ON project_state_transitions (project_id, id);

-- +goose Down
DROP TABLE IF EXISTS project_state_transitions;
DROP TABLE IF EXISTS projects;

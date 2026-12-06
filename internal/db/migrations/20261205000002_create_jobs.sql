-- +goose Up
CREATE TABLE jobs (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind text NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL CHECK (
        status IN (
            'queued',
            'running',
            'succeeded',
            'failed',
            'cancelled',
            'interrupted'
        )
    ),
    error_code text,
    error_message text,
    created_at timestamptz NOT NULL,
    started_at timestamptz,
    finished_at timestamptz
);

CREATE UNIQUE INDEX idx_jobs_one_active_per_project
    ON jobs (project_id)
    WHERE status IN ('queued', 'running');

CREATE INDEX idx_jobs_queued_created_at
    ON jobs (created_at ASC)
    WHERE status = 'queued';

-- +goose Down
DROP TABLE IF EXISTS jobs;

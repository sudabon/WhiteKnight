-- +goose Up
CREATE TABLE candidate_plans (
    project_id           uuid NOT NULL,
    candidate_id         text NOT NULL,
    approvable           boolean NOT NULL,
    destructive          boolean NOT NULL,
    base_url             text,
    requests             jsonb,
    credentials          jsonb,
    plan_hash            text,
    unapprovable_code    text CHECK (unapprovable_code IN (
        'out_of_scope', 'not_plannable', 'plan_rejected', 'check_unavailable'
    )),
    unapprovable_message text,
    planned_at           timestamptz NOT NULL,
    PRIMARY KEY (project_id, candidate_id),
    FOREIGN KEY (project_id, candidate_id) REFERENCES candidates (project_id, id) ON DELETE CASCADE,
    CHECK (
        (approvable AND plan_hash IS NOT NULL AND unapprovable_code IS NULL)
        OR (NOT approvable AND plan_hash IS NULL AND unapprovable_code IS NOT NULL)
    )
);

CREATE TABLE candidate_approvals (
    id                    uuid PRIMARY KEY,
    project_id            uuid NOT NULL,
    candidate_id          text NOT NULL,
    plan_hash             text NOT NULL,
    via                   text NOT NULL CHECK (via IN ('candidate', 'class')),
    destructive_confirmed boolean NOT NULL,
    approved_by           text NOT NULL,
    approved_at           timestamptz NOT NULL,
    invalidated_at        timestamptz,
    invalidated_by        text,
    invalidation_reason   text CHECK (invalidation_reason IN ('plan_changed', 'became_unapprovable')),
    FOREIGN KEY (project_id, candidate_id) REFERENCES candidates (project_id, id) ON DELETE CASCADE,
    CHECK ((invalidated_at IS NULL) = (invalidated_by IS NULL)),
    CHECK ((invalidated_at IS NULL) = (invalidation_reason IS NULL))
);

CREATE UNIQUE INDEX candidate_approvals_active
    ON candidate_approvals (project_id, candidate_id)
    WHERE invalidated_at IS NULL;

CREATE INDEX candidate_approvals_project_candidate
    ON candidate_approvals (project_id, candidate_id);

-- +goose Down
DROP TABLE IF EXISTS candidate_approvals;
DROP TABLE IF EXISTS candidate_plans;

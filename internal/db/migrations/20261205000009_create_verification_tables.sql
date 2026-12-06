-- +goose Up
CREATE TABLE verification_runs (
    id          uuid PRIMARY KEY,
    project_id  uuid NOT NULL UNIQUE REFERENCES projects (id) ON DELETE CASCADE,
    started_by  text NOT NULL,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz
);

CREATE TABLE verification_items (
    run_id             uuid NOT NULL REFERENCES verification_runs (id) ON DELETE CASCADE,
    candidate_id       text NOT NULL,
    ord                integer NOT NULL CHECK (ord >= 0),
    class              text NOT NULL,
    approved_plan_hash text NOT NULL,
    status             text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done')),
    PRIMARY KEY (run_id, candidate_id),
    UNIQUE (run_id, ord)
);

CREATE TABLE findings (
    id                 uuid PRIMARY KEY,
    project_id         uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    run_id             uuid NOT NULL REFERENCES verification_runs (id) ON DELETE CASCADE,
    candidate_id       text NOT NULL,
    class              text NOT NULL,
    endpoint_id        text NOT NULL,
    source_file        text NOT NULL,
    source_line        integer NOT NULL,
    tentative_severity text NOT NULL,
    destructive        boolean NOT NULL,
    verdict            text NOT NULL CHECK (verdict IN ('vulnerable', 'not_vulnerable', 'inconclusive')),
    reason_code        text,
    plan_hash          text NOT NULL,
    exchange_count     integer NOT NULL CHECK (exchange_count >= 0),
    started_at         timestamptz NOT NULL,
    finished_at        timestamptz NOT NULL,
    detail_ciphertext  bytea NOT NULL,
    detail_key_id      text NOT NULL,
    UNIQUE (project_id, candidate_id),
    FOREIGN KEY (project_id, candidate_id) REFERENCES candidates (project_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_findings_project_verdict
    ON findings (project_id, verdict);

CREATE TABLE finding_exchanges (
    finding_id          uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    seq                 integer NOT NULL CHECK (seq >= 1),
    plan_index          integer,
    auth_ctx            text NOT NULL,
    audit_exchange_id   uuid,
    started_at          timestamptz NOT NULL,
    duration_ms         bigint NOT NULL CHECK (duration_ms >= 0),
    network_duration_ms bigint,
    status              integer,
    error_kind          text,
    detail_ciphertext   bytea NOT NULL,
    detail_key_id       text NOT NULL,
    PRIMARY KEY (finding_id, seq)
);

-- +goose Down
DROP TABLE IF EXISTS finding_exchanges;
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS verification_items;
DROP TABLE IF EXISTS verification_runs;

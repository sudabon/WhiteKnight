-- +goose Up
CREATE TABLE investigation_models (
    project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    schema_version integer NOT NULL CHECK (schema_version >= 1),
    model jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE static_analysis_runs (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tool_version text NOT NULL,
    rules_digest text NOT NULL,
    scanned_files integer NOT NULL CHECK (scanned_files >= 0),
    excluded_files integer NOT NULL CHECK (excluded_files >= 0),
    findings_count integer NOT NULL CHECK (findings_count >= 0),
    duration_ms bigint NOT NULL CHECK (duration_ms >= 0),
    status text NOT NULL CHECK (status IN ('succeeded', 'failed', 'timeout', 'cancelled')),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_static_analysis_runs_project_id
    ON static_analysis_runs (project_id, created_at DESC);

CREATE TABLE static_routes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    framework text NOT NULL,
    method text NOT NULL,
    raw_path text NOT NULL,
    normalized_path text NOT NULL,
    reg_file text NOT NULL,
    reg_line integer NOT NULL CHECK (reg_line >= 1),
    handler_file text,
    handler_line integer CHECK (handler_line IS NULL OR handler_line >= 1),
    handler_end_line integer CHECK (handler_end_line IS NULL OR handler_end_line >= 1),
    endpoint_id text,
    match_kind text CHECK (match_kind IS NULL OR match_kind IN ('exact', 'suffix')),
    param_map jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_static_routes_project_id
    ON static_routes (project_id, id);

CREATE TABLE investigation_warnings (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    code text NOT NULL,
    message text NOT NULL,
    file text,
    line integer CHECK (line IS NULL OR line >= 1),
    endpoint_id text,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_investigation_warnings_project_id
    ON investigation_warnings (project_id, id);

CREATE TABLE candidates (
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    id text NOT NULL,
    class text NOT NULL,
    endpoint_id text NOT NULL,
    source_file text NOT NULL,
    source_line integer NOT NULL CHECK (source_line >= 1),
    discriminator text NOT NULL DEFAULT '',
    rationale text NOT NULL,
    tentative_severity text NOT NULL CHECK (
        tentative_severity IN ('info', 'low', 'medium', 'high', 'critical')
    ),
    rule_ids text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id)
);

CREATE INDEX idx_candidates_project_order
    ON candidates (project_id, class, endpoint_id, source_file, source_line, id);

-- +goose Down
DROP TABLE IF EXISTS candidates;
DROP TABLE IF EXISTS investigation_warnings;
DROP TABLE IF EXISTS static_routes;
DROP TABLE IF EXISTS static_analysis_runs;
DROP TABLE IF EXISTS investigation_models;

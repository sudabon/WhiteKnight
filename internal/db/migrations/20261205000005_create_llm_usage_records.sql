-- +goose Up
-- One row per LLM request that was sent (see internal/llm). Prompt and
-- response bodies, headers, and API keys are never stored.
CREATE TABLE llm_usage_records (
    id bigserial PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    stage text NOT NULL CHECK (stage IN ('investigating', 'verifying', 'reporting')),
    purpose text NOT NULL,
    model text NOT NULL,
    response_model text,
    input_tokens bigint NOT NULL CHECK (input_tokens >= 0),
    output_tokens bigint NOT NULL CHECK (output_tokens >= 0),
    token_source text NOT NULL CHECK (token_source IN ('reported', 'estimated')),
    duration_ms bigint NOT NULL CHECK (duration_ms >= 0),
    outcome text NOT NULL CHECK (
        outcome IN ('success', 'timeout', 'upstream_error', 'invalid_response', 'canceled')
    ),
    http_status integer,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_llm_usage_records_project_stage ON llm_usage_records (project_id, stage);

-- +goose Down
DROP TABLE IF EXISTS llm_usage_records;

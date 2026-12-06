-- +goose Up
CREATE TABLE report_generations (
    project_id     uuid NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
    generation     integer NOT NULL CHECK (generation >= 1),
    report_id      uuid NOT NULL UNIQUE,
    generated_at   timestamptz NOT NULL,
    generated_by   text NOT NULL,
    schema_version text NOT NULL,
    counts         jsonb NOT NULL,
    PRIMARY KEY (project_id, generation)
);

CREATE TABLE report_artifacts (
    report_id  uuid NOT NULL REFERENCES report_generations (report_id) ON DELETE RESTRICT,
    format     text NOT NULL CHECK (format IN ('json', 'markdown', 'html')),
    blob_key   text NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    sha256     bytea NOT NULL CHECK (octet_length(sha256) = 32),
    PRIMARY KEY (report_id, format)
);

-- +goose StatementBegin
CREATE FUNCTION report_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % is not allowed', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER report_generations_no_mutation
    BEFORE UPDATE OR DELETE OR TRUNCATE ON report_generations
    FOR EACH STATEMENT EXECUTE FUNCTION report_reject_mutation();

CREATE TRIGGER report_artifacts_no_mutation
    BEFORE UPDATE OR DELETE OR TRUNCATE ON report_artifacts
    FOR EACH STATEMENT EXECUTE FUNCTION report_reject_mutation();

-- +goose Down
DROP TABLE IF EXISTS report_artifacts;
DROP TABLE IF EXISTS report_generations;
DROP FUNCTION IF EXISTS report_reject_mutation();

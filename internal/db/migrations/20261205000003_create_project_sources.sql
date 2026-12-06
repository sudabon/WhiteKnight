-- +goose Up
CREATE TABLE project_sources (
    project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    source_blob_key text NOT NULL,
    openapi_blob_key text NOT NULL,
    source_sha256 bytea NOT NULL CHECK (octet_length(source_sha256) = 32),
    openapi_sha256 bytea NOT NULL CHECK (octet_length(openapi_sha256) = 32),
    source_size_bytes bigint NOT NULL,
    openapi_size_bytes bigint NOT NULL,
    source_file_count integer NOT NULL,
    source_extracted_bytes bigint NOT NULL,
    openapi_format text NOT NULL CHECK (openapi_format IN ('yaml', 'json')),
    openapi_version text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE project_sources;

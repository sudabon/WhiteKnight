-- +goose Up
CREATE TABLE auth_contexts (
    id                uuid PRIMARY KEY,
    project_id        uuid NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    name              text NOT NULL CHECK (name ~ '^[A-Za-z][A-Za-z0-9_-]{0,63}$'),
    kind              text NOT NULL CHECK (kind IN ('bearer', 'cookie', 'apikey')),
    header_name       text,
    cookie_name       text,
    secret_ciphertext bytea NOT NULL,
    known_object_ids  jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by        text NOT NULL,
    created_at        timestamptz NOT NULL,
    deleted_by        text,
    deleted_at        timestamptz,
    CHECK ((kind = 'apikey') = (header_name IS NOT NULL)),
    CHECK ((kind = 'cookie') = (cookie_name IS NOT NULL)),
    CHECK ((deleted_at IS NULL) = (deleted_by IS NULL))
);

CREATE UNIQUE INDEX auth_contexts_active_name
    ON auth_contexts (project_id, lower(name)) WHERE deleted_at IS NULL;

CREATE INDEX auth_contexts_project
    ON auth_contexts (project_id);

-- +goose Down
DROP TABLE IF EXISTS auth_contexts;

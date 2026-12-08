-- Validation target database: schema, deterministic seed and the read-only
-- role the apps connect with. Every ID and value is explicit (no now(), no
-- random), so each initialization yields the same data.

CREATE TABLE users (
    id        integer PRIMARY KEY,
    name      text    NOT NULL UNIQUE,
    role      text    NOT NULL,
    api_token text    NOT NULL UNIQUE
);

CREATE TABLE orders (
    id          integer PRIMARY KEY,
    user_id     integer NOT NULL REFERENCES users (id),
    item        text    NOT NULL,
    quantity    integer NOT NULL,
    total_cents integer NOT NULL
);

CREATE TABLE products (
    id          integer PRIMARY KEY,
    name        text    NOT NULL,
    category    text    NOT NULL,
    price_cents integer NOT NULL
);

-- Test-only public tokens; see README.md.
INSERT INTO users (id, name, role, api_token) VALUES
    (1, 'userA', 'user',  'wk-target-token-userA'),
    (2, 'userB', 'user',  'wk-target-token-userB'),
    (3, 'admin', 'admin', 'wk-target-token-admin');

INSERT INTO orders (id, user_id, item, quantity, total_cents) VALUES
    (1001, 1, 'Notebook',    2,   1200),
    (1002, 1, 'Pen set',     1,    800),
    (2001, 2, 'Desk lamp',   1,   4500),
    (2002, 2, 'Monitor arm', 1,   8900),
    (3001, 3, 'Server rack', 1, 129900);

INSERT INTO products (id, name, category, price_cents) VALUES
    (1, 'The Go Programming Language',           'books', 4200),
    (2, 'Designing Data-Intensive Applications', 'books', 5200),
    (3, 'Release It',                            'books', 3900),
    (4, 'Chess set',                             'games', 2500),
    (5, 'Puzzle cube',                           'games', 1200),
    (6, 'Screwdriver kit',                       'tools', 1800),
    (7, 'Tape measure',                          'tools',  900);

-- The apps may read the three tables and nothing else: no writes, no DDL, no
-- temporary tables. pg_sleep stays executable (PUBLIC has EXECUTE on it).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE targets FROM PUBLIC;

CREATE ROLE wk_target_app LOGIN PASSWORD 'wk-target-app-password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE targets TO wk_target_app;
GRANT USAGE ON SCHEMA public TO wk_target_app;
GRANT SELECT ON users, orders, products TO wk_target_app;

-- Queries of up to 10 seconds finish; anything beyond 15 seconds is cancelled.
ALTER ROLE wk_target_app SET statement_timeout = '15s';

SET log_statement = none;

CREATE ROLE vn_reader LOGIN PASSWORD 'vn-synthetic-reader';

CREATE TABLE lab_items (
    id integer PRIMARY KEY,
    label text NOT NULL
);

INSERT INTO lab_items (id, label) VALUES (1, 'notebook'), (2, 'pencil');
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO vn_reader;
GRANT SELECT ON lab_items TO vn_reader;

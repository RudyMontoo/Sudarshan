-- P1-9 (DT-7): `owner`'s PRIMARY KEY is (repo_id, path_glob) — spec 02 §Tables names
-- no order column, because the spec's table definition is about *what* is stored,
-- not the order a `SELECT` returns it in. `owners_for`'s last-match-wins needs file
-- order, and Postgres gives no row-order guarantee without an ORDER BY to feed it, so
-- the order has to be a real column. Same precedent as `dedup_fingerprint.rank`
-- (P1-5). Asked and approved by Rudra in the P1-9 session (task log §9).
ALTER TABLE owner
    ADD COLUMN IF NOT EXISTS rank integer NOT NULL DEFAULT 0;

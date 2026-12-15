-- `call_site`: docs/ARCHITECTURE.md §Core data model, copied verbatim and made
-- idempotent, the same way `007_dependency.sql` did for `dependency`. This table is
-- not a P1-7/P1-8 addition to the frozen schema — ARCHITECTURE.md already declared it
-- before P1-7, and spec 02's own "additions to docs/ARCHITECTURE.md" list for P1-7
-- never mentions it — so no PROP is needed; this migration just catches the DDL up to
-- what was already frozen.
--
-- DT-5, DT-6, DT-8. `(package, symbol, file, line)` with no declared primary key,
-- exactly as ARCHITECTURE.md writes it: a snapshot replaces a repo's whole set with
-- DELETE-then-INSERT (DT-8), the same shape `dependency` uses, so there is nothing for
-- a PK to deduplicate that the replace itself does not already own.
--
-- `package` holds the import root exactly as written in the source (`"yaml"`, not
-- `"pyyaml"`) — a deliberate choice (P1-8 task log), not yet reconciled with
-- `dependency.package`'s normalised distribution name.
CREATE TABLE IF NOT EXISTS call_site (
    repo_id uuid NOT NULL REFERENCES repo (id) ON DELETE CASCADE,
    package text NOT NULL,
    symbol  text NOT NULL,
    file    text NOT NULL,
    line    int  NOT NULL
);

-- ADR-002 / DT-6: the inverted index for `GET /repos/{id}/call-sites?package=&symbol=`.
CREATE INDEX IF NOT EXISTS call_site_by_package ON call_site (package, symbol);

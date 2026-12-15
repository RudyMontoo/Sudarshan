-- `match`: specs/03-filters.md §Interfaces, plus `item jsonb` (PROP-013, approved
-- 2026-12-15 in the P1-10 session).
--
-- FI-8 makes this table the idempotency record: "Idempotent on (event_id,
-- event_version, repo_id); a newer event version supersedes older items." Every column
-- the spec declares is here, spelled as the spec spells it.
--
-- `item` is the one addition, and it exists because the eight declared columns cannot
-- hold what the work-item payload three lines below them in the same spec carries:
-- `lane`, `fixed`, `bump_kind`, `call_sites[]` and FI-3's `pinned` have no column. A
-- replay has to be answered *from this row*; re-deriving the payload would read the
-- twin again, and the twin moves on every push, so the same (event_id, event_version,
-- repo_id) could republish a different item. That is not a missing feature, it is
-- idempotency that looks correct and is not. Same gap, same resolution and same
-- reasoning as PROP-009 amendment 1, which added `canonical_event.event` for the two
-- frozen fields that table could not hold.
--
-- Both identifiers were checked against PostgreSQL 16's keyword appendix rather than
-- assumed: `match` is *non-reserved* and `rank` has a blank entry ("treated as an
-- ordinary identifier"), so neither needs quoting and both can be spelled exactly as
-- specs/03-filters.md spells them. (`RANK` is reserved in the SQL standard as a window
-- function, which is why it is worth having checked.)
CREATE TABLE IF NOT EXISTS match (
    event_id      uuid  NOT NULL,
    event_version int   NOT NULL,
    repo_id       uuid  NOT NULL,
    manifests     text[] NOT NULL DEFAULT '{}',
    installed     text[] NOT NULL DEFAULT '{}',
    reachability  text  NOT NULL,          -- proven | not_reachable | unknown (FI-4)
    rank          real  NOT NULL,          -- 0..1, FI-5
    route         text  NOT NULL,          -- bump | judge | notice (FI-6)
    item          jsonb NOT NULL,          -- the work item exactly as published
    PRIMARY KEY (event_id, event_version, repo_id)
);

-- FI-8's "a newer event version supersedes older items": the worker asks for the
-- highest version it has already recorded for an event, on every match. Without this
-- index that is a sequential scan per (event, repo) pair, which is the one place a
-- deterministic filter could still become the bottleneck ADR-002 removed.
CREATE INDEX IF NOT EXISTS match_by_event ON match (event_id, event_version DESC);

-- The review page (RP-1 … RP-3) and P1-11's funnel measurement both read "the
-- highest-ranked open work", which is an ordering over `route` and `rank`.
CREATE INDEX IF NOT EXISTS match_by_route_rank ON match (route, rank DESC);

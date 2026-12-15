-- specs/02-digital-twin.md §Tables, copied verbatim and made idempotent:
--   CREATE TABLE repo (id uuid PRIMARY KEY, url text UNIQUE, default_branch text,
--     service_name text, last_commit text, last_snapshot_at timestamptz,
--     test_command text, residency text);
--   CREATE TABLE owner (repo_id uuid, path_glob text, owners text[],
--     PRIMARY KEY (repo_id, path_glob));
--
-- DT-1 (registration). Only `url` and `default_branch` are filled at registration time;
-- `last_commit` and `last_snapshot_at` are written by the snapshot (DT-2), and
-- `test_command` by DT-9 in P1-9 — so both are nullable, and a NULL `last_snapshot_at`
-- is the honest answer to "this repo has never been snapshotted", which is what
-- `sudarshan_twin_staleness_seconds{repo}` reports on.
--
-- `url` is UNIQUE because it is the identity of a repo as far as the outside world is
-- concerned: the webhook arrives with a clone URL, not with our uuid, so registering the
-- same repo twice has to collide rather than create a second twin of it.
--
-- The token that DT-2 may clone with is deliberately absent from this table (Rudra's
-- condition 1, P1-7 §9a): `url` stores the plain clone URL, never a credential-bearing
-- one. The credential comes from the environment at clone time and is never persisted.
CREATE TABLE IF NOT EXISTS repo (
    id               uuid PRIMARY KEY,
    url              text NOT NULL UNIQUE,
    default_branch   text NOT NULL,
    service_name     text,                  -- repo → service mapping (v1 scope table)
    last_commit      text,                  -- NULL until the first snapshot lands
    last_snapshot_at timestamptz,           -- NULL until the first snapshot lands
    test_command     text,                  -- DT-9, filled in P1-9
    residency        text,                  -- data-residency tag; no requirement reads it yet
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- DT-7, filled in P1-9. It ships here with `repo` because the two are one unit of
-- "what we know about a repo", and a later migration would otherwise have to re-state
-- the foreign key.
--
-- `owners` is text[] rather than a row per owner because CODEOWNERS' semantics are
-- per *line*: DT-7's last-match-wins resolution picks one line and takes all of its
-- owners, so the line is the natural row.
CREATE TABLE IF NOT EXISTS owner (
    repo_id   uuid NOT NULL REFERENCES repo (id) ON DELETE CASCADE,
    path_glob text NOT NULL,
    owners    text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (repo_id, path_glob)
);

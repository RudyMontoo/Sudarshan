-- `canonical_event`: docs/ARCHITECTURE.md §Core data model, copied verbatim and made
-- idempotent, plus the columns specs/01-sensor-mesh.md §Tables adds by reference
-- ("plus columns: type text, subject jsonb, trust real, lane text, version int"),
-- plus `root` (PROP-009, approved 2026-12-14) and `event` (see the note below).
--
-- SM-6 … SM-8. One row per real-world event, found by the dedup cluster that produced
-- it: `root` is the union-find root from `dedup_node`, and its UNIQUE constraint is what
-- makes "one canonical event per real-world event" — spec 01's stated goal — a database
-- constraint rather than a convention. SM-8 needs it to find an event in order to bump
-- its `version`, and P1-4 §8a's late-KEV upgrade needs it to find an event by CVE alias
-- (alias → dedup_node → root → here).
--
-- NOTE, beyond PROP-009 as written (flagged to Rudra in the P1-5 hand-off): the column
-- set ARCHITECTURE and spec 01 declare cannot hold a whole frozen `CanonicalEvent` —
-- there is no column for `epss` (SM-2 stores it here) and none for `first_seen_at`
-- (NFR-1's clock starts there). Rather than invent three more flat columns, the
-- published payload is stored once as `event jsonb` and *that* is what `by_root` reads
-- back, so a round trip through this table cannot quietly drop a field. The flat columns
-- above it stay exactly as the frozen docs write them and are what P1-10's Filters will
-- index on.
--
-- `introduced` / `fixed` mirror the subject's range only when it has exactly one, and
-- are NULL when it has several: a flat pair cannot hold a set, and storing only the
-- first would make the column lie. `subject` is authoritative either way.
CREATE TABLE IF NOT EXISTS canonical_event (
    id           uuid PRIMARY KEY,
    root         text NOT NULL UNIQUE,     -- the dedup cluster (PROP-009)
    ecosystem    text NOT NULL,            -- 'pypi' | 'npm' | 'deb' | 'apk' | 'maven' | 'go'
    package      text NOT NULL,
    introduced   text,                     -- version string, ecosystem rules; never compared here
    fixed        text,
    severity     text,                     -- low | medium | high | critical
    exploited    boolean NOT NULL DEFAULT false,  -- e.g. on CISA KEV
    aliases      text[] NOT NULL,          -- CVE, GHSA, OSV ids
    sources      jsonb NOT NULL,           -- source -> trust score, url
    type         text NOT NULL,            -- spec 01 §Tables
    subject      jsonb NOT NULL,           -- spec 01 §Tables; authoritative ranges
    trust        real NOT NULL,            -- spec 01 §Tables; 1 - product(1 - t_i)
    lane         text NOT NULL,            -- spec 01 §Tables; 'critical' | 'normal'
    version      int  NOT NULL,            -- spec 01 §Tables; SM-8's idempotency unit
    event        jsonb NOT NULL,           -- the published CanonicalEvent; see the note
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- P1-4 §8a's reconcile pass pages through not-yet-exploited events ordered by `id`
-- (keyset pagination, 500 at a time). Without this index that is a full scan per page.
CREATE INDEX IF NOT EXISTS canonical_event_unexploited
    ON canonical_event (id) WHERE exploited = false;

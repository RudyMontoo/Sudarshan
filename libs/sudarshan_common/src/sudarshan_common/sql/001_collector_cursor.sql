-- specs/01-sensor-mesh.md §Tables, copied verbatim and made idempotent:
--   CREATE TABLE collector_cursor (name text PRIMARY KEY, cursor jsonb, updated_at timestamptz);
--
-- One row per collector (SM-1). The row is written *after* a batch is published
-- (§Interfaces), so a crash in between replays the batch and SM-4's raw_seen drops it.
-- `cursor` is jsonb and deliberately opaque: OSV pages a modified-since timestamp, GHSA a
-- REST Link cursor, CISA KEV a catalogVersion — one column shape cannot be all three, so
-- each collector owns what it stores here.
CREATE TABLE IF NOT EXISTS collector_cursor (
    name       text PRIMARY KEY,
    cursor     jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- specs/01-sensor-mesh.md §Tables, copied verbatim and made idempotent:
--   CREATE TABLE raw_seen (source text, source_id text, content_hash text,
--                          PRIMARY KEY (source, source_id, content_hash));
--
-- SM-4: a report whose (source, source_id, content_hash) is already here is dropped
-- silently. All three columns are in the key on purpose — an *edited* advisory keeps its
-- source id but changes its content, and that is new information (SM-8's update path),
-- not a duplicate.
CREATE TABLE IF NOT EXISTS raw_seen (
    source       text NOT NULL,
    source_id    text NOT NULL,
    content_hash text NOT NULL,
    first_seen   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, source_id, content_hash)
);

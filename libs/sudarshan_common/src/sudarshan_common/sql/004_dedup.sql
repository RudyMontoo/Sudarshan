-- specs/01-sensor-mesh.md §Tables, copied verbatim and made idempotent:
--   CREATE TABLE dedup_node (id text PRIMARY KEY, kind text NOT NULL,
--                            parent text NOT NULL, rank int DEFAULT 0);
--   CREATE TABLE dedup_fingerprint (fp text PRIMARY KEY, root text NOT NULL);
--
-- SM-5 / ADR-001 option D. `dedup_node` is the union-find: a node is either an advisory
-- id (`kind` = 'cve' | 'ghsa' | 'osv' | 'pysec' | 'mal' | …) or a content fingerprint
-- (`kind` = 'fp'). A new node is its own `parent`, i.e. a one-member cluster; `rank` is
-- union-by-rank's height hint. The conflict guard refuses a union that would put two
-- different ids of the same `kind` in one cluster — which is why `kind` is stored rather
-- than re-derived from the id each time.
--
-- `dedup_fingerprint` is the lookup that lets an ID-less report (5% of them, per
-- ADR-001) find the cluster its content belongs to. `root` can go stale when two
-- clusters merge, and that is deliberate: readers resolve it through the union-find
-- (`PostgresDedupStore.fingerprint_root`), so a merge never has to rewrite rows it
-- cannot cheaply find.
CREATE TABLE IF NOT EXISTS dedup_node (
    id      text PRIMARY KEY,
    kind    text NOT NULL,
    parent  text NOT NULL,
    rank    int  NOT NULL DEFAULT 0
);

-- `kinds_of` walks *down* the parent edges with a recursive CTE, because §Tables gives
-- `dedup_node` no `root` column and adding one would be a schema change. Without this
-- index that walk is a sequential scan per union.
CREATE INDEX IF NOT EXISTS dedup_node_by_parent ON dedup_node (parent);

CREATE TABLE IF NOT EXISTS dedup_fingerprint (
    fp    text PRIMARY KEY,
    root  text NOT NULL
);

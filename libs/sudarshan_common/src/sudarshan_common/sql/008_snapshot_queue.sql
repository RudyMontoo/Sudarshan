-- `snapshot_queue`: specs/02-digital-twin.md §Tables (PROP-012, approved 2026-12-14),
-- copied verbatim and made idempotent.
--
-- DT-1, DT-2, DT-8. `POST /webhooks/github` is defined as "push events (HMAC-verified)
-- → enqueue snapshot", but the twin has no output topic (docs/ARCHITECTURE.md:61) and a
-- snapshot is a clone plus a Syft run — minutes, per the 10-minute timeout in §Edge
-- cases. So the webhook writes a row here and returns, and `worker.py` drains it.
--
-- PRIMARY KEY (repo_id, commit) is the point of the table: it makes the "webhook replay"
-- edge case a database constraint. GitHub redelivers; two deliveries of the same push
-- cannot become two snapshots of the same commit, no matter how they interleave, because
-- the second INSERT conflicts instead of racing.
--
-- `committed_at` is the *pushed commit's* timestamp, not ours, because the other half of
-- that edge case ("out-of-order pushes → only newer commit wins") can only be decided by
-- comparing the commits, and by the time a worker claims a row the arrival order is gone.
-- It is nullable because the field is the payload's, and a payload that omits it should
-- still be snapshotted rather than dropped.
CREATE TABLE IF NOT EXISTS snapshot_queue (
    repo_id      uuid NOT NULL REFERENCES repo (id) ON DELETE CASCADE,
    commit       text NOT NULL,
    committed_at timestamptz,
    state        text NOT NULL DEFAULT 'queued',  -- queued | running | done | failed
    attempts     int  NOT NULL DEFAULT 0,
    enqueued_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repo_id, commit)
);

-- The worker's claim query is "the oldest queued row", which without this index is a
-- sequential scan over every snapshot the twin has ever run.
CREATE INDEX IF NOT EXISTS snapshot_queue_claimable
    ON snapshot_queue (enqueued_at) WHERE state = 'queued';

-- P1-9 (DT-9): distinguish "Rudra set this at registration" from "the snapshot
-- detected this" for `repo.test_command`, so a repeat snapshot can refresh the
-- detected value without ever clobbering an explicit override. Neither spec 02 nor
-- `docs/ARCHITECTURE.md` names this column — it is additive machinery for DT-9's own
-- "overridable in registration" sentence, the same way `schema_version` is machinery
-- for applying the tables the specs declare, not a table a spec declares. Asked and
-- approved by Rudra in the P1-9 session (task log §9) before this file was written.
--
-- `006_repo.sql` already shipped and is immutable (`db.py`'s own checksum rule), so
-- this is a new numbered file rather than an edit to it — the `ALTER TABLE` path that
-- module's docstring describes.
ALTER TABLE repo
    ADD COLUMN IF NOT EXISTS test_command_overridden boolean NOT NULL DEFAULT false;

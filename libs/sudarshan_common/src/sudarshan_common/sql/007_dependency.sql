-- `dependency`: docs/ARCHITECTURE.md §Core data model, copied verbatim and made
-- idempotent, plus the columns specs/02-digital-twin.md §Tables adds by reference
-- ("dependency gains: direct boolean, scope text ('runtime'|'dev'), purl text") and the
-- two PROP-012 adds (`pinned`, `vendored`, approved 2026-12-14).
--
-- DT-2 … DT-4, DT-6, DT-8. One row per (repo, ecosystem, package, manifest), which is
-- the frozen primary key and also the spec's own answer to "Same package in two manifests
-- with different versions → two rows" (§Edge cases): the manifest is part of the
-- identity, so the two rows do not collide.
--
-- `package` holds the **normalised** name (DT-4: PEP 503 for PyPI, case- and
-- scope-preserving for npm). That is what makes the inverted index below usable: an
-- advisory for `PyYAML` and a manifest pinning `pyyaml` have to meet on one key, and the
-- only way they can is if normalisation happens on the way in, once, here.
CREATE TABLE IF NOT EXISTS dependency (
    repo_id       uuid NOT NULL REFERENCES repo (id) ON DELETE CASCADE,
    ecosystem     text NOT NULL,            -- 'pypi' | 'npm' | 'deb' | 'apk' | 'maven' | 'go'
    package       text NOT NULL,            -- normalised (DT-4)
    version       text NOT NULL,            -- never compared as a string (ADR-003)
    manifest_path text NOT NULL,
    direct        boolean NOT NULL DEFAULT true,   -- spec 02 §Tables; false = transitive (DT-3)
    scope         text NOT NULL DEFAULT 'runtime', -- spec 02 §Tables; 'runtime' | 'dev'
    purl          text,                            -- spec 02 §Tables; the SBOM's own id
    -- PROP-012. Both default to the *safe* value, so a row written by any future caller
    -- that does not know about these columns is treated as a pinned, non-vendored, live
    -- dependency — i.e. it is reported, rather than quietly filtered out of a match.
    pinned        boolean NOT NULL DEFAULT true,   -- false = version came from a range, no lockfile
    vendored      boolean NOT NULL DEFAULT false,  -- true = found under vendor/ or third_party/
    PRIMARY KEY (repo_id, ecosystem, package, manifest_path)
);

-- ADR-002 / DT-6: the inverted index. "Lookups must be O(index) not O(repos)" — an
-- advisory names (ecosystem, package) and this is what turns that into one index scan
-- instead of a sequential scan over every repo's dependency list.
CREATE INDEX IF NOT EXISTS dependency_by_package ON dependency (ecosystem, package);

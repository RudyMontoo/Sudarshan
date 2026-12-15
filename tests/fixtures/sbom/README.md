# SBOM fixtures — HAND-WRITTEN, NOT RECORDED SYFT OUTPUT

**Read this before trusting anything in this directory.**

Every `*.cdx.json` here was written by hand from the published specifications, during
P1-7 (2026-12-14), because syft was not installed in that session and Context7 was not
available. They are *faithful to the documented format* and nothing more:

| Fact | Source |
| --- | --- |
| `components[]` fields, `dependencies[]` = `ref` + `dependsOn`, `scope` enum | <https://cyclonedx.org/docs/1.6/json/> |
| Which component fields Syft sets (and that it does **not** set `scope`) | [`component.go`](https://github.com/anchore/syft/blob/main/syft/format/internal/cyclonedxutil/helpers/component.go) |
| Property names `syft:package:*`, `syft:location:0:realPath` | [`component.go`], [`location.go`](https://raw.githubusercontent.com/anchore/syft/main/syft/file/location.go) |
| Only package-to-package `DependencyOfRelationship` edges; no root edge | [`to_format_model.go`](https://raw.githubusercontent.com/anchore/syft/main/syft/format/common/cyclonedxhelpers/to_format_model.go) |
| `dev` dependencies are filtered out, not labelled | [`parse_package_lock.go`](https://raw.githubusercontent.com/anchore/syft/main/syft/pkg/cataloger/javascript/parse_package_lock.go) |

## TODO: replace these with real recordings

Once syft is installed, record real output over the fixture repos and overwrite these
files:

```bash
syft dir:tests/fixtures/repos/python-basic -o cyclonedx-json \
  > tests/fixtures/sbom/python-basic.cdx.json
syft dir:tests/fixtures/repos/npm-monorepo -o cyclonedx-json \
  > tests/fixtures/sbom/npm-monorepo.cdx.json
SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true syft dir:tests/fixtures/repos/npm-monorepo \
  -o cyclonedx-json > tests/fixtures/sbom/npm-monorepo.dev.cdx.json
```

then re-run `tests/services/twin/test_sbom.py` **unchanged**. That is the point of
keeping the assertions behaviour-level rather than byte-level: if the parser understood
the real format, a recorded SBOM passes the same tests. If it did not, the diff between
these files and the recordings is exactly the bug — and the task log for P1-7 §3a already
names the three places the documented behaviour is most likely to surprise us.

`tests/services/twin/test_integration.py` is the test that does this for real; it is
marked `integration` and skips cleanly while syft is absent (P1-7 §9a.4).

# syntax=docker/dockerfile:1
# Build context is the repo root: a workspace member needs uv.lock and its sibling packages.
#
# Two stages, because the runtime image must ship neither uv nor pip. Both are *build*
# tools, and carrying them into the runtime image imported 17 fixable CRITICAL/HIGH CVEs
# that have nothing to do with this service:
#   * `uv` and `uvx` are Rust binaries with vendored crates. Trivy reports them as
#     `usr/bin/uv (rustbinary)`: `zip` (CVE-2026-115905/115907/115908/115909),
#     `quinn-proto` and `rustls-webpki` — 6 findings each, 12 in total.
#   * `pip` vendors `msgpack`, `urllib3` and `setuptools` (see its own
#     `pip/_vendor/vendor.txt`) — another 5. Nothing here uses pip; uv builds the venv.
# `docs/THREAT_MODEL.md` already asks for multi-stage images; this is that.
#
# The base is pinned by digest so every build starts from the same bytes, and then
# `apt-get upgrade` applies the security updates published for it since. The digest alone
# would freeze today's CVEs in place; the upgrade alone would leave the starting point
# floating. `.claude/rules/k8s.md` also asks for digest-pinned images.

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS builder

COPY --from=ghcr.io/astral-sh/uv:0.11.6 /uv /uvx /bin/

ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1

WORKDIR /app
COPY . /app

# `--no-editable` installs real copies into the venv instead of `.pth` files pointing at
# the source tree, so the runtime stage needs the venv and nothing else.
RUN uv sync --locked --no-dev --no-editable --package sudarshan-twin


FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime

# Security updates for the pinned base: this is where the openssl, libssl3t64,
# openssl-provider-legacy and libzstd1 fixes come from. It does make the layer's contents
# depend on the build date, which is the price of not shipping known-fixable CVEs.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Drop pip and its vendored dependencies. The site-packages path is asked of Python
# rather than hardcoded, so a base-image Python bump cannot silently skip this, and the
# final `! python -c "import pip"` makes the build fail if pip somehow survived.
RUN python -c "import glob, os, shutil, sysconfig; \
site = sysconfig.get_paths()['purelib']; \
[shutil.rmtree(path, ignore_errors=True) \
 for pattern in ('pip', 'pip-*.dist-info', 'pkg_resources', 'setuptools*') \
 for path in glob.glob(os.path.join(site, pattern))]" \
 && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.13 \
 && ! python -c "import pip" 2>/dev/null

# DT-2 shells out to two binaries this base image does not have, so until P1-9d the
# snapshot worker would have failed every job at the first `git init`.
#
# `git`: `clone.py` is `git init` + `git fetch <sha>`, hardened (no hooks, no submodules,
# `protocol.ext.allow=never`) because a cloned repo is untrusted content. It stays
# untrusted here: everything below `USER sudarshan` runs as uid 10001, never root.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# `syft`: DT-2's `syft dir:. -o cyclonedx-json`. Copied from Anchore's own image, pinned
# by version *and* digest — the container runtime verifies those bytes, which is a real
# integrity check rather than a `curl | sh` that trusts whatever the URL serves today.
# The same pattern the builder stage uses for uv. Resolved 2026-12-17 (PROP-015):
#   docker buildx imagetools inspect ghcr.io/anchore/syft:v1.58.0
#     → sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
#   v1.58.0 clears the 6 Go-stdlib CVEs v1.57.2 carried; the remaining
#   golang.org/x/net CVE-2026-97044/97047 are upstream-unfixed as of this bump
#   (see `.trivyignore`, time-boxed to 2027-01-01 — logs/PROPOSALS.md PROP-015).
COPY --from=ghcr.io/anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 /syft /usr/local/bin/syft

ENV PATH="/app/.venv/bin:$PATH"

RUN useradd --create-home --uid 10001 sudarshan
WORKDIR /app
COPY --from=builder --chown=sudarshan:sudarshan /app/.venv /app/.venv
USER sudarshan

EXPOSE 8000
CMD ["uvicorn", "sudarshan_twin.app:app", "--host", "0.0.0.0", "--port", "8000"]

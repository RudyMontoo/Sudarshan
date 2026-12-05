# syntax=docker/dockerfile:1
# Build context is the repo root: a workspace member needs uv.lock and its sibling packages.
FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:0.11.6 /uv /uvx /bin/

ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app
COPY . /app

RUN uv sync --locked --no-dev --package encore-sensor-mesh

RUN useradd --create-home --uid 10001 encore && chown -R encore:encore /app
USER encore

EXPOSE 8000
CMD ["uvicorn", "encore_sensor_mesh.app:app", "--host", "0.0.0.0", "--port", "8000"]

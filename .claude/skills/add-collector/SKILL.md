---
name: add-collector
description: Add a new event source to the Sensor Mesh (e.g. a new advisory feed). Use when asked to add a collector or source.
---
1. Read `specs/01-sensor-mesh.md`, section "Collector contract".
2. Save 3 real sample payloads from the source under `services/sensor_mesh/tests/fixtures/<source>/` (one normal, one with missing fields, one with many aliases).
3. Write failing tests: payload → `RawReport` mapping, aliases extracted, ecosystem/package/range parsed, unknown fields ignored, malformed payload goes to the dead-letter topic.
4. Implement `services/sensor_mesh/collectors/<source>.py` with the `Collector` protocol: `fetch(since) -> Iterable[RawReport]`, resumable by cursor.
5. Register it in `services/sensor_mesh/registry.py` with its trust score and schedule.
6. Run `make check`, then the spec-reviewer agent.

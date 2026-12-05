#!/usr/bin/env bash
# Runs all seven Sudarshan design tests (1,000,000 cases each). Needs: python3, numpy, packaging, jsonschema.
set -e
cd "$(dirname "$0")"
for t in sim1_dedup sim2_match sim3_versions sim4_burst sim5_idempotency sim6_cost sim7_guard; do python3 "$t.py"; done

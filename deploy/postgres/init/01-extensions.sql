-- F0-3 · runs once, on an empty data directory, as the Postgres superuser.
-- The `vector` extension is what makes this a "Postgres + pgvector" instance
-- (docs/ARCHITECTURE.md): the Context Engine stores embeddings here from P2-4 on.
CREATE EXTENSION IF NOT EXISTS vector;

-- MLflow and Langfuse each need their own database; they manage their own schemas.
CREATE DATABASE mlflow;
CREATE DATABASE langfuse;

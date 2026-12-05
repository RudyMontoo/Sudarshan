# Sudarshan — Infrastructure and Deployment

## Environments
| Env | Where | Purpose |
| --- | --- | --- |
| local | docker compose | Develop one service against Redpanda, Postgres, MinIO, MLflow, Langfuse, Prometheus, Grafana |
| dev cluster | kind on your laptop | Full system with Helm, sandbox Jobs, KEDA |
| cloud | EKS (AWS) or GKE (GCP), Phase 4 | Real pilots, load tests, resume demo |

## Kubernetes layout
| Namespace | Contents | Policy |
| --- | --- | --- |
| `sudarshan-core` | sensor-mesh, twin, filters, context, reasoner, shield, delivery, review-page | NetworkPolicy: only to Redpanda, Postgres, MinIO, MLflow, Langfuse; egress to Claude API and GitHub from reasoner/delivery only |
| `sudarshan-data` | Redpanda, Postgres (local/dev only; managed in cloud), MinIO | Ingress from `sudarshan-core` only |
| `sudarshan-obs` | MLflow, Langfuse, Prometheus, Grafana, Loki, Tempo, OTel collector | Ingress from all Sudarshan namespaces |
| `forge-sandbox` | Fix Forge Jobs | Default deny all; package mirror only; gVisor runtime class (v2); no SA token |

## Deployment
- Helm chart per service in `deploy/helm/<service>`; umbrella chart `deploy/helm/sudarshan`.
- GitOps with Argo CD (Phase 4): the cluster follows `deploy/` on `main`.
- Autoscaling: KEDA on Redpanda consumer lag per topic (critical lane scales first).
- Images: built in GitHub Actions, scanned (Trivy), signed (Cosign), pushed to GHCR; Kyverno verifies signatures at admission.

## Terraform (Phase 4) — `infra/terraform/`
| Module | Creates |
| --- | --- |
| `network` | VPC, subnets, NAT, egress allow-list |
| `cluster` | EKS/GKE, node pools (general, sandbox with taints) |
| `data` | Managed Postgres (+pgvector), object storage buckets, managed Kafka/Redpanda (optional) |
| `secrets` | Secret manager entries: Claude API key, GitHub App private key |
| `observability` | Optional managed Prometheus/Grafana |
| `residency` | Region pinning for EU / India deployments (v3) |

## Secrets
- Local: `.env` (never committed, blocked by hook). Cluster: Kubernetes Secrets from the cloud secret manager (External Secrets Operator).
- The sandbox never receives any secret.

## Cost controls
- Spend caps per day on the Claude API (app-level) and alerts at 80%.
- Sandbox node pool scales to zero when idle.

# Cobordum — Hexagonal Rust Rewrite of Omnara

**Cobordum** is a production-grade Rust rewrite of [Omnara](https://github.com/omnara-ai/omnara) designed with **Hexagonal Architecture (Ports & Adapters)**, **CLEAN & SOLID principles**, **NIST Post-Quantum Cryptography**, **Policies & Guardrails**, an **optional Dual-Sandbox Contract Architecture**, **Tamper-Evident Audit Logging**, **Agent Behavior Evals**, **Self-Recursive Learning**, **Z3 SMT Formal Proofs**, and **radically simplified local & Kubernetes deployments**.

## Infrastructure Simplification vs Reference Omnara

| Concern | Reference Omnara (Go) | Cobordum (Rust) |
|---|---|---|
| **Local Dev** | Docker Compose: Postgres + Valkey/Redis + RustFS + `rustfs-init` + Nginx + 5 containers | **Zero external infra**: `cargo run --bin cobordum -- serve` (embedded SQLite, 1 binary) |
| **Kubernetes Production** | Postgres + Redis + S3/RustFS + RWX PVC (NFS/EFS) + Nginx + 5 images | **PostgreSQL ONLY** (1 stateful dependency) + 1 distroless container image |
| **Pub/Sub & Rate Limiting** | Redis / Valkey | In-process locally; PostgreSQL `LISTEN/NOTIFY` + GCRA in K8s (**zero Redis**) |
| **Memory Stores** | Shared RWX filesystem + `rg` + `chroot-sandbox` | DB-backed virtual FS + compiled Rust regex (**zero RWX PVC**) |
| **Blob Storage** | S3 / RustFS required | DB-backed content-addressed blobs by default (optional S3 port) |
| **Gateway** | Nginx sidecar | Native Axum HTTP/SSE/WebSocket/`/mcp` (`:8000`) + isolated internal `/metrics` (`:9090`); controller-agnostic Ingress & Gateway API `HTTPRoute` (**zero Nginx**) |

## Quickstart

### Zero-Dependency Local Server
```sh
cargo run --bin cobordum -- serve
# Public API:   http://localhost:8000/healthz, /readyz, /api/openapi.yaml, /mcp
# Metrics port: http://localhost:9090/metrics
```

### Enable Optional Dual-Sandbox Contract Mode
```sh
cargo run --bin cobordum -- --sandbox-mode dual serve
```

### Kubernetes Deployment (Postgres-only)
```sh
kubectl apply -k deploy/k8s/overlays/local-kind   # local kind/minikube/k3d
kubectl apply -k deploy/k8s/overlays/gateway-api  # vendor-agnostic Kubernetes Gateway API HTTPRoute
kubectl apply -k deploy/k8s/overlays/production   # production HA + Dual-Sandbox NetworkPolicies
```

### Verify Everything (Lint + Tests + 43 Z3 Formal Proofs + K8s + Live Ollama E2E)
```sh
make verify
make e2e-ollama
```

## Architecture Highlights

1. **Strict Hexagonal Crates (`unsafe_code = "forbid"`)**:
   - `cobordum-domain`: Pure domain core (zero async/HTTP/SQL/FS deps) — 48 Public ID prefixes, bearer tokens, RBAC DAG, `SelectNext` state machine, Dual-Sandbox contracts, Guardrails, Compaction, Cron, Budgets, SSRF, Evals, Self-Recursive Learning, Audit chain.
   - `cobordum-ports`: Segregated SOLID port traits.
   - `cobordum-app`: Clean use cases depending ONLY on `domain` + `ports`.
   - `cobordum-adapters`: Driven adapters (NIST FIPS 204 ML-DSA-65 + Ed25519 hybrid signer, FIPS 203 ML-KEM-768 + X25519 hybrid KEM, AES-256-GCM + HKDF-SHA3-256 envelopes, Argon2id, Unified SQLite/Postgres SQLx store, PG `LISTEN/NOTIFY` EventBus, GCRA rate limiter, Ollama/OpenAI/Anthropic/OpenRouter/Bedrock model providers, 14 machine pool providers, MCP client, Prometheus/OTLP observability).
   - `cobordum-http`: Axum HTTP/SSE/Daemon-WS/`/mcp`/`/metrics` adapter covering all 211 OpenAPI routes + Audit, Eval, Learning, and PQC endpoints.
   - `cobordum-cli`: Unified `cobordum` composition root (`serve`, `api`, `worker`, `llm-worker`, `exec-worker`, `maintenance`, `migrate`, `audit-verify`).
   - `cobordum-daemon`: Standalone `omnarad`-compatible outbound WebSocket machine daemon.

2. **Formal Proofs (`formal/`)**:
   43 Z3 SMT-LIB2 safety & liveness theorems (`unsat` + non-vacuity `sat` checks) across 7 proof files covering `SelectNext` determinism & crash-recovery non-reexecution, Dual-Sandbox grant necessity & secret/taint non-interference, RBAC multi-tenant isolation & last-owner preservation, `MachineDaemon` zero org/project auth, permission lattice dominance, guardrail block dominance, recursive learning zero permission weakening & termination, SHA3-256 audit hash-chain tamper-evidence, and compaction atomic-group preservation.

3. **Agent Behavior Evals & Bounded Self-Recursive Learning**:
   - Deterministic assertions (`contains`, `not_contains`, `regex_match`, `tool_invoked`, `tool_not_invoked`, `guardrail_triggered`, `max_latency_ms`, `max_tokens`) + LLM-as-judge rubrics.
   - Bounded (`1..=5` depth), eval-gated recursive learning cycles that reflect on failed eval cases, distill lessons to `/memory`, synthesize improved configs while enforcing zero permission weakening, roll back regressions, and converge automatically.

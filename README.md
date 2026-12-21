# Cobordum — Hexagonal Rust Managed AI Agent Platform

**Cobordum** is a production-grade Rust managed AI agent platform designed with **Hexagonal Architecture (Ports & Adapters)**, **CLEAN & SOLID principles**, **NIST Post-Quantum Cryptography**, **Policies & Guardrails**, an **optional Dual-Sandbox Contract Architecture**, **Tamper-Evident Audit Logging**, **Agent Behavior Evals**, **Self-Recursive Learning**, **Z3 SMT Formal Proofs**, and **minimal-infrastructure local & Kubernetes deployments**.

## Minimal-Infrastructure Architecture

| Concern | Traditional Multi-Service Stack | Cobordum (Rust) |
|---|---|---|
| **Local Dev** | Multi-container Docker Compose (Postgres + Redis + S3 + reverse proxy) | **Zero external infra**: `cargo run --bin cobordum -- serve` (embedded SQLite, 1 binary) |
| **Kubernetes Production** | Postgres + Redis + S3 + RWX PVC (NFS/EFS) + Nginx sidecar + multiple images | **PostgreSQL ONLY** (1 stateful dependency) + 1 distroless container image |
| **Pub/Sub & Rate Limiting** | Redis / Valkey | In-process locally; PostgreSQL `LISTEN/NOTIFY` + GCRA in K8s (**zero Redis**) |
| **Memory Stores** | Shared RWX filesystem + external sandboxed search | DB-backed virtual FS + compiled Rust regex (**zero RWX PVC**) |
| **Blob Storage** | External object store required | DB-backed content-addressed blobs by default (optional S3 port) |
| **Gateway & Metrics** | Nginx sidecar | Native Axum HTTP/SSE/WebSocket/`/mcp` (`:8000`) + isolated internal `/metrics` (`:9090`); controller-agnostic Ingress & Gateway API `HTTPRoute` (**zero Nginx**) |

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

### Verify Everything (Fmt + Lint + Tests + 55 Z3 Formal Proofs + K8s + Fail-Closed Evidence + Live Ollama E2E)
```sh
make verify
make evidence
make e2e-ollama
```

### Container Image (GHCR Multi-Arch `linux/amd64` + `linux/arm64`)
```sh
docker pull ghcr.io/cobordum/cobordum:latest   # stable semver release
docker pull ghcr.io/cobordum/cobordum:edge     # latest verified main build
```

### CI/CD Pipeline & Automated Releases (GitHub Actions)
- **PR & Merge Queue Gate (`.github/workflows/ci.yml`)**: Rust quality (`fmt`, `clippy -D warnings`, hexagonal purity, `unsafe_code = "forbid"`, full test suite), 55/55 Z3 formal proofs, K8s Kustomize + OpenAPI + example validation, live PostgreSQL 17 production-mode E2E + read-only PQC `audit-verify`, `cargo-audit` / `cargo-deny` + CycloneDX SBOM, multi-OS binary smoke (Linux/macOS/Windows), distroless container E2E + Trivy scan, and fail-closed `ci-gate` evidence verification with PR summary comment.
- **Main Merge & Semver Releases (`.github/workflows/cd-release.yml`)**: Builds, packages, and smoke-tests **7 multi-OS targets** (`x86_64`/`aarch64` Linux gnu & static musl, `aarch64`/`x86_64` macOS, `x86_64` Windows) plus raw `cobordum-daemon-{linux,darwin}-{amd64,arm64}` installer binaries, builds & publishes native multi-arch (`linux/amd64`, `linux/arm64`) distroless images to `ghcr.io/cobordum/cobordum` (pre-push E2E + Trivy gated, OCI provenance + SBOM), generates `SHA256SUMS.txt` + `release-manifest.json`, verifies the complete tamper-evident evidence bundle fail-closed, and publishes a rolling `edge` pre-release on `main` merges or an immutable semver GitHub Release on `v*` tags.
- **Scheduled Supply-Chain Audit (`.github/workflows/security.yml`)** & **Dependabot (`.github/dependabot.yml`)**: Automated Rust advisory/license/SBOM auditing, Trivy filesystem/secret/IaC scanning, SHA-pinned GitHub Actions hygiene enforcement, and weekly Cargo/Actions/Docker updates.

## Architecture Highlights

1. **Strict Hexagonal Crates (`unsafe_code = "forbid"`)**:
   - `cobordum-domain`: Pure domain core (zero async/HTTP/SQL/FS deps) — 48 Public ID prefixes, bearer tokens, RBAC DAG, `SelectNext` state machine, Dual-Sandbox contracts, Guardrails, Compaction, Cron, Budgets, SSRF, Evals, Self-Recursive Learning, Audit chain.
   - `cobordum-ports`: Segregated SOLID port traits.
   - `cobordum-app`: Clean use cases depending ONLY on `domain` + `ports`.
   - `cobordum-adapters`: Driven adapters (NIST FIPS 204 ML-DSA-65 + Ed25519 hybrid signer, FIPS 203 ML-KEM-768 + X25519 hybrid KEM, AES-256-GCM + HKDF-SHA3-256 envelopes, Argon2id, Unified SQLite/Postgres SQLx store, PG `LISTEN/NOTIFY` EventBus, GCRA rate limiter, dial-time DNS-pinning SSRF HTTP client, Ollama/OpenAI/Anthropic/OpenRouter/Bedrock model providers, 14 machine pool providers, MCP client, Prometheus/OTLP observability).
   - `cobordum-http`: Axum HTTP/SSE/Daemon-WS/`/mcp` (`:8000`) + isolated `/metrics` (`:9090`) adapter covering all 211 OpenAPI routes + Audit, Eval, Learning, and PQC endpoints.
   - `cobordum-cli`: Unified `cobordum` composition root (`serve`, `api`, `worker`, `llm-worker`, `exec-worker`, `maintenance`, `migrate`, `audit-verify`).
   - `cobordum-daemon`: Standalone outbound WebSocket machine daemon with PQC grant validation.

2. **Formal Proofs (`formal/`)**:
   55 Z3 SMT-LIB2 safety & liveness theorems (`unsat` + non-vacuity checks) across 8 proof files (`proof_01`..`proof_08`) covering `SelectNext` determinism & crash-recovery non-reexecution, Dual-Sandbox grant necessity & secret/taint non-interference, RBAC multi-tenant isolation & last-owner preservation, `MachineDaemon` zero org/project auth, permission lattice dominance, guardrail block dominance, recursive learning zero permission weakening & termination, SHA3-256 audit hash-chain tamper-evidence, compaction atomic-group preservation, and multi-agent swarm DAG/taint/quota invariants.

3. **Agent Behavior Evals & Bounded Self-Recursive Learning**:
   - Deterministic assertions (`contains`, `not_contains`, `regex_match`, `tool_invoked`, `tool_not_invoked`, `guardrail_triggered`, `max_latency_ms`, `max_tokens`) + LLM-as-judge rubrics.
   - Bounded (`1..=5` depth), eval-gated recursive learning cycles that reflect on failed eval cases, distill lessons to `/memory`, synthesize improved configs while enforcing zero permission weakening, roll back regressions, and converge automatically.

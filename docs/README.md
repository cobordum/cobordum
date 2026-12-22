# Cobordum Documentation

Welcome to the Cobordum documentation. Start with the practical guides to run agents, manage multiple installations or instances, orchestrate swarms, and build automated software factories — or jump into `docs/design/` for internal architecture, security, and formal verification details.

## User & Operator Guides

| Guide | What You'll Learn |
|---|---|
| [Getting Started](./getting-started.md) | Install binaries or Docker images, connect model providers (Ollama, OpenAI, Anthropic, OpenRouter, Bedrock), run your first local agent, and bootstrap a server. |
| [Creating & Running Agents](./agents.md) | Declarative Agent YAML v1 schema, all 33 built-in tools, permissions & human approvals, custom tools, MCP servers, virtual memory stores, skills, subagent pools, guardrails, budgets, schedules, webhooks, and SSE streaming. |
| [Multiple Installations, Tenants & Machines](./multi-installation.md) | Isolate dev/staging/prod installations, configure multi-org/multi-project RBAC tenancy, run multiple concurrent agent instances, connect remote hosts with `cobordum-daemon`, configure 14 sandbox machine pool providers, and deploy Kubernetes Kustomize overlays. |
| [Multi-Agent Swarms](./swarms.md) | Swarm YAML v1 schema, DAG execution (`depends_on`), peer collaboration (`peers` / `all_peers`), modular `config_file` composition, shared memory stores, inter-agent authorization, limits, and taint propagation. |
| [Building Software Factories](./software-factories.md) | Compose end-to-end automated software delivery pipelines using swarms, subagent pools, GitHub PR / Slack / Discord integrations, cron triggers, event webhooks, eval gates, bounded self-recursive learning, and dual-sandbox hardening. |
| [Open Factory Spec (OFS v0.2.0)](./open-factory-spec.md) | Validate, execute, benchmark, and trigger portable Open Factory Spec v0.2.0 directories (blueprints, human gates, workers, skills, hooks, webhooks, automations, scorers, benchmarks, and shared component imports). |
| [Evals & Self-Recursive Learning](./evals-and-learning.md) | Deterministic and LLM-rubric behavior evaluation suites (`cobordum eval run`) plus bounded, eval-gated recursive learning cycles (`POST .../learning-cycles`). |
| [CLI & API Reference](./cli-and-api-reference.md) | Complete reference for `cobordum` (13 subcommands), `cobordum-daemon` (7 subcommands), environment variables, bearer token formats, HTTP API groups (231 OpenAPI operations + extension endpoints), `/mcp` JSON-RPC server (75 tools), and `/metrics`. |

## Runnable Examples ([`examples/`](../examples/README.md))

Every agent, swarm, and evaluation suite YAML manifest in `examples/` is validated in CI using `cobordum validate --json`:

| Example File | Kind | Demonstrates |
|---|---|---|
| [`examples/agent-assistant.yaml`](../examples/agent-assistant.yaml) | Agent | Minimal declarative assistant with `get_current_time` and `always_allow` permission. |
| [`examples/agent-multi-instance-triage.yaml`](../examples/agent-multi-instance-triage.yaml) | Agent | Multiple concurrent subagent instances (`max_instances: 4`, `max_subagents: 6`, `max_depth: 2`), shared memory, and `always_ask` / `always_deny` tool gates. |
| [`examples/agent-factory-worker.yaml`](../examples/agent-factory-worker.yaml) | Agent | Reusable software factory worker manifest referenced via `config_file`. |
| [`examples/swarm-research-review.yaml`](../examples/swarm-research-review.yaml) | Swarm | 3-agent researcher → reviewer → coordinator DAG with shared memory and subagents. |
| [`examples/swarm-software-factory.yaml`](../examples/swarm-software-factory.yaml) | Swarm | 5-agent Software Factory pipeline (`architect` → `implementer` + `module_worker` pool → `security_reviewer` & `qa_verifier` → `release_coordinator`) in `dual_sandbox` mode. |
| [`examples/swarm-modular-factory.yaml`](../examples/swarm-modular-factory.yaml) | Swarm | Modular swarm loading an external agent YAML via `config_file`. |
| [`examples/eval-compliance.yaml`](../examples/eval-compliance.yaml) | Eval Suite | Deterministic tool-use, latency, token-cap, and secret non-leakage checks. |
| [`examples/eval-software-factory.yaml`](../examples/eval-software-factory.yaml) | Eval Suite | Compliance and safety gate for software factory worker configs. |
| [`examples/open-factory/`](../examples/open-factory/) | Open Factory (OFS v0.2.0) | Complete OFS v0.2.0 factory with blueprint stages, human gate, foreman/implementer/reviewer workers, skills, hooks, webhook, automations, LLM scorers, and comparative benchmark suite. |
| [`examples/open-factory-shared/`](../examples/open-factory-shared/) | Shared OFS Components | Exported `@shared/*` settings and runners package for `--import shared=examples/open-factory-shared`. |

## Internal Design Documents (`docs/design/`)

| Design Doc | Scope |
|---|---|
| [System Architecture](./design/architecture.md) | Crate layout, minimal-infrastructure storage & pub/sub, `SelectNext` execution scheduler, context compaction, SSE replay, and `cobordum-daemon` WebSocket protocol. |
| [Security & Dual-Sandbox Design](./design/security-and-dual-sandbox.md) | Dual-Sandbox Contract Broker (Zone A / Zone B), hybrid post-quantum cryptography (`Ed25519+ML-DSA-65`, `X25519+ML-KEM-768`), envelope encryption, RBAC DAG, permission lattice, guardrails, SSRF DNS-pinning, and tamper-evident audit chain. |
| [Formal Verification & CI/CD Evidence](./design/formal-verification-and-evidence.md) | All 67 Z3 SMT-LIB2 safety & liveness theorems across 9 proof files plus the fail-closed GitHub Actions evidence and release pipeline. |

## API Contract

- OpenAPI 3.1.2 specification: [`api/openapi/openapi.yaml`](../api/openapi/openapi.yaml) (also served live at `GET /api/openapi.yaml`).

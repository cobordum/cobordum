# Cobordum

**Cobordum** is a self-hosted platform for running declarative AI agents, multi-agent swarms, and automated software factories — with built-in tool approvals, guardrails, behavior evals, and tamper-evident audit logs.

Run everything locally in a **single binary with embedded SQLite** (zero external infrastructure), or scale to Kubernetes with **PostgreSQL as your only stateful dependency**.

---

## Quickstart (60 Seconds)

### 1. Install Cobordum

Download prebuilt binaries (`cobordum` + `cobordum-daemon` for Linux, macOS, and Windows) from [GitHub Releases](https://github.com/cobordum/cobordum/releases), or pull the multi-arch container image (`linux/amd64` + `linux/arm64`):

```sh
docker pull ghcr.io/cobordum/cobordum:latest   # latest stable release
docker pull ghcr.io/cobordum/cobordum:edge     # rolling build from main
```

To build from source, run these commands from the repository root with Rust 1.94+.

```sh
cargo build --locked --release --bin cobordum --bin cobordum-daemon
export PATH="$PWD/target/release:$PATH"
```

### 2. Validate & Run Your First Agent

The examples use a local `cobordum` binary on your `PATH` and the [examples directory](examples/) from this repository. Run them from the repository root.

```sh
# Select local execution if this shell previously targeted a server
unset COBORDUM_URL

# Validate an agent manifest offline
cobordum validate examples/agent-assistant.yaml

# Run locally against Ollama (ensure the model in examples/agent-assistant.yaml is pulled,
# e.g. `ollama pull inkling-2-mini:latest`, or swap `model.name` to any local Ollama model)
cobordum run examples/agent-assistant.yaml \
  -m "What is the current UTC date and weekday?" \
  --ephemeral
```

Alternatively, to call OpenAI from the embedded CLI, export `OPENAI_API_KEY` and use a temporary copy with an OpenAI model.

```sh
unset COBORDUM_URL
agent_file="$(mktemp -d)/agent-openai.yaml"
sed 's/inkling-2-mini:latest/gpt-4o-mini/' examples/agent-assistant.yaml > "$agent_file"
cobordum run "$agent_file" \
  -m "Summarize our release checklist." \
  --provider-url https://api.openai.com/v1 \
  --api-format openai-chat-completions \
  --api-key-env OPENAI_API_KEY \
  --ephemeral
```

### 3. Start the Local Server

```sh
cobordum serve
# Public API, SSE, Daemon WebSocket & /mcp: http://localhost:8000
# OpenAPI spec:                             http://localhost:8000/api/openapi.yaml
# Isolated Prometheus metrics & probes:     http://localhost:9090/metrics
```

Or launch with PostgreSQL 17 via Docker Compose:

```sh
docker compose up
```

---

## What You Can Build

### Single Agents with Tools, Memory & Approvals

Define an agent declaratively in YAML with explicit model settings, shared virtual memory stores, tool permissions (`always_allow`, `always_ask`, `always_deny`), MCP servers, and subagents:

```yaml
version: v1
instruction: >-
  You are a precise engineering assistant. Check the UTC time before answering date questions.
model:
  provider_config: local-ollama
  name: inkling-2-mini:latest
  default_max_output_tokens: 512
tools:
  get_current_time:
    type: built_in
    enabled: true
    permission:
      mode: always_allow
  run_command:
    type: built_in
    enabled: true
    permission:
      mode: always_ask
```

→ Read **[Creating & Running Agents](docs/agents.md)** for all 33 built-in tools, custom tools, MCP integration, guardrails, budgets, schedules, webhooks, and SSE streaming.

### Multiple Installations, Tenants, Instances & Machines

- **Multiple isolated installations**: Run independent local (SQLite), staging (Docker Compose), and production (Kubernetes) servers and switch CLI targets with environment variables or flags.
- **Multi-tenant projects**: Separate teams, secrets, model grants, and budgets inside one server using Organizations, Projects, RBAC roles, and scoped Org API Keys.
- **Multiple concurrent agent instances**: Fan out parallel work using `subagents` with `max_instances` and `max_depth` (see [`examples/agent-multi-instance-triage.yaml`](examples/agent-multi-instance-triage.yaml)).
- **Remote hosts & sandbox pools**: Connect remote hosts over outbound WebSocket with `cobordum-daemon` (zero inbound ports) or provision ephemeral sandboxes across 14 cloud/container providers (`docker`, `e2b`, `daytona`, `modal`, `unikraft`, `freestyle`, `blaxel`, and more).

```sh
# Target a remote staging or production installation from the CLI
cobordum run examples/agent-assistant.yaml -m "Check status" \
  --url https://agents.staging.example.com \
  --token "$COBORDUM_TOKEN" --org "$COBORDUM_ORG" --project "$COBORDUM_PROJECT"

# Connect a remote host over outbound WebSocket (zero inbound ports)
COBORDUM_API_URL="https://agents.example.com/api/v1" \
COBORDUM_MACHINE_TOKEN="$COBORDUM_MACHINE_TOKEN" \
cobordum-daemon install
```

→ Read **[Multiple Installations, Tenants & Machines](docs/multi-installation.md)**.

### Multi-Agent Swarms

Orchestrate cooperating agents in a single YAML manifest with deterministic dependency graphs (`depends_on`), peer messaging (`peers` / `all_peers`), shared virtual memory stores, strict agent/message/timeout limits, and optional split-zone isolation separating LLM reasoning from tool execution:

```sh
cobordum swarm validate examples/swarm-research-review.yaml
cobordum swarm run examples/swarm-research-review.yaml --ephemeral
```

Compose swarms modularly from external agent files using `config_file` (see [`examples/swarm-modular-factory.yaml`](examples/swarm-modular-factory.yaml)).

→ Read **[Multi-Agent Swarms](docs/swarms.md)**.

### Automated Software Factories

Compose end-to-end automated engineering pipelines by combining Cobordum's swarms, parallel worker pools, shared memory workspaces, GitHub PR / Slack / Discord integrations, cron triggers, approval gates, behavior evals, and bounded self-recursive learning:

```sh
# Validate and run the 5-agent Software Factory swarm (Architect -> Implementer -> Security & QA -> Release)
cobordum swarm validate examples/swarm-software-factory.yaml
cobordum swarm run examples/swarm-software-factory.yaml --ephemeral

# Gate factory worker configs with deterministic behavior evals
cobordum eval run examples/agent-factory-worker.yaml \
  --suite examples/eval-software-factory.yaml \
  --ephemeral

# Or validate and run a portable Open Factory Spec (OFS v0.2.0) directory
cobordum factory validate examples/open-factory
cobordum factory run examples/open-factory --stage spec \
  -m "Add a GET /healthz endpoint with a unit test." \
  --gate-answer "spec:plan_approval=approved" --run-scorers --ephemeral
```

To [pause for review](docs/open-factory-spec.md#quickstart), keep `--stage spec` and omit `--gate-answer` and `--ephemeral`. The default triage route can skip the specification stage. If the terminal closed, recover the run ID with `cobordum factory list --status paused_on_gate`. Use `cobordum factory status <RUN_ID>` and [resume the saved gate](docs/open-factory-spec.md#resuming-a-human-gate) in the same database or remote project. Running `factory run` again starts separate work. For a tool pause, [finish the worker interaction and resume the saved stage](docs/open-factory-spec.md#resuming-a-worker-after-a-tool-pause).

→ Read **[Building Software Factories](docs/software-factories.md)**, **[Open Factory Spec (OFS v0.2.0)](docs/open-factory-spec.md)**, and **[Evals & Self-Recursive Learning](docs/evals-and-learning.md)**.

---

## Production Deployment

For a fresh Kubernetes deployment, choose one of the built-in overlays. PostgreSQL is the only stateful dependency.

**Upgrading an existing database?** Stop all old writers and run `cobordum migrate` with the new binary before starting the new services. A single Kustomize apply does not order the migration Job ahead of the Deployments. See [database upgrades](docs/multi-installation.md#upgrading-an-existing-database) and [event replay](docs/design/architecture.md#sse-replay-cratescobordum-httpsrcssers).

```sh
kubectl apply -k deploy/k8s/overlays/local-kind   # local kind / minikube / k3d
kubectl apply -k deploy/k8s/overlays/gateway-api  # Kubernetes Gateway API HTTPRoute
kubectl apply -k deploy/k8s/overlays/production   # HA + isolated LLM and tool-execution workers
```

Verify the tamper-evident audit log at any time with `cobordum audit-verify` (see [Getting Started](docs/getting-started.md) and [CLI & API Reference](docs/cli-and-api-reference.md) for exporting public keys in production).

---

## Documentation

| Section | Links |
|---|---|
| **Start Here** | [Documentation Index](docs/README.md) · [Getting Started](docs/getting-started.md) · [CLI & API Reference](docs/cli-and-api-reference.md) |
| **Core Guides** | [Creating & Running Agents](docs/agents.md) · [Multi-Agent Swarms](docs/swarms.md) · [Evals & Self-Recursive Learning](docs/evals-and-learning.md) |
| **Scale & Automation** | [Multiple Installations, Tenants & Machines](docs/multi-installation.md) · [Building Software Factories](docs/software-factories.md) · [Open Factory Spec (OFS v0.2.0)](docs/open-factory-spec.md) |
| **Design & Verification** | [System Architecture](docs/design/architecture.md) · [Security & Dual-Sandbox](docs/design/security-and-dual-sandbox.md) · [Formal Verification & CI/CD Evidence](docs/design/formal-verification-and-evidence.md) |
| **Contracts & Examples** | [Runnable Examples](examples/README.md) · [OpenAPI 3.1.2 Spec](api/openapi/openapi.yaml) |

## Local Development Verification

```sh
make verify       # run formatting, lint, tests, and verification checks
make evidence     # generate the full local verification report
make e2e-ollama   # run the live Ollama end-to-end test suite
```

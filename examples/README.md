# Cobordum Runnable Examples

Every agent and swarm YAML manifest in this directory is validated automatically in CI using `cobordum validate --json`.

## Quick Commands

| File | Kind | What It Demonstrates | Run / Validate |
|---|---|---|---|
| [`agent-assistant.yaml`](./agent-assistant.yaml) | Agent | Minimal assistant with `get_current_time` (`always_allow`). | `cobordum run examples/agent-assistant.yaml -m "What is the current UTC time?" --ephemeral` |
| [`agent-multi-instance-triage.yaml`](./agent-multi-instance-triage.yaml) | Agent | Multiple concurrent subagent instances (`max_instances: 4`, `max_subagents: 6`, `max_depth: 2`), shared memory, and `always_ask` / `always_deny` gates. | `cobordum validate examples/agent-multi-instance-triage.yaml` |
| [`agent-factory-worker.yaml`](./agent-factory-worker.yaml) | Agent | Reusable software factory worker loaded externally via `config_file`. | `cobordum validate examples/agent-factory-worker.yaml` |
| [`swarm-research-review.yaml`](./swarm-research-review.yaml) | Swarm | 3-agent researcher → reviewer → coordinator DAG with shared memory and subagents. | `cobordum swarm run examples/swarm-research-review.yaml --ephemeral` |
| [`swarm-software-factory.yaml`](./swarm-software-factory.yaml) | Swarm | 5-agent Software Factory (`architect` → `implementer` + `module_worker` pool → `security_reviewer` & `qa_verifier` → `release_coordinator`) in `dual_sandbox` mode. | `cobordum swarm run examples/swarm-software-factory.yaml --ephemeral` |
| [`swarm-modular-factory.yaml`](./swarm-modular-factory.yaml) | Swarm | Modular swarm loading `agent-factory-worker.yaml` via `config_file` alongside an inline reviewer. | `cobordum swarm run examples/swarm-modular-factory.yaml --ephemeral` |
| [`eval-compliance.yaml`](./eval-compliance.yaml) | Eval Suite | Deterministic tool-use, latency, token-cap, and secret non-leakage checks for `agent-assistant.yaml`. | `cobordum eval run examples/agent-assistant.yaml --suite examples/eval-compliance.yaml --ephemeral` |
| [`eval-software-factory.yaml`](./eval-software-factory.yaml) | Eval Suite | Deterministic release-compliance and safety gate for `agent-factory-worker.yaml`. | `cobordum eval run examples/agent-factory-worker.yaml --suite examples/eval-software-factory.yaml --ephemeral` |
| [`open-factory/`](./open-factory/) | Open Factory (OFS v0.2.0) | Full OFS v0.2.0 directory (blueprint, human gate, workers, skills, hooks, webhook, automations, scorers, benchmark suite). | `cobordum factory run examples/open-factory -m "Add /healthz" --gate-answer "spec:plan_approval=approved" --run-scorers --ephemeral` |
| [`open-factory-shared/`](./open-factory-shared/) | Shared OFS Package | Reusable `@shared/*` settings and runners exported via `warp-factory-component-exports.yaml`. | `cobordum factory validate examples/open-factory --import shared=examples/open-factory-shared` |

> **Using OpenAI or Anthropic instead of Ollama?**
> All example manifests default to `local-ollama` (`inkling-2-mini:latest`). Swap `model.name` to your target cloud model (for example `gpt-4o-mini`) and pass `--provider-url`, `--api-format`, and `--api-key-env` — see [Getting Started](../docs/getting-started.md).

## Next Steps

- [Documentation Index](../docs/README.md)
- [Creating & Running Agents](../docs/agents.md)
- [Multi-Agent Swarms](../docs/swarms.md)
- [Building Software Factories](../docs/software-factories.md)
- [Open Factory Spec (OFS v0.2.0)](../docs/open-factory-spec.md)

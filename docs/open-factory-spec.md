# Open Factory Spec (OFS v0.2.0)

> [Documentation Index](./README.md) · [Getting Started](./getting-started.md) · [Building Software Factories](./software-factories.md) · [CLI & API Reference](./cli-and-api-reference.md) · [Formal Verification & CI/CD Evidence](./design/formal-verification-and-evidence.md)

Cobordum compiles [Open Factory Spec v0.2.0](https://github.com/warpdotdev/open-factory-spec) directories and runs their workers, blueprints, gates, event triggers, scorers and benchmark tasks. The [runtime limits](#runtime-limits) explain which declarations are validated but need an external system to take effect.

## Quickstart

Run these commands from the repository root with `jq` installed. Validation works offline. The [reference factory](../examples/open-factory/) uses `inkling-2-mini:latest` on local Ollama by default. Start at `--stage spec` to request review. The default triage route can skip this stage.

```sh
cobordum factory validate examples/open-factory --json

# Select embedded execution even if this shell previously targeted a server.
unset COBORDUM_URL
# Keep the same database and working directory for status and resume.
export COBORDUM_DATABASE_URL='sqlite://factory.db?mode=rwc'
report=$(mktemp ./factory-pause.XXXXXX)
printf 'Saving this run to %s\n' "$report"
cobordum factory run examples/open-factory \
  --stage spec -m "Add a GET /healthz readiness endpoint with a unit test." \
  --run-scorers --json > "$report"

jq '{run_id, status, final_output, pending_gate}' "$report"
run=$(jq -er '.run_id' "$report")
cobordum factory status "$run" --json
```

Save the report path and review the plan. To continue after a restart, restore `COBORDUM_DATABASE_URL` and set `report` to the saved path. Running `factory run` again creates a new run. If you choose to approve the gate shown above, resume the saved visit.

```sh
run=$(jq -er '.run_id' "$report")
gate=$(jq -er '.pending_gate.interaction_id' "$report")
cobordum factory resume "$run" --interaction "$gate" --answer approved --json
```

The benchmark below starts separate tasks and accepts the first declared answer at each gate. Its `--ephemeral` database disappears on exit. To review a task that reaches `spec`, omit `--ephemeral` and pass `--gate-answer 'spec:plan_approval='`. Use the task's own `run_id` and `pending_gate.interaction_id` to resume it.

```sh
cobordum factory benchmark examples/open-factory \
  --suite core-delivery --ephemeral --json
```

The example suite assigns the same model to both configurations. Set distinct model overrides in [suite.yaml](../examples/open-factory/benchmarks/core-delivery/suite.yaml) to compare models.

The [PR review automation](../examples/open-factory/automations/pr-review/automation.md) matches only events with `base_branch` equal to `main`. For this local signed example, provide a webhook secret in `GITHUB_PR_WEBHOOK_SECRET` and its GitHub-style `sha256=…` signature in `GITHUB_PR_SIGNATURE`. Sign the exact bytes of `payload` without a trailing newline.

```sh
payload='{"base_branch":"main","repository":{"full_name":"cobordum/cobordum"},"action":"opened"}'
cobordum factory trigger examples/open-factory \
  --provider github --event pull_request_opened --payload "$payload" \
  --webhook github-pr --webhook-secret-env GITHUB_PR_WEBHOOK_SECRET \
  --signature "$GITHUB_PR_SIGNATURE" --ephemeral --json
```

## Directory layout and imports

The root manifest must be named `factory.yaml` and specify `schemaVersion: "0.2.0"`. The [reference directory](../examples/open-factory/) contains these inputs.

| Path | Purpose |
|---|---|
| `workers/<name>/worker.md` | Worker configuration and instructions. Exactly one worker has the `foreman` role. |
| `stages/*.md` | Prompt files referenced by the blueprint. A prompt may use any valid relative file path or inline text. |
| `skills/<name>/SKILL.md`, `workers/<name>/skills/<skill>/SKILL.md` | Factory-wide and worker-specific instructions. A worker skill replaces a factory skill of the same name, and a local factory skill replaces an imported one. Two skills with the same name in one of these scopes, or from two imports, are rejected. |
| `runners/linux-ci.yaml` | Runner declaration. |
| `hooks/factory-policy/hooks.json` | The factory's declarative hook rules. |
| `webhooks/github-pr.yaml` | Signature mode, secret name and delivery ID header. |
| `automations/<name>/automation.md` | Trigger filters, schedule declarations and instructions. |
| `scorers/<slug>/scorer.md` | Target, labels, threshold, sampling rate and grading rubric. |
| `benchmarks/<slug>/suite.yaml`, `benchmarks/<slug>/tasks/<task>.yaml` | Configurations, ordered task list and matching task files. |

To use a [shared package](../examples/open-factory-shared/), declare it under `imports/<alias>.yaml` or `.yml`. The `--import` option supplies the local directory for that alias. Supplying an undeclared directory has no effect on the compiled factory. This example validates a temporary copy that selects the `security-baseline` bundle and inherits its settings.

```sh
demo=$(mktemp -d)
cp -R examples/open-factory/. "$demo"/
mkdir -p "$demo/imports"
cat > "$demo/imports/shared.yaml" <<'YAML'
source: cobordum/open-factory-shared
bundles: [security-baseline]
YAML
printf '\nextends: shared/strict-security\n' >> "$demo/factory.yaml"
cobordum factory validate "$demo" --import shared=examples/open-factory-shared --json
```

Local factory fields override inherited settings. A shared package can name its own components without knowing its alias. A bare runner or worker name inside shared settings, blueprints, workers, automations and scorers resolves to a local component when one exists, then to the one in that source, which the import must select. It stays available when a local component extends it, except to a shared blueprint: there, use `staffing` to name the local worker. Shared references use `alias/name` in the manifest and `@alias/name` in the compiled component maps.

The CLI validates the local tree, keeps the manifests, components, referenced prompts, policy files and selected import inputs, and checks that the reduced bundle compiles identically before sending it. Incidental files such as an unreferenced `.env` stay local. **Review explicit references before uploading a factory.** A prompt or policy can intentionally include a file outside the conventional directories. HTTP clients constructing bundles themselves should send only necessary inputs.

The loader rejects symlinks. Limits apply before filtering and include 512 files per bundle, 2 MiB per file, 32 imports, 2,048 files and 16 MiB across the tree. Each YAML document is limited to 50,000 nodes and 64 levels of nesting, and its aliases may add up to 1 MiB of text. Duplicate mapping keys are rejected. Every compiled worker, stage, runner, automation and scorer carries its own copy of the skills, prompts and defaults it inherits. These components together may take up to 64 MiB when serialized, so a large skill or prompt shared by many of them can exceed the limit even in a small tree. The HTTP server accepts up to 48 MiB for the entire encoded JSON request, including escapes. File and tree limits apply to the decoded UTF-8 bytes.

## Execution and human gates

Choose at most one of `--stage`, `--worker` and `--automation`. With no override, execution starts at the blueprint root or at the foreman if no blueprint exists. A stage entry starts in its containing scope. The service validates the entry point, transition limit and worker models before provisioning. Each run creates profiles for its affected workers. Identical factory skills reuse the same versioned project skill. Normal runs share the factory workspace. Generated profiles and benchmark workspaces persist in the project database unless execution is ephemeral.

Ordinary lowercase kebab-case names that fit use `factory-<name>-workspace`. Other names use `ofs-workspace-<digest>` derived from the exact factory name. A legacy store is reused when its generated description still matches that factory. If a collision or edited description prevents a match, check the worker's memory attachment before relying on old files. Existing stores are never renamed or copied. A workspace already shared by older versions may contain data from several factories.

A stage with the same worker as its enclosing scope runs inline. Another worker runs as a child agent. Sandbox isolation can increase across this boundary. The compiler checks that an exit path exists in each scope. A run can still loop, so the transition budget defaults to 32 and is capped at 128. Zero is invalid. A worker can end with `VERDICT: <word>`. The word may also stand alone on the line below a heading such as `Final Verdict:`. A heading without a clear word leaves the choice to the scope worker. The verdict selects a transition when every condition that mentions the word leads to the same stage. If no condition mentions it, the scope worker chooses among all of them as a router. Ambiguous transitions, including a verdict that matches conditions with different targets such as `approved` and `not approved`, call the scope worker as a router. An explicit `NEXT_STAGE:` directive uses the complete target name, including spaces, with exact spelling preferred. The last directive wins. An ambiguous case-insensitive choice or malformed router decision stops execution. Generated agent display names fall back to a profile-based label if needed. The report retains the original stage key. A cancelled, refused, filtered or empty worker response cannot advance a stage. A pending tool approval pauses execution.

The first worker that actually runs a stage receives the full task. Skipped stages supply no worker output. Later workers receive up to 2,000 characters of the task on their first turn. Existing workers keep their conversation. Each subsequent stage prompt includes up to four earlier outputs. If the output associated with the latest gate decision has fallen out of that window, it replaces the oldest slot. The decision and its output share the same record number, including after a revision or a restart.

The task excerpt, recorded answers and earlier outputs together use at most 32,000 Unicode scalar values. Oversized answers are omitted with a notice so a cut-off answer cannot change meaning. The full decision remains available to the routing logic. These limits apply to the context added to worker prompts. They do not limit the stage instructions, the model's conversation history, routing calls or grading inputs.

Human gates are evaluated in declaration order. A gate or transition can compare one recorded decision, for example `approval == 'accept'` or `plan:approval != "reject"`. Quote a label that contains spaces. On a stage with repeated names, use `stage:gate` to reference another stage's choice. A missing decision satisfies neither equality nor inequality. The compiler rejects unknown gate names, unknown choices on a multiple-choice gate, compound conditions, and incomplete comparisons. Resume applies the same checks to a saved graph before claiming it.

Unrecognized prose on a human gate requires an answer. A missing or blank answer pauses the run with `status: "paused_on_gate"` and `pending_gate` metadata. When a hook denies a repeated visit, approval of the previous output expires under both the stage-specific and bare gate names. The original launch answer stays spent. Resume rejects a saved decision attached to a denied visit before claiming the run.

Supply `--gate-answer stage:gate=value` for one stage or `--gate-answer gate=value` for the first matching gate that opens without a stage-specific answer. The colon separates the two names and cannot appear in either. Each supplied key can answer one gate per run, including across nested scopes and pauses. A skipped gate leaves its answer available. A repeated visit to an answered gate, such as a revised plan, needs a fresh decision. For pipe-separated choices, the runtime accepts only a declared answer, matches it case-insensitively and uses the declared label in later prompts. A single descriptive output also accepts a nonempty free-text response.

Two stages can use the same gate name with different choices. The runtime ignores keys that have no matching reachable gate, including bare keys shadowed everywhere by stage-specific answers. Otherwise, a nonblank bare answer must fit at least one matching reachable gate without a stage-specific answer. If the first such gate to open cannot accept it, the run pauses for a fresh decision there. The bare answer cannot approve a later stage. Use stage-specific keys to target a particular stage.

## Resuming a human gate

Keep the returned `run_id` and `pending_gate.interaction_id`. Use the same database and envelope key configuration, or the same remote server, organization and project. A paused run survives a process restart and removal of the source directory. Local `--ephemeral` mode discards all checkpoints when the process exits.

If the initial response was lost, find the run without starting another one.

```sh
cobordum factory list --status paused_on_gate --json
cobordum factory status "$run" --json
```

Set `run` to the matching ID from `data` before the second command. Omit `--status` to include all runs, or filter by `running`, `failed`, `paused_on_gate`, `paused_on_tool_approval` or `completed`. Each entry has the ID, phase, creation and update timestamps and an optional display name. Check the report before answering, especially when several runs share a name.

The local list reads the existing CLI workspace. Remote mode uses the selected project. The default page contains up to 20 runs. Set `--limit` to 1 through 100. Pass a non-null `next_cursor` back as `--cursor` with the same project and status filter. The list sorts by creation time and run ID, newest first. Each page reflects the current status. Restart the list to see newly created runs or changes to previously visited rows.

A pause saves the output, original compiled factory, scope stack, worker agent IDs, consumed answers, remaining decisions, scoring settings, and transition and token counts. The continuation is encrypted using the configured envelope provider. The report remains readable to authorized callers. The next process checks that the saved worker conversations still match, then commits the resolution, the exclusive claim and its audit entry in one database transaction. If the audit write fails, the original checkpoint stays available for retry. Only the successful claimant executes the next step. Repeating `factory run` creates a separate execution.

- For a signed-in user, the claim also records the project actor who answered. If the claim fails, the transaction rolls back any newly created actor along with the decision. An organization key acting alone has no user actor.
- An answer is valid for one visit. A loop back to the same stage, even after `revise`, creates a new interaction ID. Review the latest prompt before sending another decision.
- After the server accepts a run, resume, benchmark or trigger, disconnecting the HTTP client does not cancel it. A graceful API shutdown allows up to 20 seconds to finish in-flight requests. Process termination can still interrupt work.
- If a response was lost, read `factory status`. Retrying the same interaction and answer returns the latest saved report once available. A concurrent claimant, a different answer to a closed gate or an incompatible worker state returns a conflict. An invalid choice leaves the gate open.
- A stricter sandbox mode on the process executing the resume carries forward across gates, even when no worker runs between them. In remote mode the server executes the resume. Each reused worker keeps the stronger mode when it receives its next factory prompt.
- A worker with a live lease or pending input can block a claim. This leaves the gate open. Avoid sending separate messages to paused workers. An intervening turn changes the conversation and invalidates the checkpoint. Each subsequent worker prompt needs a lease and the expected conversation. A rejected prompt cannot be picked up later by a background worker.
- While the claim is active, status shows `running`, its revision and the last durable update. A process killed after dispatch may have produced external effects. If the claimant is lost, the run stays claimed indefinitely. Reconcile any effects with provider records outside Cobordum. There is no supported unlock or replay command. An execution error records `failed` with an error code if that write commits. A failed final write can leave the status at `running`. Neither state accepts another answer.
- Archiving an agent with an open blueprint gate, directly or through an ancestor, cancels the interaction and marks the run failed in the same commit. A claim that already won cannot be reassigned by archiving the agent.
- Each benchmark task has a `run_id`. A paused task includes either `pending_gate` or `paused_tool_interaction` and contributes zero to the aggregate. Use `factory status` with that task’s ID and the same database or remote project. Resuming a task leaves the original aggregate unchanged.

For remote HTTP, set `factory` to the project endpoint. Listing, inspecting and resuming require `ProjectManage` and `AgentOperate`. Use the answer appropriate for the inspected gate.

```sh
factory="$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/open-factory"
curl -fsS -H "Authorization: Bearer $COBORDUM_TOKEN" "$factory/runs?status=paused_on_gate" | jq .data
curl -fsS -H "Authorization: Bearer $COBORDUM_TOKEN" "$factory/runs/$run" | jq .report
curl -fsS -H "Authorization: Bearer $COBORDUM_TOKEN" -H 'Content-Type: application/json' \
  --data "$(jq -nc --arg gate "$gate" '{interaction_id:$gate,answer:"approved"}')" \
  "$factory/runs/$run/resume" | jq .report
```

### Keeping the provider destination stable

The run and its workers remember the provider name and a digest of its catalog identity, base URL, effective request path, API format and variant. An implicit local Ollama endpoint has a separate identity. Credentials, headers and timeouts stay live. Each dispatch checks current model eligibility, project grants, limits and budgets.

For a new local provider, the CLI uses `--provider-url`, then `OLLAMA_BASE_URL`, then `http://127.0.0.1:11434`. A saved provider keeps its registered URL when `OLLAMA_BASE_URL` changes. A later local command with `--provider-url` can change the shared provider. If that happens, the next gate or worker answer is blocked before it is accepted. Restore the original provider registration and endpoint, then retry the pending decision. Use distinct provider names or separate databases for simultaneous local destinations. An existing report remains readable after a provider change.

The runtime checks the destination again for each worker, router, scorer and benchmark judge. If the destination changes **after** a claim, further calls to the new destination are blocked. A failure during claimed execution cannot be retried automatically. Check the saved status and worker history before reconciling any effects.

## Resuming a worker after a tool pause

When a run returns `paused_on_tool_approval`, keep its `run_id`, the last stage’s `agent_id` and the **original** `paused_tool_interaction`. Use the original persistent database or remote project. A worker response continues the agent turn. The separate `factory resume` command then advances the blueprint.

The original worker prompt and its follow-up responses share a limit of eight model steps. The last step is reserved for an answer. If the provider still requests tools on that step, the runtime records the usage and reports an incomplete turn without running those tools or opening a new approval.

### Local worker controls

For a run started by the embedded CLI, reuse the database URL, provider setup and encryption keys from the original run. If you configured `COBORDUM_SECRET_ENCRYPTION_KEYS`, keep the original key in the ring and set `COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID`. Leave `COBORDUM_URL` unset. You can inspect and answer the worker without starting a server or reloading the factory directory.

```sh
cobordum factory worker "$run" --json > worker.json
jq '{state, controls, input_id, after_tool}' worker.json
control=$(jq -er '.after_tool' worker.json)
```

Review the current controls. Use the matching command below for **one** control, substituting its ID. Questions use zero-based option indices in question order. Decide permissions explicitly. Supply a custom result only when the call is ready and you know its outcome.

```sh
cobordum factory worker "$run" --question "$question_id" \
  --resolution '{"answers":[{"option_indices":[0]}]}' --json

cobordum factory worker "$run" --permission "$permission_id" --decision allow --json
# Use --decision deny to decline the request.

cobordum factory worker "$run" --tool-call "$tool_call_id" \
  --result '{"outcome":"succeeded","content_blocks":[{"type":"text","text":"Ticket closed"}]}' --json
```

Use `--resolution -` or `--result -` to read JSON from standard input. Each command returns the new worker state. A permission can reveal a ready custom call, and a response can produce more questions. Check the returned controls each time.

A custom call with a deadline includes `timeout_at`. After the deadline, inspection shows `expired_custom_tool` and omits the input. Leave the external work alone. In local mode, run `cobordum factory worker "$run" --expire-tool "$tool_call_id" --json` to record the timeout and let the worker continue after the batch finishes. Inspection itself is read-only. Only a call whose deadline has passed can expire.

The worker continues the model turn after the last control in a batch receives its result. If you explicitly want to permit local host commands during that action, pass `--allow-local-exec` again. The CLI does not save that flag in the checkpoint.

- `pending` lists the remaining controls for this turn.
- `queued` identifies an accepted response that has yet to run, for example after contention for the worker. Inspect it again and run `cobordum factory worker "$run" --continue-response "$input_id"` with the reported ID if still queued. A consumed response cannot run twice.
- `finished` allows `cobordum factory resume "$run" --after-tool "$control" --json`. Keep using the original `after_tool` even after further questions.

If the provider ends the response without any text, the worker and resume commands both report an incomplete response. The factory stays paused. Repeating the command cannot rerun the model or advance the stage.

### Remote worker controls

Use the agent API and a running worker on the installation where the factory started. With the original remote CLI settings and the paused run ID in `run`, capture the worker and control IDs before answering.

```sh
paused=$(cobordum factory status "$run" --json)
agent=$(printf '%s\n' "$paused" | jq -er '.stages[-1].agent_id')
control=$(printf '%s\n' "$paused" | jq -er '.paused_tool_interaction')
printf 'Worker %s, original control %s\n' "$agent" "$control"
```

1. For an `int_…` question or permission, inspect the agent’s open interactions and send the selected answers to `POST …/agents/{agentID}/interactions/{interactionID}/resolve`. For a ready custom `tcl_…` call, submit its actual result to `POST …/agents/{agentID}/tool-calls/{toolCallID}/result`.
2. Let the same agent finish. Handle any further questions or tool results on that agent. Avoid sending a new prompt or editing its configuration. The runtime records the response turns and their usage, including any follow-up pause.
3. When the agent is idle, continue the factory with the original ID. Choose either the CLI or the equivalent remote request.

```sh
cobordum factory resume "$run" --after-tool "$control" --json
```

```sh
factory="$COBORDUM_URL/api/v1/orgs/$COBORDUM_ORG/projects/$COBORDUM_PROJECT/open-factory"
curl -fsS -H "Authorization: Bearer $COBORDUM_TOKEN" -H 'Content-Type: application/json' \
  --data "$(jq -nc --arg id "$control" '{after_tool:$id}')" \
  "$factory/runs/$run/resume" | jq .report
```

The claim checks the completed control, the uninterrupted chain of response turns and the worker state. A busy agent, a missing response, a changed conversation or an unrelated ID blocks the claim. A successful claim folds the response into the existing stage once and continues with any pending gates and transitions. A matching retry can read the latest saved report. Archiving the paused worker or its ancestor fails the outstanding run.

A local worker can opt into a question, a tool requiring approval, or a custom call in its `worker.md` front matter. The following example declares all three.

```yaml
---
workerRole: foreman
x-cobordum:
  tools:
    ask_question: {}
    get_current_time: {permission: {mode: always_ask}}
    ticket:
      type: custom
      description: Look up a ticket
      input_schema: {type: object, properties: {number: {type: integer}}}
---
```

This extension also permits the four workspace storage tools and `skill` when skills are provisioned. Imported workers cannot declare tools. Custom tool names cannot shadow built-ins. Host execution, network capabilities, deferred tools and code mode are unavailable through the extension.

## Hooks, scoring and benchmarks

- The compiler captures resolved repository policy files in the factory's `effective_hash`. The runtime evaluates worker hooks followed by factory hooks against worker prompts and any `hook_context_commands`. Workers cannot remove factory hooks. Declarative deny rules take precedence. A pattern that is not a valid regular expression, or is too large to compile, counts as an execution error of its hook. The remaining rules of that hook still apply. An unanswered ask with `onAsk: deny` skips the blocked worker and records `hook_denied` with zero tokens. A denied stage can exit or follow a safe unconditional edge. An explicit denial, `onAsk: fail_run`, or a strict load or execution error stops the run.
- A trigger matches enabled automations by provider, event and all payload filter fields. When `webhook_name` is supplied, the configured verifier checks the credentials. Signature mode binds the raw body to the parsed payload. Triggered runs start with untrusted input. Matched automations run one after another, and a failure does not stop the rest. The report lists completed and paused runs under `runs`, and the name, `error_code` and message of each automation that ended without a report under `failures`. The request returns an error only if none of the matches produced a report. Sending the same event again repeats the runs that succeeded, so retry a single failed automation with `factory run --automation`. The CLI prints the report and exits with a non-zero status if any automation failed.
- Scorers use their own model or `scorerDefaults.model`. A stage scorer sees the executed leaves of the selected stages and nested scopes, with each record included once. `samplingRate` is a percentage from 0 to 100. Only an exact declared label or a JSON object with a declared `label` is accepted. A rationale cannot supply the label.
- A benchmark requires at least one task and a one-to-one match between the ordered task list and task files. Each task under each configuration has its own workspace. Unattended benchmarks use the first declared gate output unless a caller provides an answer. A bare key suppresses generated defaults for all matching gates, even though its value is consumed once. With repeated gate names, use stage-specific keys to avoid a later pause.
- The suite pins the provider destination before the first task. A change to that destination stops the comparison. Credential rotation and live grants still apply.
- If a task exhausts its transition limit, the benchmark first saves a failed run. Its task result has `run_status: failed`, `error_code: contract_violation`, zero credit, no verdicts and the actual stage and router usage. The task counts toward the denominator and the suite proceeds. Other execution or storage errors stop the suite. A direct run or resume still returns an error on exhaustion. Resuming a paused task does not recompute the aggregate benchmark.
- Incomplete, paused or hook-denied tasks cannot pass. A configured correctness judge must return a JSON object with a boolean `passed` and a numeric `score` in `[0, 1]`. An unavailable judge or malformed verdict returns an error. Without a judge, only whole-task scorer verdicts can establish success. Missing evidence yields a failed task with score zero.
- Worker, router, scorer and judge calls use the agent runtime's model grants, budget checks and usage accounting. A completed provider call incurs the usage it reports even if its answer or classification is invalid.

## Runtime limits

The OFS service runs model-backed workers. A harness must resolve to a model for execution. The runtime can use its model and reasoning setting. The service does not launch a separate harness executable, provision runner machines, check out required repositories or benchmark commits, or apply OFS network policies, MCP servers and secrets to worker agents. Repository requirements appear in prompts. Benchmark commit references are validated as metadata. Scores describe model output and do not establish that tests ran on a checkout.

The hook evaluator supports declarative `cobordum` and `cursor` rule shapes. It checks prompts before dispatch. It does not subscribe to tool events, execute shell commands or load absolute runner paths. A command-only strict rule fails closed. Schedule declarations are validated but need an external scheduler to deliver events. Matching a `schedule/cron_fired` event uses its payload filters and does not select by schedule name automatically.

## CLI and HTTP reference

Use `cobordum factory <command> --help` for the full list of flags. Run, benchmark and trigger all accept `--json`, repeatable `--import alias=directory`, repeatable `--gate-answer key=value` and `--max-transitions N`. To pause an unattended benchmark instead of accepting its first gate option, pass `--gate-answer 'spec:plan_approval='`. Run and trigger accept `--run-scorers`. Benchmarks automatically run matching scorers.

- Local execution reuses the [saved provider](#keeping-the-provider-destination-stable). Choose a provider with `--provider-url`, `--api-format` and `--api-key-env`. Local flags also include `--ephemeral` and `--allow-local-exec`.
- Remote execution requires `--url`, `--token`, `--org` and `--project`. The server supplies provider credentials and webhook secrets. Keep local-only flags out of remote requests.
- Both `cobordum validate <DIR>` and `cobordum factory validate <DIR>` validate offline. Use the latter with `--import`.

The four bundle operations accept POST under `/api/v1/orgs/{orgID}/projects/{projectID}/open-factory/`. The server compiles a JSON `bundle` containing a `files` map of relative paths to UTF-8 content and optional `imported_sources` keyed by alias. It checks project permissions before compiling. Execution responses contain a `report`.

| Path | Required project actions | Request fields in addition to `bundle` |
|---|---|---|
| `validate` | `ProjectRead` | None |
| `run` | `AgentOperate`, `ProjectManage` | Optional `message`, `stage`, `automation`, `worker`, `gate_answers`, `run_scorers`, `max_transitions`, `provider_config`, `sandbox_mode`, `hook_context_commands` |
| `benchmark` | `AgentOperate`, `ProjectManage` | Required `suite`. Optional `provider_config`, `sandbox_mode`, `max_transitions`, `gate_answers` |
| `trigger` | `AgentOperate`, `ProjectManage` | Required `provider`, `event`. Optional `payload`, `webhook_name`, `auth_token`, `signature_header`, `raw_body`, `provider_config`, `sandbox_mode`, `run_scorers`, `max_transitions`, `gate_answers` |

`GET runs/{runID}` reads the saved state. `POST runs/{runID}/resume` claims and continues a paused run. Both requests omit the bundle. See [Resuming a human gate](#resuming-a-human-gate).

## Verification

[The Open Factory SMT model](../formal/proof_09_open_factory.smt2) checks selected invariants under explicit assumptions. Additional models check [monotone revisions and exclusive claims](../review/formal/contracts.smt2) and [answer identity, nested continuation, scoring spans and worker admission](../review/formal/checkpoint.smt2). The [stack model](../review/formal/resume_stack.smt2) proves that a pause and successful restoration preserve the visit order and execution counts under its stated assumptions. The Rust tests exercise the compiler, service, CLI and HTTP behavior, including [billing, denied routes, grading and gate precedence](../crates/cobordum-cli/tests/integration_open_factory/contracts.rs) and [concurrent worker activity](../crates/cobordum-cli/tests/integration_swarm_and_inter_agent/owned_turn.rs).

```sh
cargo test --locked -p cobordum-domain -p cobordum-app -p cobordum-adapters open_factory
cargo test --locked -p cobordum-cli --test integration_open_factory
```

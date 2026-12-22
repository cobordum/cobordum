# Security & Dual-Sandbox Design

This document details Cobordum's defense-in-depth security architecture: the Dual-Sandbox Contract Broker, NIST post-quantum hybrid cryptography, envelope secret encryption, RBAC action implication DAG, tool permission lattice, guardrail engine, dial-time DNS-pinning SSRF defense, and SHA3-256 tamper-evident audit ledger.

Related documentation:
- [Documentation Index](../README.md) · [Project Overview](../../README.md)
- [Getting Started](../getting-started.md) · [Multiple Installations, Tenants & Machines](../multi-installation.md) · [Building Software Factories](../software-factories.md)
- [System Architecture](./architecture.md) · [Formal Verification & CI/CD Evidence](./formal-verification-and-evidence.md)

---

## 1. Dual-Sandbox Contract Broker (`SandboxIsolationMode::DualSandbox`)

When `SandboxIsolationMode::DualSandbox` is active (via `--sandbox-mode dual`, `COBORDUM_SANDBOX_MODE=dual`, swarm manifest `sandbox_mode: dual_sandbox`, or dedicated K8s pods `cobordum llm-worker` + `cobordum exec-worker`), Cobordum splits reasoning and side-effect execution into cryptographically separated zones. Sandbox mode is **upgrade-only** across CLI, manifest, and agent layers: if any layer specifies `DualSandbox`, no lower layer can downgrade it to `Direct` (proved in `formal/proof_08_swarm_multiagent.smt2`, Theorem `8l`).

### Strict Zone Separation & Split Secrets

| Property | Zone A: `cobordum llm-worker` (`RuntimeRole::LlmSandbox`) | Zone B: `cobordum exec-worker` (`RuntimeRole::ExecSandbox`) |
|---|---|---|
| **Allowed Egress / Role** | LLM provider APIs + control-plane DB (`remote_exec_zone_b = true`). Never executes tools or shells locally. | Executes granted tools/MCP/machines (`remote_exec_zone_b = false`). Zero LLM provider access (`ZoneBDeniedModelProvider`). |
| **Secret Crypto Wiring** | `ZoneALlmOnlySecretCrypto` loading **only** `COBORDUM_LLM_PROVIDER_KEYS_JSON` and/or `COBORDUM_LLM_SECRET_ENCRYPTION_KEYS` (+ `COBORDUM_LLM_SECRET_ENCRYPTION_ACTIVE_KEY_ID`) strictly scoped to `SecretKind::Generic` decrypts (all encrypt/rewrap/seal/non-Generic decrypt calls return `Forbidden`; falls back to `ZoneADeniedSecretCrypto` if neither is set). | Full `Aes256GcmEnvelopeCrypto` loaded from `COBORDUM_SECRET_ENCRYPTION_KEYS` + `COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID` (resolves `exec_only` secrets: OAuth, GitHub/Slack/AWS creds, MCP tokens). |
| **Machine / Shell / Skill Keys** | `ZoneADeniedMachineProvider`, `allow_local_host_exec = false`, `docker_pools_enabled = false`, empty `skill_signing_key`. | `UnifiedMachinePoolProvider`, `TokioLocalExecAdapter`, `COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY`. |
| **K8s Secret Mount (`deploy/k8s/dual-sandbox/`)** | Mounts only `cobordum-llm-secrets` (`cobordum.io/zone: llm-sandbox`). | Mounts only `cobordum-exec-secrets` (`cobordum.io/zone: exec-sandbox`). |

### Contract, Intent, PQC Grant & Redacted Receipt Flow

```mermaid
sequenceDiagram
    autonumber
    participant ZA as Zone A (cobordum llm-worker)
    participant CB as ContractBrokerService
    participant DB as UnifiedSqlStore (resources)
    participant ZB as Zone B (cobordum exec-worker)
    participant AUD as AuditService (SHA3-256 Ledger)

    ZA->>ZA: Model emits tool call -> construct ExecutionIntent + canonical_hash()
    ZA->>CB: evaluate_and_mint_grant(SandboxContract, ExecutionIntent, perm, approved, counters)
    CB->>CB: 1. evaluate_tool_execution_guardrails()<br/>2. evaluate_contract() (tools, capabilities, machines, memory, perm lattice, taint)
    alt Denied or Guardrail Blocked
        CB->>AUD: Record contract_broker.denied / guardrail_blocked
        CB-->>ZA: BrokerDecision::Denied
    else AlwaysAsk or Untrusted Privileged Escalation without approval
        CB->>AUD: Record contract_broker.require_approval
        CB-->>ZA: BrokerDecision::RequireHumanApproval (pauses for human)
    else Allowed
        CB->>CB: Mint ExecutionGrant (TTL clamped 5..=3600s, default 120s)<br/>Sign with HybridPqcSigner (Ed25519+ML-DSA-65)
        CB->>AUD: Record contract_broker.grant_minted
        CB-->>ZA: BrokerDecision::Granted(ExecutionGrant)
        ZA->>DB: Persist KIND_EXEC_GRANT ('execution_grant', state='pending')<br/>+ publish WorkerControlSignal::WakeAgent
        ZB->>DB: Lock pending grant and originating tool, require live matching call<br/>and no prior receipt, then claim grant as running
        ZB->>ZB: verify_grant_in_exec_sandbox(): expiry, contract.digest(),<br/>intent.canonical_hash(), tool/capability, Ed25519+ML-DSA-65 sig
        ZB->>DB: Reload immutable contract.config_id (never mutable current_config_id)<br/>Re-populate local exec_only_secret_redactions
        ZB->>ZB: Execute tool -> redact_exec_secrets() + redact_json_secrets()<br/>Replace with [REDACTED_EXEC_SECRET] & bound to max_result_bytes
        ZB->>ZB: Sign ExecutionResultReceipt (Ed25519+ML-DSA-65)
        ZB->>DB: In one transaction insert execution_receipt (receipt + observed_taint)<br/>and complete the claimed execution_grant
        ZA->>DB: Require a completed grant and read its execution_receipt
        ZA->>CB: verify_receipt(grant, receipt) (IDs + Ed25519+ML-DSA-65 sig)
        ZA->>ZA: Join observed_taint monotonically into turn taint & feed redacted result to LLM
    end
```

Key cryptographic and concurrency invariants (`crates/cobordum-domain/src/sandbox_contract.rs`, `crates/cobordum-app/src/contract_broker.rs`, `crates/cobordum-app/src/agent_runtime_service.rs`):

- **Contract & Intent Digests**:
  - `SandboxContract::digest()` computes `sha3-256:<hex>` over `"cobordum-sandbox-contract-v1:" || canonical_json` binding `contract_id`, tenant/agent/config IDs, `allowed_tools` (including `mcp__<server>__*` wildcards), `allowed_capabilities`, `allowed_machines`, read/write memory stores, `max_result_bytes`, `grant_ttl_seconds`, and `require_human_approval_on_tainted_escalation`.
  - `ExecutionIntent::canonical_hash()` computes `sha3-256:<hex>` over `"cobordum-exec-intent-v1:" || canonical_json` binding intent/tool_call/agent/turn IDs, `tool_name`, `capability`, `arguments`, target machine/memory store, `taint`, and `idempotency_key`.
- **Grant Bounds & TTL**: `ExecutionGrant` binds `contract_id`, `contract_digest`, `intent_id`, `intent_hash`, `tool_call_id`, `tool_name`, `capability`, `human_approved`, `issued_at`, `expires_at` (TTL clamped `5..=3600` seconds; default `120` seconds), and `signer_key_id`, signed over `"cobordum-exec-grant-v1:" || canonical_json`.
- **Grant claims and timeouts.** [The handoff implementation](../../crates/cobordum-app/src/agent_runtime_service/execution_grants.rs) inserts a new grant only if its ID is unused. Zone B locks the pending grant and checks that the original tool call is still running with the same scope and arguments. A canceled or mismatched call, an existing receipt or a failed verification prevents execution. Cancellation or a 60-second timeout in Zone A can recall a pending grant. Once Zone B has claimed it, the external effect may already be in progress. From the claim, Zone A waits 60 seconds for the receipt. `web_fetch` and `watch_process` get their own `timeout_seconds` plus 30 seconds instead. If the Zone B worker dies after claiming, the turn waits for that whole period unless it is canceled.
- **Receipt publication.** Zone B inserts the receipt and changes the exact claimed grant from `running` to `completed` in one SQL transaction. Zone A accepts a receipt only for a completed grant. A crash between an external effect and this transaction can leave a running grant with an unknown outcome. Workers never automatically claim it again. The [state transition model](../../review/formal/execution_grants.smt2) checks single claims and atomic publication assuming the database operations are atomic. It makes no guarantee about external tool delivery.
- **Retention.** Fourteen days after a grant finished, maintenance deletes it together with its receipt if the tool call is completed or gone. A finished call can never be claimed again. A `running` grant with an unknown outcome is never deleted.
- **Recursive Secret Redaction**: Before sealing `ExecutionResultReceipt` (signed over `"cobordum-exec-receipt-v1:" || canonical_json`), Zone B re-collects `exec_only_secret_redactions` locally from its KEK ring and replaces every occurrence (length `>= 4`) with `[REDACTED_EXEC_SECRET]` across both `output_text` (`redact_exec_secrets`) and recursively across every string leaf in `structured_data` (`redact_json_secrets`), then UTF-8-safely truncates to `contract.max_result_bytes`.
- **Monotonic Taint Lattice & Escalation Gating**:
  - `TaintLevel` forms a 3-point join-semilattice: `Trusted < Internal < Untrusted` with pure `join_taint(a, b)` where `Untrusted` is strictly absorbing (never downgraded across tool results, `spawn_agent`, or `send_agent_message`).
  - An artifact stores the taint of its producer and its content. Files uploaded for a daemon process are always `Untrusted`. `storage_read`, `storage_list` and matching `storage_search` results pass the taint to the reading agent. Artifacts written before this was recorded count as `Untrusted`. A tainted agent needs human approval to write shared memory, so memory files stay `Trusted`.
  - When `contract.require_human_approval_on_tainted_escalation` is `true`, any intent with `taint == TaintLevel::Untrusted` requesting a `Capability::is_privileged_side_effect()` capability (`ShellExec`, `ProcessControl`, `FileTransfer`, `MemoryWrite`, `McpCall`, `CustomToolCall`, `MachineLifecycle`, `IntegrationWrite`) is halted with `ContractVerdict::RequireHumanApproval` unless `human_approved == true`.

---

## 2. NIST Post-Quantum & Classical Hybrid Cryptography

All cryptographic adapters reside in `crates/cobordum-adapters/src/crypto_pqc.rs` with zero `unsafe` code and automatic `Zeroizing<...>` scrubbing of key material.

### Hybrid Signatures: `Ed25519+ML-DSA-65` (`HybridPqcSigner`)

- **Algorithms**: Classical `Ed25519` (`ed25519-dalek` v3, **strict verification** via `VerifyingKey::verify_strict`) combined with NIST **FIPS 204 ML-DSA-65** (`fips204` v0.5, domain separation context `b"cobordum-hybrid-ed25519-mldsa65-v1"`). Both signatures must verify for any operation to succeed.
- **Deterministic Multi-Replica Derivation**: `HybridPqcSigner::from_seed(key_id, &[u8; 32])` derives independent 32-byte seeds via `HKDF-SHA3-256` with salt `b"cobordum-pqc-signer-v1"` and info labels `b"ed25519"` and `b"ml-dsa-65"` (`ml_dsa_65::KG::keygen_from_seed`), allowing all stateless Kubernetes replicas to share a single `COBORDUM_PQC_SIGNING_SEED_B64` secret.
- **Read-Only Static Verification**: `verify_with_public_key` and `verify_with_public_key_bundle_b64` verify signatures directly from the public bundle served at `GET /api/v1/pqc/public-keys` without holding private signing material (used by `cobordum audit-verify --pqc-public-key-file` and `cobordum-daemon`'s `BrokerPqcVerifier`).
- **Usage**: Dual-Sandbox `ExecutionGrant`, `ExecutionResultReceipt`, `AuditCheckpoint`, and daemon `ProcessOffer` grant verification.

### Hybrid KEM: `X25519+ML-KEM-768` (`HybridPqcKem`)

- **Algorithms**: Classical `X25519` (`x25519-dalek` v3) combined with NIST **FIPS 203 ML-KEM-768** (`fips203` v0.5).
- **Contributory Check**: Rejects low-order / non-contributory X25519 public keys on both `seal_for_peer` and `open_sealed` (`x_shared.was_contributory()`).
- **Transcript-Bound Key Combiner**: `derive_wrap_key` feeds `x_shared || pq_shared` into `HKDF-SHA3-256` (salt `b"cobordum-hybrid-kem-v1"`) with multi-part transcript info `[b"aes-256-gcm-wrap-key", eph_pk, peer_x_pk, pq_ct]` (NIST SP 800-227 / X-Wing style binding) to derive a 256-bit `AES-256-GCM` wrap key encrypting the payload under AAD `b"cobordum-hybrid-kem-v1"`.
- **Deterministic Seed Support**: `HybridPqcKem::from_seed` derives X25519 and ML-KEM-768 `(d, z)` seeds via `HKDF-SHA3-256` (`b"cobordum-pqc-kem-v1"`).

### Versioned Secret Envelope Encryption (`Aes256GcmEnvelopeCrypto`)

- **Scheme**: `SECRET_ENVELOPE_SCHEME = "aes-256-gcm-hkdf-sha3-256-envelope-v1"` (256-bit AES-GCM keys = 128-bit post-quantum security against Grover's algorithm).
- **Versioned KEK Key Ring**: Loaded from `COBORDUM_SECRET_ENCRYPTION_KEYS` (JSON map `key_id -> base64(32B)`) + `COBORDUM_SECRET_ENCRYPTION_ACTIVE_KEY_ID`. Rejects duplicate key material across distinct `key_id`s using constant-time equality (`subtle::ConstantTimeEq`). Per-key KEK is derived via `HKDF-SHA3-256(salt = "cobordum-kek-v1", ikm = raw_key, info = key_id)`.
- **Pinned Canonical AAD**: Every DEK wrap and payload encryption binds `SecretEnvelopeAad { schema_version, org_id, secret_id, version_id, version_number, kind, payload_keys }`, preventing cross-tenant, cross-secret, or version-swap ciphertext substitution.
- **Wrap Self-Verification & Zero-Reencrypt Rotation**: `wrap_dek` immediately unwraps and constant-time compares the DEK before returning. `rewrap_envelope` rotates an envelope to `active_key_id` by unwrapping and re-wrapping only the 32-byte DEK without decrypting or re-encrypting the secret ciphertext.
- **Stateless Sealed Tokens**: `seal_stateless_token` / `unseal_stateless_token` protect OAuth state and short-lived tokens (max 4,096 bytes) under purpose-bound AAD `"cobordum-sealed-token/v1/<purpose>"`.
- **Exact 5 `SecretKind`s** (`crates/cobordum-domain/src/secret.rs`, max 64 KiB per value, plaintext never returned via HTTP API):
  1. `generic` — requires exactly `{"value": "..."}`
  2. `oauth_token_set` — requires `access_token`; strict allowlist of 10 keys; if any refresh metadata key is present, all 4 (`refresh_token`, `token_endpoint`, `client_id`, `resource`) are required
  3. `slack_app_credentials` — requires `access_token`, `client_id`, `client_secret`, `signing_secret`
  4. `github_app_credentials` — requires `app_id`, `private_key`, `webhook_secret`
  5. `aws_credentials` — requires `access_key_id`, `secret_access_key`; `external_id` requires `role_arn`

### Password Hashing (`Argon2idPasswordHasher`)

- User passwords are hashed with memory-hard **`Argon2id`** (`argon2` crate v0.5, random OS CSPRNG salt via `SaltString::generate(&mut OsRng)`).
- A process runs at most four password checks at once. Only existing accounts use one, so made-up addresses cannot keep others from signing in. Every rejected sign-in takes at least one second, so the response time does not show whether the account exists.

---

## 3. RBAC Action Implication DAG & Multi-Tenant Isolation

Authorization is implemented purely in `crates/cobordum-domain/src/rbac.rs` and formally proved in `formal/proof_03_rbac_tenancy.smt2` and `formal/proof_07_guardrails_learning.smt2` (`7e`).

### Principals, Roles & Isolation Rules

| `PrincipalKind` | Org / Project Role Behavior | Hard Security Invariants |
|---|---|---|
| `User` | Holds `OrgRole` (`Owner`, `Admin`, `Member`) and per-project `ProjectRole` (`Admin`, `Developer`, `Operator`, `Viewer`). | Org `Owner`/`Admin` inherit `ProjectRole::Admin` across org projects; org `Member` has **zero** project access until explicitly granted. Sensitive endpoints require `has_browser_session == true` (blocking PATs and API keys). |
| `OrgApiKey` | Holds org `Admin` or `Member` (never `Owner`). | `validate_api_key_org_role` and `effective_org_role` unconditionally reject `OrgRole::Owner` (`can_org(..., Action::OrgOwn) == false`). |
| `MachineDaemon` | Strictly restricted to `/api/v1/daemon/*` endpoints. | `effective_org_role` and `effective_project_role` **always return `None`** even if membership maps were populated — zero org/project authorization. |

### Transitive Action Implication DAG (`action_implies`)

```mermaid
flowchart LR
    OO["OrgOwn"] --> OM["OrgManage"]
    OM --> OR["OrgRead"]
    OM --> OSM["OrgSecretsManage"]
    OSM --> OSL["OrgSecretsList"]
    OM --> MM["MachineManage"]
    MM --> MR["MachineRead"]

    PAM["ProjectAccessManage"]
    PM["ProjectManage"] --> PR["ProjectRead"]
    PM --> PSM["ProjectSecretsManage"]
    PSM --> PSL["ProjectSecretsList"]
    AO["AgentOperate"] --> AR["AgentRead"]
```

- **Org role bases**: `Owner` → `OrgOwn`; `Admin` → `OrgManage`; `Member` → `OrgRead`.
- **Project role bases**: `Admin` → `{ProjectAccessManage, ProjectManage, AgentOperate}`; `Developer` → `{ProjectManage, AgentOperate}`; `Operator` → `{ProjectRead, AgentOperate}`; `Viewer` → `{ProjectRead, AgentRead}`.
- **Last-Owner Preservation (`validate_membership_change`)**: Only an `Owner` may assign, modify, or remove another `Owner`, and demoting or removing an `Owner` when `current_owner_count <= 1` fails with `Conflict`, inductively guaranteeing `owner_count >= 1`.
- **Anti-Oracle 404 Scoping**: HTTP handlers validate resource ownership through `verify_scope` / `get_scoped_resource` (`crates/cobordum-http/src/routes.rs`). Cross-tenant resource probes return uniform `404 Not Found` (never `403`) so attackers cannot enumerate foreign IDs.

### Authentication, Cookies, CSRF & Bearer Token Wire Format

- **Browser Sessions & CSRF** (`crates/cobordum-http/src/auth_extract.rs`):
  - Prefers `__Host-cobordum_session` (falls back to `cobordum_session` only when `allow_insecure_dev_defaults` is true and `public_url` is non-HTTPS).
  - Every mutating request (`!matches!(method, GET | HEAD | OPTIONS)`) authenticated by session cookie **must** present a valid `X-Cobordum-CSRF` header verified by `authenticate_session`.
- **4 Bearer Token Kinds** (`crates/cobordum-domain/src/bearer_token.rs`):
  - Kinds: `pat` (`PersonalAccessToken`), `org` (`OrgApiKey`), `daemon` (`MachineDaemonToken`), `oauth` (scoped strictly to `/mcp` + `/api/auth/userinfo`).
  - Wire format: `cobordum_<kind>_v1_<43-char-base62>_<6-char-crc32-base62>`.
  - Secrets are generated with rejection sampling (`byte < 248`) to eliminate modulo bias; checksums are verified in constant time (`subtle::ConstantTimeEq`) over `prefix || secret` before database lookup; only the SHA-256 hex digest (`hash_token_sha256`) is stored.
  - Sandbox proxy mode (`Authorization: Bearer provider-injected` + `X-Cobordum-Machine-Token`) is strictly confined to `/api/v1/daemon/*`.

---

## 4. Tool Permission Lattice & Guardrail Engine

### Tool Permission Lattice (`crates/cobordum-domain/src/permission.rs`)

Cobordum enforces a 3-point dominance lattice:

$$\text{AlwaysDeny} > \text{AlwaysAsk} > \text{AlwaysAllow}$$

- `ToolPermission::evaluate_transition(caller)` is **identical** for `ToolCallCaller::Model` and `ToolCallCaller::Program` (`cobordum-daemon call`):
  - `AlwaysAllow` → `ToolCallState::Ready`
  - `AlwaysAsk` → `ToolCallState::AwaitingPermission` (requires human approval interaction option 0)
  - `AlwaysDeny` → `ToolCallState::Completed` (immediately denied; can never reach `Ready` or `Running`, even with `human_approved = true`)
- `tool_search` validates strictly as `AlwaysAllow` with empty JSON object parameters.
- Formally proved across 6 theorems in [`formal/proof_04_permissions.smt2`](./formal-verification-and-evidence.md#proof-4--tool-permission-lattice-formalproof_04_permissionssmt2-6-theorems).

### Guardrail Engine (`crates/cobordum-domain/src/guardrails.rs`)

Evaluates inbound/outbound text (`evaluate_text_guardrails`) and pre-execution tool calls (`evaluate_tool_execution_guardrails`) across **7 categories** (`PromptInjection`, `SecretExfiltration`, `PiiProtection`, `DangerousCommand`, `LoopBreaker`, `DomainPolicy`, `ContentLength`) and **5 actions** (`AuditOnly`, `Redact`, `TaintUntrusted`, `RequireApproval`, `Block` — where `Block` is absorbing and forces `allowed = false`, proved in `formal/proof_07_guardrails_learning.smt2` Theorems `7a`).

| Category | Built-In Rule IDs | Default `GuardrailPolicy` Behavior |
|---|---|---|
| `PromptInjection` | `injection.ignore_previous`, `injection.system_override`, `injection.exfiltrate_secret` | `TaintUntrusted` (escalates taint so subsequent privileged tool calls require approval in Dual-Sandbox) |
| `SecretExfiltration` | `secret.private_key_pem`, `secret.cobordum_bearer`, `secret.aws_access_key`, `secret.github_pat`, `secret.openai_key`, `secret.anthropic_key` | `Redact` → `[REDACTED_SECRET]` (matched secret is never placed in `matched_excerpt`) |
| `PiiProtection` | `pii.us_ssn`, `pii.credit_card` | `Redact` → `[REDACTED_PII]` |
| `DangerousCommand` | `cmd.root_wipe`, `cmd.fork_bomb`, `cmd.curl_pipe_shell`, `cmd.raw_disk_dd`, `cmd.imds_access`, `cmd.etc_shadow` | `RequireApproval` (on `run_command`) |
| `LoopBreaker` | `loop.max_tool_calls_per_turn` (default `64`), `loop.max_consecutive_errors` (default `8`) | `Block` |
| `DomainPolicy` | `domain.blocklist`, `domain.not_in_allowlist` (suffix-aware matching on `web_fetch`) | `Block` |
| `ContentLength` / Custom | `custom.pattern.<idx>` (org/project configured regexes) | `Block` |

---

## 5. Dial-Time DNS-Pinning SSRF Protection

All outbound HTTP clients (model providers, webhooks, OTel exporters, MCP servers, machine pool providers, `web_fetch` / `web_search`) are constructed via `crates/cobordum-adapters/src/ssrf_http.rs` backed by `crates/cobordum-domain/src/ssrf.rs`.

1. **IP Canonicalization (`canonicalize_ip`)**:
   - Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) and NAT64 well-known prefix (`64:ff9b::/96`) back to native IPv4 before classification so encoded IMDS addresses (e.g., `::ffff:169.254.169.254` or `64:ff9b::169.254.169.254`) cannot evade filters.
2. **3-Class IP Classification (`IpClass::{Public, Private, Never}`)**:
   - **`IpClass::Never`** (unconditionally blocked — even rejected at parse time in `SsrfPolicy::parse_allowlist` and blocked when `allow_loopback = true`):
     - IPv4: `169.254.0.0/16` (link-local & AWS/GCP/Azure IMDS `169.254.169.254`), `100.100.100.200` (Alibaba IMDS), `168.63.129.16` (Azure WireServer).
     - IPv6: `fe80::/10` (link-local), `fd00:ec2::254` & `fd00:ec2::23` (AWS IMDSv6 / DNS), `fd20:ce::254`, `fd00:c1::a9fe:a9fe`, `64:ff9b:1::/48` (local NAT64), `2001::/32` (Teredo), `2002::/16` (6to4), and unspecified/embedded `0:0:0:0:0:0::/96` except `::1`, which is loopback.
   - **`IpClass::Private`**: RFC 1918, loopback, CGNAT `100.64.0.0/10`, documentation/benchmark/multicast/reserved IPv4 & non-global-unicast IPv6. Blocked unless explicitly permitted by `allow_loopback` or CIDR/port allowlist.
   - **`IpClass::Public`**: Allowed.
3. **Eliminating DNS Rebinding TOCTOU**:
   - `SsrfValidatingResolver` (port-agnostic; refuses port-scoped allowlist entries so `10.0.1.5:11434` cannot be bypassed on port `8080`) and `PortScopedSsrfResolver` (validates `is_ip_allowed(ip, target_port)`) hook directly into `reqwest::ClientBuilder::dns_resolver(...)`, validating **every** resolved IP at TCP dial time.
4. **Hardened HTTP Client Construction**:
   - `.no_proxy()` disables `HTTP_PROXY`/`HTTPS_PROXY` environment proxy bypasses.
   - `.redirect(reqwest::redirect::Policy::none())` prevents 3xx redirects to internal targets.
   - URL validation (`validate_endpoint_url`) caps length at 2,048 bytes, forbids userinfo and fragments, rejects IPv6 zone IDs (`%`), and enforces `https://` unless explicitly allowlisted for local/private HTTP. A private IP literal needs its CIDR. A hostname needs an exact `http://hostname:port` item in addition to the CIDR of its addresses, and is refused if it resolves to a public address.
   - `read_bounded_response` streams bodies incrementally with a hard byte cap to prevent upstream OOM attacks.

---

## 6. Tamper-Evident Audit Hash Chain & PQC Checkpoints

Every security-relevant decision (auth, RBAC, secrets, agent lifecycle, contract broker verdicts, execution sandbox receipts, human interactions, daemon WS lifecycle, budgets) is recorded into `audit_entries` (`crates/cobordum-domain/src/audit.rs`, `crates/cobordum-app/src/audit_service.rs`):

- **Hash Chain Formula**:
  - Genesis previous hash: `GENESIS_AUDIT_HASH = "0000...0000"` (64 hex zeros).
  - Entry $i$ ($i \ge 1$) computes `entry_hash = hex(SHA3-256("cobordum-audit-v1:" || canonical_json(seq, prev_hash, org_id, project_id, actor_id, category, action, resource_id, outcome, trace_id, sandbox_zone, details, occurred_at)))`.
  - `verify_audit_chain` enforces strict contiguous numbering (`1, 2, 3, ...`), `prev_hash` linkage, and `recompute_hash() == entry_hash` (formally proved in `formal/proof_05_audit_chain.smt2`).
- **Atomic entries**: Sign-ins and successful changes to accounts, personal access tokens, API keys, memberships, project roles, invitations and secrets commit together with their audit entry. So do daemon token and grant changes, new organizations and projects, and organization, project, memory store and requested machine deletions. If the entry cannot be stored, the change rolls back and the request fails. Emails are sent after the commit. Failed logins, daemon protocol events, integration connections, tool approvals, guardrail blocks and other lifecycle notices are recorded separately, so an outage can lose those entries.
- **Signed PQC Checkpoints**:
  - `AuditService::verify_and_checkpoint` first paginates and verifies the **entire** chain and verifies any pre-existing `audit_checkpoints` row (`Ed25519+ML-DSA-65` over `"cobordum-audit-checkpoint-v1:<seq>:<tip_hash>"` plus exact match against entry `sequence` and `entry_hash`) **before** ever signing a new checkpoint, ensuring history truncation or rewrites can never be masked.
  - The maintenance worker runs this full verification at process start, once per hour, and in every cycle after a failure. In the cycles between, `AuditService::verify_since_checkpoint` checks the signature of the latest checkpoint, recomputes the entry it signs, and verifies only the entries after it. A rewrite of an older entry is therefore found by the next full pass, by `cobordum audit-verify`, or by the HTTP verification route, which always read the entire chain. The cycle report gives `audit_verification_scope` (`full` or `since_checkpoint`), `audit_entries_checked` and `audit_fully_verified_at`, the time of the last successful full pass. Every failed verification logs an error and increments `cobordum_audit_verification_failures_total`, which the shipped `CobordumAuditChainInvalid` alert watches.
- **Fail-Closed `cobordum audit-verify` Semantics** (`crates/cobordum-cli/src/main.rs`):
  - Supports read-only verification via `--pqc-public-key-file` (accepting raw base64 bundle or JSON from `GET /api/v1/pqc/public-keys`) without requiring the private signing seed.
  - Fails closed (exits non-zero) if:
    - Any signed checkpoint exists in `audit_checkpoints` and neither `--pqc-public-key-file` nor `COBORDUM_PQC_SIGNING_SEED_B64` is provided (when `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0`),
    - Targeting PostgreSQL without key material (in non-dev mode), or
    - `COBORDUM_ALLOW_INSECURE_DEV_DEFAULTS=0` is explicitly set without key material.
  - On local SQLite databases with zero checkpoints in dev mode, uses `NoKeyConfiguredPqcVerifier` — which **never** generates an ephemeral random keypair and rejects any checkpoint verification attempt.
  - Exits with code `1` whenever `verification.valid == false`.

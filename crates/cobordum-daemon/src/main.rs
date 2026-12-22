//! Standalone outbound Machine Daemon (`cobordum-daemon`).
//!
//! Connects OUTBOUND via HTTPS + WebSocket to Cobordum control plane (zero inbound ports or SSH keys).
//! Features:
//! - Real NIST FIPS 204 ML-DSA-65 + Ed25519 `ExecutionGrant` + `ExecutionIntent` verification & replay protection
//! - Dedicated non-blocking WS writer task (zero `select!` self-deadlock) with write timeouts
//! - Non-blocking `ProcessSupervisor` with `cwd`/`env`, stdin forwarding, 1 MiB output cap (draining to EOF),
//!   duplicate-PID rejection, and `kill_on_drop`
//! - Full daemon WS protocol coverage (`ProcessOffer`, `ProcessTerminate`, `ActionOffer`, `SkillOffer`,
//!   `HeartbeatAck` staleness detection, `ToolCallOffer` <-> `ToolCallReport`, exponential-backoff reconnect)
//! - Real `0o700` `~/.cobordum-daemon` PID/atomic `0o600` config management (`install`, `start`/`run`, `stop`,
//!   `restart`, `status`, `uninstall`) + graceful `SIGINT`/`SIGTERM` handling
//! - Real bounded local Unix domain socket IPC bridge for `cobordum-daemon call <tool> [input]`

use chrono::{DateTime, Utc};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use cobordum_adapters::crypto_pqc::HybridPqcSigner;
use cobordum_domain::machine::{
    DAEMON_MAX_FILE_DOWNLOAD_BYTES, DAEMON_MAX_MESSAGE_BYTES, DaemonWsMessage, ProcessAction,
};
use cobordum_domain::public_id::IdKind;
use cobordum_domain::public_id::PublicId;
use cobordum_domain::sandbox_contract::{Capability, ExecutionGrant, ExecutionIntent};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
#[cfg(unix)]
use tokio::sync::Semaphore;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

const MAX_DAEMON_OUTPUT_BYTES: usize = 1_048_576;
const MAX_CONTROL_PLANE_JSON_BYTES: usize = 1_048_576;
const DEFAULT_HEARTBEAT_MS: u64 = 10_000;
const MIN_RECONNECT_BACKOFF_SECS: u64 = 1;
const MAX_RECONNECT_BACKOFF_SECS: u64 = 30;
const WS_OUTBOX_CAPACITY: usize = 256;
const WS_SEND_TIMEOUT_SECS: u64 = 15;
/// Same bound as the bootstrap HTTP client.
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// `stop` escalates to SIGKILL after 3s, so farewell requests must be shorter.
const END_RUNTIME_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(unix)]
const IPC_CALL_TIMEOUT_SECS: u64 = 120;
#[cfg(unix)]
const IPC_READ_TIMEOUT_SECS: u64 = 10;
#[cfg(unix)]
const MAX_CONCURRENT_IPC_CONNS: usize = 32;

/// Strict allowlist of shell tool names permitted for daemon `ProcessOffer` execution grants.
const ALLOWED_SHELL_TOOLS: &[&str] = &["run_command", "start_process"];

const DEFAULT_API_URL: &str = "http://localhost:8000/api/v1";

#[derive(Debug, Parser)]
#[command(
    name = "cobordum-daemon",
    version,
    about = "Cobordum outbound machine daemon with PQC grant verification"
)]
struct DaemonCli {
    /// Control-plane base URL. If this is omitted, the installed one applies, or else http://localhost:8000/api/v1.
    #[arg(long, env = "COBORDUM_API_URL")]
    api_url: Option<String>,

    #[arg(long, env = "COBORDUM_MACHINE_TOKEN", hide_env_values = true)]
    machine_token: Option<String>,

    /// Directory storing daemon config, PID file, IPC socket, and installed skills.
    #[arg(long, env = "COBORDUM_DAEMON_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Path to the local Unix domain socket used by `cobordum-daemon call`.
    #[arg(long, env = "COBORDUM_DAEMON_IPC_SOCK")]
    ipc_socket: Option<PathBuf>,

    /// Optional broker PQC public key JSON string or `@/path/to/pubkeys.json`.
    #[arg(long, env = "COBORDUM_BROKER_PUBKEY_JSON")]
    broker_pubkey_json: Option<String>,

    /// Require a cryptographically verified PQC ExecutionGrant + ExecutionIntent on every ProcessOffer.
    /// The installed setting applies if this is omitted. Turn it off with `--require-pqc-grants=false`.
    #[arg(
        long,
        env = "COBORDUM_REQUIRE_PQC_GRANTS",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    require_pqc_grants: Option<bool>,

    #[command(subcommand)]
    command: Option<DaemonCommand>,
}

#[derive(Debug, Clone, Subcommand)]
enum DaemonCommand {
    /// Install daemon configuration under ~/.cobordum-daemon (or --state-dir).
    Install {
        #[arg(long)]
        release_manifest_url: Option<String>,
        #[arg(long)]
        no_start: bool,
    },
    /// Start outbound daemon runtime loop (alias: `run`).
    #[command(visible_alias = "run")]
    Start {
        #[arg(long)]
        no_service: bool,
    },
    /// Stop running daemon process using its PID file.
    Stop,
    /// Restart daemon process using persisted configuration.
    Restart,
    /// Check daemon running status via PID file and IPC socket.
    Status,
    /// Uninstall daemon configuration, PID file, socket, and local skill cache.
    Uninstall {
        #[arg(long)]
        yes: bool,
    },
    /// Invoke a programmatic tool call over the running daemon's local IPC socket.
    Call {
        tool: String,
        #[arg(default_value = "{}")]
        input: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DaemonConfigFile {
    api_url: String,
    machine_token: String,
    #[serde(default)]
    require_pqc_grants: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    broker_pubkey_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ipc_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_manifest_url: Option<String>,
}

#[cfg(unix)]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct IpcToolCallRequest {
    process_id: PublicId,
    key: String,
    name: String,
    input: serde_json::Value,
}

#[derive(Debug, Clone)]
enum BrokerPublicKeyMaterial {
    BundleB64(String),
    SplitKeys {
        ed25519_pk_b64: String,
        ml_dsa_65_pk_b64: String,
    },
}

/// Outbound frames accepted by the dedicated WS writer task.
#[derive(Debug)]
enum WsOutbound {
    Protocol(DaemonWsMessage),
    Pong(tokio_tungstenite::tungstenite::Bytes),
    Close,
}

/// Cryptographic verifier enforcing Ed25519 (`verify_strict`) + NIST FIPS 204 ML-DSA-65
/// signatures, capability/tool allowlist, expiration, `ExecutionIntent` hash & command/argv
/// binding, key ID matching, and replay protection on `ExecutionGrant`.
#[derive(Debug)]
struct BrokerPqcVerifier {
    key_id: Option<String>,
    key_material: Option<BrokerPublicKeyMaterial>,
    seen_grants: HashMap<Uuid, DateTime<Utc>>,
}

impl BrokerPqcVerifier {
    fn empty() -> Self {
        Self {
            key_id: None,
            key_material: None,
            seen_grants: HashMap::new(),
        }
    }

    fn has_key_material(&self) -> bool {
        self.key_material.is_some()
    }

    fn from_json_value(val: &serde_json::Value) -> Result<Self, String> {
        let mut v = Self::empty();
        v.update_from_json_value(val)?;
        Ok(v)
    }

    fn update_from_json_value(&mut self, val: &serde_json::Value) -> Result<(), String> {
        let sig_obj = val.get("signature").unwrap_or(val);
        let key_id = sig_obj
            .get("key_id")
            .or_else(|| val.get("key_id"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(bundle_b64) = sig_obj
            .get("public_key_bundle_b64")
            .or_else(|| val.get("public_key_bundle_b64"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.key_id = key_id;
            self.key_material = Some(BrokerPublicKeyMaterial::BundleB64(bundle_b64.to_owned()));
            return Ok(());
        }

        let ed_pk = sig_obj
            .get("ed25519_public_key_b64")
            .or_else(|| sig_obj.get("ed25519_pk_b64"))
            .or_else(|| val.get("ed25519_public_key_b64"))
            .or_else(|| val.get("ed25519_pk_b64"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty());
        let pq_pk = sig_obj
            .get("ml_dsa_65_public_key_b64")
            .or_else(|| sig_obj.get("ml_dsa_65_pk_b64"))
            .or_else(|| val.get("ml_dsa_65_public_key_b64"))
            .or_else(|| val.get("ml_dsa_65_pk_b64"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty());

        if let (Some(ed), Some(pq)) = (ed_pk, pq_pk) {
            self.key_id = key_id;
            self.key_material = Some(BrokerPublicKeyMaterial::SplitKeys {
                ed25519_pk_b64: ed.to_owned(),
                ml_dsa_65_pk_b64: pq.to_owned(),
            });
            return Ok(());
        }

        Err(
            "PQC public key JSON missing public_key_bundle_b64 or ed25519+ml_dsa_65 public keys"
                .to_owned(),
        )
    }

    fn verify_process_grant(
        &mut self,
        grant_val: Option<&serde_json::Value>,
        execution_spec: &serde_json::Value,
        cwd: Option<&str>,
        env: Option<&serde_json::Value>,
        require_pqc_grants: bool,
    ) -> Result<(), String> {
        let Some(raw_grant) = grant_val else {
            if require_pqc_grants {
                return Err(
                    "missing required PQC execution_grant (--require-pqc-grants is enabled)"
                        .to_owned(),
                );
            }
            return Ok(());
        };

        let grant: ExecutionGrant = serde_json::from_value(raw_grant.clone())
            .map_err(|e| format!("malformed execution_grant payload: {e}"))?;

        let now = Utc::now();
        if grant.expires_at <= now {
            return Err("execution_grant has expired".to_owned());
        }
        // Strictly enforce capability and shell tool allowlist — never trust execution_spec["tool_name"].
        if !matches!(
            grant.capability,
            Capability::ShellExec | Capability::ProcessControl
        ) {
            return Err(format!(
                "execution_grant capability '{:?}' is not permitted for shell execution",
                grant.capability
            ));
        }
        if !ALLOWED_SHELL_TOOLS.contains(&grant.tool_name.as_str()) {
            return Err(format!(
                "execution_grant tool_name '{}' is not in allowed shell tools",
                grant.tool_name
            ));
        }
        if let Some(expected_kid) = &self.key_id
            && grant.signer_key_id != *expected_kid
        {
            return Err(format!(
                "execution_grant signer_key_id '{}' does not match trusted broker key_id '{expected_kid}'",
                grant.signer_key_id
            ));
        }

        // Always reject dangerous loader / shell-injection env vars in offer env.
        if let Some(env_val) = env
            && !env_val.is_null()
        {
            let env_obj = env_val
                .as_object()
                .ok_or_else(|| "ProcessOffer env must be a JSON object".to_owned())?;
            for k in env_obj.keys() {
                if is_always_blocked_env_key(k) {
                    return Err(format!(
                        "forbidden loader/shell-injection environment variable '{k}' in ProcessOffer"
                    ));
                }
            }
        }

        // Verify cryptographic binding to ExecutionIntent whenever present or required.
        let intent_val = execution_spec.get("execution_intent");
        if require_pqc_grants && intent_val.is_none() {
            return Err(
                "missing required execution_intent in execution_spec (--require-pqc-grants is enabled)"
                    .to_owned(),
            );
        }
        if let Some(raw_intent) = intent_val {
            let intent: ExecutionIntent = serde_json::from_value(raw_intent.clone())
                .map_err(|e| format!("malformed execution_intent in execution_spec: {e}"))?;
            if grant.intent_id != intent.intent_id {
                return Err("execution_grant intent_id does not match execution_intent".to_owned());
            }
            let recomputed_hash = intent.canonical_hash();
            if !bool::from(
                grant
                    .intent_hash
                    .as_bytes()
                    .ct_eq(recomputed_hash.as_bytes()),
            ) {
                return Err(
                    "execution_grant intent_hash does not match recomputed execution_intent canonical_hash"
                        .to_owned(),
                );
            }
            if intent.tool_name != grant.tool_name || intent.capability != grant.capability {
                return Err(
                    "execution_intent tool_name/capability mismatch with execution_grant"
                        .to_owned(),
                );
            }
            verify_command_matches_intent(execution_spec, cwd, env, &intent)?;
        } else if let Some(env_obj) = env.and_then(serde_json::Value::as_object)
            && env_obj.keys().any(|k| k.eq_ignore_ascii_case("PATH"))
        {
            return Err(
                "PATH override in ProcessOffer env requires an explicitly signed execution_intent"
                    .to_owned(),
            );
        }

        // Prune expired replay cache entries and reject replayed grant IDs.
        self.seen_grants.retain(|_, exp| *exp > now);
        if self.seen_grants.contains_key(&grant.grant_id) {
            return Err(format!(
                "replayed execution_grant grant_id '{}'",
                grant.grant_id
            ));
        }

        let Some(ref material) = self.key_material else {
            return Err(
                "broker PQC public key bundle not loaded; cannot verify execution_grant".to_owned(),
            );
        };

        let payload = grant.signing_payload();
        let verify_res = match material {
            BrokerPublicKeyMaterial::BundleB64(bundle) => {
                HybridPqcSigner::verify_with_public_key_bundle_b64(
                    bundle,
                    &payload,
                    &grant.hybrid_signature_b64,
                )
            }
            BrokerPublicKeyMaterial::SplitKeys {
                ed25519_pk_b64,
                ml_dsa_65_pk_b64,
            } => HybridPqcSigner::verify_with_public_key(
                ed25519_pk_b64,
                ml_dsa_65_pk_b64,
                &payload,
                &grant.hybrid_signature_b64,
            ),
        };
        verify_res
            .map_err(|e| format!("PQC execution_grant signature verification failed: {e}"))?;

        self.seen_grants.insert(grant.grant_id, grant.expires_at);
        Ok(())
    }
}

use cobordum_domain::machine::blocked_process_variable as is_always_blocked_env_key;

/// Normalizes shell identifiers (`bash`, `zsh`, `sh`/`/bin/sh`/empty/`None`) so
/// `execution_spec["shell"]` and `intent.arguments["shell"]` compare canonically.
fn normalize_shell(raw: Option<&str>) -> std::borrow::Cow<'_, str> {
    match raw.map(str::trim) {
        None | Some("") | Some("sh") | Some("/bin/sh") => std::borrow::Cow::Borrowed("/bin/sh"),
        Some("bash") | Some("/bin/bash") | Some("/usr/bin/bash") => {
            std::borrow::Cow::Borrowed("bash")
        }
        Some("zsh") | Some("/bin/zsh") | Some("/usr/bin/zsh") => std::borrow::Cow::Borrowed("zsh"),
        Some(other) => std::borrow::Cow::Borrowed(other),
    }
}

fn normalize_env_map(
    val: Option<&serde_json::Value>,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    let Some(v) = val else {
        return Ok(map);
    };
    if v.is_null() {
        return Ok(map);
    }
    let obj = v
        .as_object()
        .ok_or_else(|| "environment specification must be a JSON object".to_owned())?;
    for (k, val) in obj {
        let s = val
            .as_str()
            .ok_or_else(|| format!("environment variable '{k}' must have a string value"))?;
        map.insert(k.clone(), s.to_owned());
    }
    Ok(map)
}

/// Ensures the exact command/argv, effective shell, `cwd`, and `env` executed by
/// `build_process_command` match the PQC-attested `ExecutionIntent::arguments` verbatim.
fn verify_command_matches_intent(
    execution_spec: &serde_json::Value,
    cwd: Option<&str>,
    env: Option<&serde_json::Value>,
    intent: &ExecutionIntent,
) -> Result<(), String> {
    // 1. Verify cwd matches intent.arguments["cwd"]
    let offer_cwd = cwd.map(str::trim).filter(|s| !s.is_empty());
    let intent_cwd = intent
        .arguments
        .get("cwd")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if offer_cwd != intent_cwd {
        return Err(format!(
            "ProcessOffer cwd {:?} does not match PQC-signed execution_intent cwd {:?}",
            offer_cwd, intent_cwd
        ));
    }

    // 2. Verify env matches intent.arguments["env"] verbatim (no extra/altered keys or values)
    let offer_env = normalize_env_map(env)?;
    let intent_env = normalize_env_map(intent.arguments.get("env"))?;
    if offer_env != intent_env {
        return Err("ProcessOffer env does not match PQC-signed execution_intent env".to_owned());
    }

    // 3. Verify argv OR (normalized shell + command) verbatim
    let spec_argv = execution_spec
        .get("argv")
        .and_then(serde_json::Value::as_array)
        .filter(|a| !a.is_empty());
    if let Some(argv) = spec_argv {
        let intent_argv = intent
            .arguments
            .get("argv")
            .and_then(serde_json::Value::as_array);
        if intent_argv != Some(argv) {
            return Err(
                "execution_spec argv does not match PQC-signed execution_intent arguments"
                    .to_owned(),
            );
        }
        return Ok(());
    }

    let spec_shell = normalize_shell(
        execution_spec
            .get("shell")
            .and_then(serde_json::Value::as_str),
    );
    let intent_shell = normalize_shell(
        intent
            .arguments
            .get("shell")
            .and_then(serde_json::Value::as_str),
    );
    if spec_shell != intent_shell {
        return Err(format!(
            "execution_spec shell '{}' does not match PQC-signed execution_intent shell '{}'",
            spec_shell, intent_shell
        ));
    }

    let spec_cmd = execution_spec
        .get("command")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "execution_spec missing non-empty command or argv".to_owned())?;
    let intent_cmd = intent
        .arguments
        .get("command")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "execution_intent arguments missing command".to_owned())?;
    if spec_cmd != intent_cmd {
        return Err(
            "execution_spec command does not match PQC-signed execution_intent command".to_owned(),
        );
    }
    Ok(())
}

mod instance;
mod supervisor;
use supervisor::{ProcessSupervisor, finished_report};

fn build_process_command(
    execution_spec: &serde_json::Value,
    cwd: Option<&str>,
    env: Option<&serde_json::Value>,
    allow_signed_path: bool,
    process_id: PublicId,
    ipc_socket_path: &Path,
) -> Result<tokio::process::Command, String> {
    let mut cmd = if let Some(argv) = execution_spec
        .get("argv")
        .and_then(serde_json::Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let prog = argv[0]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "invalid execution_spec.argv[0]: must be a non-empty string".to_owned()
            })?;
        let mut c = tokio::process::Command::new(prog);
        for (idx, arg) in argv[1..].iter().enumerate() {
            let s = arg.as_str().ok_or_else(|| {
                format!("invalid execution_spec.argv[{}]: must be a string", idx + 1)
            })?;
            c.arg(s);
        }
        c
    } else {
        let command_str = execution_spec
            .get("command")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "execution_spec requires a nonempty command or argv".to_owned())?;
        #[cfg(unix)]
        let c = {
            let shell = match normalize_shell(
                execution_spec
                    .get("shell")
                    .and_then(serde_json::Value::as_str),
            )
            .as_ref()
            {
                "bash" => "bash",
                "zsh" => "zsh",
                "default" | "/bin/sh" => "/bin/sh",
                _ => return Err("unsupported shell on this machine".to_owned()),
            };
            let mut c = tokio::process::Command::new(shell);
            c.arg("-c").arg(command_str);
            c
        };
        #[cfg(windows)]
        let c = {
            let sys_root = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let requested = execution_spec
                .get("shell")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            if matches!(requested.as_deref(), Some("powershell" | "pwsh")) {
                let ps_bin = format!(r"{sys_root}\System32\WindowsPowerShell\v1.0\powershell.exe");
                let mut c = tokio::process::Command::new(ps_bin);
                c.args(["-NoProfile", "-NonInteractive", "-Command", command_str]);
                c
            } else {
                let cmd_bin = format!(r"{sys_root}\System32\cmd.exe");
                let mut c = tokio::process::Command::new(cmd_bin);
                c.args(["/C", command_str]);
                c
            }
        };
        c
    };

    #[cfg(unix)]
    cmd.env_clear().env("PATH", "/usr/local/bin:/usr/bin:/bin");
    #[cfg(windows)]
    {
        cmd.env_clear();
        for sys_key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"] {
            if let Ok(val) = std::env::var(sys_key) {
                cmd.env(sys_key, val);
            }
        }
        let sys_root = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_owned());
        cmd.env(
            "PATH",
            format!(r"{sys_root}\System32;{sys_root};{sys_root}\System32\Wbem"),
        );
    }

    if let Some(env_obj) = env.and_then(serde_json::Value::as_object) {
        for (k, v) in env_obj {
            if is_always_blocked_env_key(k) {
                tracing::warn!(env_key = %k, "blocked dangerous loader/shell-injection env var");
                continue;
            }
            if k.eq_ignore_ascii_case("PATH") && !allow_signed_path {
                tracing::warn!("blocked untrusted PATH override in process env");
                continue;
            }
            if let Some(val_str) = v.as_str() {
                cmd.env(k, val_str);
            }
        }
    }

    // Apply daemon-owned identity & IPC socket env AFTER user env so user env cannot clobber them.
    cmd.env("COBORDUM_PROCESS_ID", process_id.encode())
        .env("COBORDUM_DAEMON_IPC_SOCK", ipc_socket_path);

    if let Some(dir) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.current_dir(dir);
    }
    Ok(cmd)
}

fn verify_skill_digest(bytes: &[u8], expected_digest: &str) -> Result<(), String> {
    let expected = expected_digest.trim();
    if expected.is_empty() {
        return Err("missing skill digest".to_owned());
    }
    let (actual, target_hex) = if let Some(h) = expected.strip_prefix("sha3-256:") {
        let mut hasher = Sha3_256::new();
        hasher.update(bytes);
        (hex::encode(hasher.finalize()), h)
    } else {
        let h = expected.strip_prefix("sha256:").unwrap_or(expected);
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        (hex::encode(hasher.finalize()), h)
    };
    if !actual.eq_ignore_ascii_case(target_hex) {
        return Err(format!(
            "skill archive digest mismatch: expected '{expected}', computed '{actual}'"
        ));
    }
    Ok(())
}

fn safe_path_component(raw: &str) -> Result<&str, String> {
    if raw.is_empty()
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('\0')
    {
        return Err(format!("unsafe path component '{raw}'"));
    }
    Ok(raw)
}

#[allow(clippy::too_many_arguments)]
async fn handle_skill_offer(
    client: reqwest::Client,
    base_url: String,
    machine_token: String,
    state_dir: PathBuf,
    request_id: Uuid,
    skill_id: PublicId,
    revision_id: PublicId,
    download_token: String,
    download_expires_at: DateTime<Utc>,
    digest: String,
    ws_out_tx: mpsc::Sender<WsOutbound>,
) {
    let result: Result<(), (&'static str, String)> = async {
        if download_expires_at <= Utc::now() {
            return Err(("expired", "skill download token expired".to_owned()));
        }
        let sid_str = skill_id.encode();
        let rev_str = revision_id.encode();
        safe_path_component(&sid_str).map_err(|e| ("validation_failed", e))?;
        safe_path_component(&rev_str).map_err(|e| ("validation_failed", e))?;

        let url = format!(
            "{}/daemon/skills/{sid_str}/archive",
            base_url.trim_end_matches('/')
        );
        let expires_str = download_expires_at.timestamp().to_string();
        // Send download_token ONLY via header (never in query string / access logs).
        let resp = client
            .get(&url)
            .bearer_auth(&machine_token)
            .header("X-Skill-Download-Token", &download_token)
            .query(&[
                ("revision_id", rev_str.as_str()),
                ("expires_at", expires_str.as_str()),
            ])
            .send()
            .await
            .map_err(|e| ("download_failed", format!("skill download failed: {e}")))?;
        if !resp.status().is_success() {
            return Err((
                "download_failed",
                format!("skill download HTTP {}", resp.status()),
            ));
        }

        let bytes = cobordum_adapters::ssrf_http::read_bounded_response(
            resp,
            DAEMON_MAX_FILE_DOWNLOAD_BYTES,
        )
        .await
        .map_err(|e| ("download_too_large", e.to_string()))?;

        verify_skill_digest(&bytes, &digest).map_err(|e| ("digest_mismatch", e))?;

        let target_dir = state_dir.join("skills").join(&sid_str).join(&rev_str);
        tokio::fs::create_dir_all(&target_dir)
            .await
            .map_err(|e| ("io_error", format!("failed creating skill dir: {e}")))?;

        // Detect gzip magic bytes (0x1f 0x8b) for tar.gz archives vs plain SKILL.md markdown.
        let is_gzip = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
        let filename = if is_gzip {
            "archive.tar.gz"
        } else {
            "SKILL.md"
        };
        let target_file = target_dir.join(filename);
        let tmp_file = target_dir.join(format!(".{filename}.{}.tmp", Uuid::now_v7().simple()));
        tokio::fs::write(&tmp_file, &bytes)
            .await
            .map_err(|e| ("io_error", format!("failed writing temp skill file: {e}")))?;
        tokio::fs::rename(&tmp_file, &target_file)
            .await
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp_file);
                ("io_error", format!("failed renaming skill file: {e}"))
            })?;
        Ok(())
    }
    .await;

    let report = match result {
        Ok(()) => DaemonWsMessage::SkillReport {
            request_id,
            skill_id,
            state: "installed".to_owned(),
            error_code: None,
            error: None,
        },
        Err((code, msg)) => DaemonWsMessage::SkillReport {
            request_id,
            skill_id,
            state: "failed".to_owned(),
            error_code: Some(code.to_owned()),
            error: Some(msg),
        },
    };
    let _ = ws_out_tx.send(WsOutbound::Protocol(report)).await;
}

type PendingToolCalls = Arc<Mutex<HashMap<(PublicId, String), oneshot::Sender<DaemonWsMessage>>>>;

#[cfg(unix)]
async fn spawn_ipc_server(
    ipc_socket_path: PathBuf,
    state_dir: &Path,
    ws_out_tx_slot: Arc<Mutex<Option<mpsc::Sender<WsOutbound>>>>,
    pending_tool_calls: PendingToolCalls,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = ipc_socket_path.parent() {
        ensure_ipc_parent_dir(parent, state_dir)?;
    }
    if ipc_socket_path.exists() {
        let _ = tokio::fs::remove_file(&ipc_socket_path).await;
    }
    let listener = tokio::net::UnixListener::bind(&ipc_socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ipc_socket_path, std::fs::Permissions::from_mode(0o600))?;
    }
    tracing::info!(socket = %ipc_socket_path.display(), "daemon local IPC socket listening");

    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
    let sock_cleanup = ipc_socket_path.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = async {
                    while shutdown_rx.changed().await.is_ok() {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                } => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                tracing::warn!("IPC connection limit ({MAX_CONCURRENT_IPC_CONNS}) reached; rejecting client");
                                drop(stream);
                                continue;
                            };
                            let ws_slot = Arc::clone(&ws_out_tx_slot);
                            let pending = Arc::clone(&pending_tool_calls);
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_ipc_client(stream, ws_slot, pending).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "IPC accept error");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
        let _ = tokio::fs::remove_file(&sock_cleanup).await;
    });
    Ok(())
}

#[cfg(unix)]
async fn handle_ipc_client(
    stream: tokio::net::UnixStream,
    ws_out_tx_slot: Arc<Mutex<Option<mpsc::Sender<WsOutbound>>>>,
    pending_tool_calls: PendingToolCalls,
) {
    let (read_half, mut write_half) = stream.into_split();
    let limited = read_half.take(DAEMON_MAX_MESSAGE_BYTES as u64);
    let mut reader = BufReader::new(limited);
    let mut line = String::new();
    match tokio::time::timeout(
        Duration::from_secs(IPC_READ_TIMEOUT_SECS),
        reader.read_line(&mut line),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 && !line.trim().is_empty() => {}
        Ok(Ok(_)) => return,
        Ok(Err(_)) | Err(_) => {
            let err_json = serde_json::json!({
                "state": "failed",
                "error_code": "read_timeout",
                "error": "IPC request read failed or timed out",
            });
            let _ = write_half
                .write_all(format!("{err_json}\n").as_bytes())
                .await;
            return;
        }
    }

    let req: IpcToolCallRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let err_json = serde_json::json!({
                "state": "failed",
                "error_code": "invalid_request",
                "error": format!("invalid IPC tool call JSON: {e}"),
            });
            let _ = write_half
                .write_all(format!("{err_json}\n").as_bytes())
                .await;
            return;
        }
    };

    let ws_tx = { ws_out_tx_slot.lock().await.clone() };
    let Some(tx) = ws_tx else {
        let err_json = serde_json::json!({
            "state": "failed",
            "error_code": "daemon_disconnected",
            "error": "daemon WebSocket is not connected to control plane",
        });
        let _ = write_half
            .write_all(format!("{err_json}\n").as_bytes())
            .await;
        return;
    };

    let (resp_tx, resp_rx) = oneshot::channel();
    let map_key = (req.process_id, req.key.clone());
    {
        let mut pending = pending_tool_calls.lock().await;
        if pending.contains_key(&map_key) {
            let err_json = serde_json::json!({
                "state": "failed",
                "error_code": "duplicate_key",
                "error": format!("duplicate in-flight tool call key '{}' for process {}", req.key, req.process_id),
            });
            let _ = write_half
                .write_all(format!("{err_json}\n").as_bytes())
                .await;
            return;
        }
        pending.insert(map_key.clone(), resp_tx);
    }

    let offer = DaemonWsMessage::ToolCallOffer {
        process_id: req.process_id,
        offer_id: Some(Uuid::now_v7()),
        key: req.key.clone(),
        name: req.name.clone(),
        input: req.input.clone(),
    };
    if tx.send(WsOutbound::Protocol(offer)).await.is_err() {
        pending_tool_calls.lock().await.remove(&map_key);
        let err_json = serde_json::json!({
            "state": "failed",
            "error_code": "send_failed",
            "error": "failed to queue ToolCallOffer onto daemon WebSocket",
        });
        let _ = write_half
            .write_all(format!("{err_json}\n").as_bytes())
            .await;
        return;
    }

    let reply_json =
        match tokio::time::timeout(Duration::from_secs(IPC_CALL_TIMEOUT_SECS), resp_rx).await {
            Ok(Ok(report)) => serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned()),
            Ok(Err(_)) => serde_json::json!({
                "state": "failed",
                "error_code": "cancelled",
                "error": "tool call waiter cancelled during daemon disconnect",
            })
            .to_string(),
            Err(_) => {
                pending_tool_calls.lock().await.remove(&map_key);
                let _ = tx
                    .send(WsOutbound::Protocol(DaemonWsMessage::ToolCallCancel {
                        process_id: req.process_id,
                        key: req.key,
                        offer_id: None,
                    }))
                    .await;
                serde_json::json!({
                    "state": "failed",
                    "error_code": "timeout",
                    "error": format!("tool call timed out after {IPC_CALL_TIMEOUT_SECS}s"),
                })
                .to_string()
            }
        };
    let _ = write_half
        .write_all(format!("{reply_json}\n").as_bytes())
        .await;
    let _ = write_half.flush().await;
}

fn ensure_private_dir(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

/// Creates missing parent directories for the IPC socket with `0o700`, while NEVER running
/// `chmod 0o700` on pre-existing system directories (e.g., `/tmp`, `/var/run`) unless they
/// equal `state_dir`.
#[cfg(unix)]
fn ensure_ipc_parent_dir(
    parent: &Path,
    state_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if !parent.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    } else if parent == state_dir {
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn default_state_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Ok(PathBuf::from(home).join(".cobordum-daemon"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        return Ok(PathBuf::from(profile).join(".cobordum-daemon"));
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.trim().is_empty()
    {
        return Ok(PathBuf::from(local_app_data).join("cobordum-daemon"));
    }
    Err(
        "cannot determine private daemon state directory: HOME/USERPROFILE/LOCALAPPDATA are unset; pass --state-dir explicitly"
            .into(),
    )
}

fn resolve_state_dir(cli: &DaemonCli) -> Result<PathBuf, Box<dyn std::error::Error>> {
    match &cli.state_dir {
        Some(dir) => Ok(dir.clone()),
        None => default_state_dir(),
    }
}

fn resolve_ipc_socket(
    cli: &DaemonCli,
    state_dir: &Path,
    cfg: Option<&DaemonConfigFile>,
) -> PathBuf {
    if let Some(p) = &cli.ipc_socket {
        return p.clone();
    }
    if let Some(c) = cfg
        && let Some(s) = &c.ipc_socket
    {
        return PathBuf::from(s);
    }
    state_dir.join("daemon.sock")
}

fn config_path(state_dir: &Path) -> PathBuf {
    state_dir.join("config.json")
}

fn pid_path(state_dir: &Path) -> PathBuf {
    state_dir.join("daemon.pid")
}

fn load_config_file(state_dir: &Path) -> Option<DaemonConfigFile> {
    let raw = std::fs::read_to_string(config_path(state_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Atomically writes `config.json` with mode `0o600` inside a `0o700` state directory.
fn save_config_file(
    state_dir: &Path,
    cfg: &DaemonConfigFile,
) -> Result<(), Box<dyn std::error::Error>> {
    ensure_private_dir(state_dir)?;
    let path = config_path(state_dir);
    let tmp_path = state_dir.join(format!(".config.{}.tmp", Uuid::now_v7().simple()));
    let data = serde_json::to_string_pretty(cfg)?;

    let write_res: Result<(), Box<dyn std::error::Error>> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, &path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Keep `@path` valid for a daemon that starts in another directory.
fn absolute_key_file(raw: String) -> std::io::Result<String> {
    match raw.strip_prefix('@') {
        Some(path) => Ok(format!("@{}", std::path::absolute(path)?.display())),
        None => Ok(raw),
    }
}

fn load_inline_or_file_json(raw: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let content = if let Some(path) = raw.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|e| format!("cannot read '{path}': {e}"))?
    } else {
        raw.to_owned()
    };
    Ok(serde_json::from_str(&content)?)
}

fn broker_verifier(key: Option<&str>) -> Result<BrokerPqcVerifier, Box<dyn std::error::Error>> {
    match key {
        Some(raw) => Ok(BrokerPqcVerifier::from_json_value(
            &load_inline_or_file_json(raw)?,
        )?),
        None => Ok(BrokerPqcVerifier::empty()),
    }
}

async fn read_bounded_json(
    resp: reqwest::Response,
    label: &str,
) -> Result<serde_json::Value, String> {
    let status = resp.status();
    let bytes =
        cobordum_adapters::ssrf_http::read_bounded_response(resp, MAX_CONTROL_PLANE_JSON_BYTES)
            .await
            .map_err(|e| format!("{label} response read failed: {e}"))?;
    if !status.is_success() {
        let redacted = cobordum_adapters::observability::redact_secrets_for_log(
            &String::from_utf8_lossy(&bytes),
        );
        let snippet: String = redacted.chars().take(1024).collect();
        return Err(format!("{label} returned HTTP {status}: {snippet}"));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("{label} JSON parse error: {e}"))
}

async fn fetch_broker_pqc_keys(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    verifier: &Arc<Mutex<BrokerPqcVerifier>>,
) -> Result<(), String> {
    let url = format!("{base}/pqc/public-keys");
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("failed fetching {url}: {e}"))?;
    let body = read_bounded_json(resp, "GET /pqc/public-keys").await?;
    verifier.lock().await.update_from_json_value(&body)?;
    Ok(())
}

struct DaemonSessionConfig {
    api_url: String,
    token: String,
    state_dir: PathBuf,
    ipc_socket: PathBuf,
    require_pqc_grants: bool,
    broker_pubkey_json: Option<String>,
    ws_connect_timeout: Duration,
}

/// Completes at once when shutdown was requested before this call.
async fn shutdown_requested(shutdown_rx: &mut watch::Receiver<bool>) {
    let _ = shutdown_rx.wait_for(|stop| *stop).await;
}

/// Best effort. The control plane also expires a runtime without heartbeats.
async fn end_runtime(client: &reqwest::Client, base: &str, token: &str, runtime_id: &str) {
    let _ = client
        .post(format!("{base}/daemon/runtimes/{runtime_id}/end"))
        .bearer_auth(token)
        .timeout(END_RUNTIME_TIMEOUT)
        .send()
        .await;
}

/// Bootstraps, refreshes the broker keys and registers `instance_id`.
/// Returns the runtime ID and its heartbeat interval.
async fn register_runtime(
    cfg: &DaemonSessionConfig,
    client: &reqwest::Client,
    verifier: &Arc<Mutex<BrokerPqcVerifier>>,
    base: &str,
    instance_id: Uuid,
) -> Result<(String, u64), Box<dyn std::error::Error>> {
    // 1. Bootstrap (bounded 1 MiB JSON read)
    let boot_http = client
        .post(format!("{base}/daemon/bootstrap"))
        .bearer_auth(&cfg.token)
        .send()
        .await?;
    let boot_resp = read_bounded_json(boot_http, "POST /daemon/bootstrap")
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    tracing::info!(bootstrap = %boot_resp, "daemon bootstrap succeeded");

    // 2. Refresh broker PQC public keys (treat bootstrap-embedded keys as sufficient if endpoint transiently fails)
    if cfg.broker_pubkey_json.is_none() {
        if let Some(pqc) = boot_resp.get("pqc_public_keys") {
            let _ = verifier.lock().await.update_from_json_value(pqc);
        }
        if let Err(err) = fetch_broker_pqc_keys(client, base, &cfg.token, verifier).await {
            let has_keys = verifier.lock().await.has_key_material();
            if cfg.require_pqc_grants && !has_keys {
                return Err(
                    format!("unable to fetch required broker PQC public keys: {err}").into(),
                );
            }
            tracing::warn!(
                error = %err,
                bootstrap_keys_available = has_keys,
                "could not refresh broker PQC public keys from /pqc/public-keys"
            );
        }
    }

    // 3. Register Runtime (bounded 1 MiB JSON read)
    let reg_http = client
        .post(format!("{base}/daemon/runtimes"))
        .bearer_auth(&cfg.token)
        .json(&serde_json::json!({
            "daemon_instance_id": instance_id,
            "daemon_version": env!("CARGO_PKG_VERSION"),
            "observed_platform": {
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
            },
            "processes": [],
        }))
        .send()
        .await?;
    let reg_resp = read_bounded_json(reg_http, "POST /daemon/runtimes")
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let runtime_id = reg_resp
        .pointer("/runtime/id")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing runtime.id from registration response")?
        .to_owned();
    let initial_hb_ms = reg_resp
        .pointer("/runtime/next_heartbeat_after_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(DEFAULT_HEARTBEAT_MS)
        .clamp(2_000, 120_000);
    tracing::info!(runtime_id = %runtime_id, "daemon runtime registered");
    Ok((runtime_id, initial_hb_ms))
}

/// Runs a single connected daemon session (bootstrap -> register -> WS loop).
/// Returns `Ok(true)` if graceful shutdown (`SIGINT`/`SIGTERM`) was requested, `Ok(false)` to reconnect.
async fn run_single_ws_session(
    cfg: &DaemonSessionConfig,
    client: &reqwest::Client,
    verifier: &Arc<Mutex<BrokerPqcVerifier>>,
    supervisor: &ProcessSupervisor,
    ws_out_tx_slot: &Arc<Mutex<Option<mpsc::Sender<WsOutbound>>>>,
    pending_tool_calls: &PendingToolCalls,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let base = cfg.api_url.trim_end_matches('/');

    // Setup waits on the network. A shutdown must interrupt every step of it.
    let instance_id = Uuid::now_v7();
    let (runtime_id, initial_hb_ms) = tokio::select! {
        biased;
        () = shutdown_requested(shutdown_rx) => return Ok(true),
        registered = register_runtime(cfg, client, verifier, base, instance_id) => registered?,
    };

    // 4. Connect Outbound WebSocket + spawn dedicated writer task (eliminates select! self-deadlock)
    let ws_url = format!(
        "{}/daemon/runtimes/{runtime_id}/socket",
        base.replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1)
    );
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
        ws_url.as_str(),
    )?;
    req.headers_mut()
        .insert("Authorization", format!("Bearer {}", cfg.token).parse()?);
    let limits = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(DAEMON_MAX_MESSAGE_BYTES))
        .max_frame_size(Some(DAEMON_MAX_MESSAGE_BYTES));
    let connect = tokio::time::timeout(
        cfg.ws_connect_timeout,
        tokio_tungstenite::connect_async_with_config(req, Some(limits), false),
    );
    let (ws_stream, _) = tokio::select! {
        biased;
        () = shutdown_requested(shutdown_rx) => {
            end_runtime(client, base, &cfg.token, &runtime_id).await;
            return Ok(true);
        }
        connected = connect => connected.map_err(|_| "daemon WebSocket handshake timed out")??,
    };
    let (mut ws_write, mut ws_read) = ws_stream.split();
    tracing::info!(ws_url = %ws_url, "daemon outbound WebSocket connected");

    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<WsOutbound>(WS_OUTBOX_CAPACITY);
    let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<String>();

    let mut writer_handle = tokio::spawn(async move {
        while let Some(item) = ws_out_rx.recv().await {
            let wire_msg = match item {
                WsOutbound::Protocol(proto) => match serde_json::to_string(&proto) {
                    Ok(raw) if raw.len() <= DAEMON_MAX_MESSAGE_BYTES => Message::Text(raw.into()),
                    Ok(_) => {
                        let _ = writer_done_tx.send("daemon frame exceeded 1 MiB".to_owned());
                        return;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed serializing outbound DaemonWsMessage");
                        continue;
                    }
                },
                WsOutbound::Pong(p) => Message::Pong(p),
                WsOutbound::Close => {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        ws_write.send(Message::Close(None)),
                    )
                    .await;
                    let _ = writer_done_tx.send("closed gracefully".to_owned());
                    return;
                }
            };
            match tokio::time::timeout(
                Duration::from_secs(WS_SEND_TIMEOUT_SECS),
                ws_write.send(wire_msg),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let _ = writer_done_tx.send(format!("WS send failed: {e}"));
                    return;
                }
                Err(_) => {
                    let _ = writer_done_tx
                        .send(format!("WS send timed out after {WS_SEND_TIMEOUT_SECS}s"));
                    return;
                }
            }
        }
        let _ = writer_done_tx.send("outbound channel closed".to_owned());
    });

    {
        *ws_out_tx_slot.lock().await = Some(ws_out_tx.clone());
    }

    let mut heartbeat_ms = initial_hb_ms;
    let mut hb_interval = tokio::time::interval(Duration::from_millis(heartbeat_ms));
    let mut last_heartbeat_ack = Instant::now();
    let mut graceful_shutdown = false;

    loop {
        tokio::select! {
            () = shutdown_requested(shutdown_rx) => {
                tracing::info!("daemon shutting down gracefully");
                graceful_shutdown = true;
                supervisor.terminate_all().await;
                end_runtime(client, base, &cfg.token, &runtime_id).await;
                let _ = ws_out_tx.try_send(WsOutbound::Close);
                break;
            }
            writer_res = &mut writer_done_rx => {
                let reason = writer_res.unwrap_or_else(|_| "writer task exited".to_owned());
                tracing::warn!(reason = %reason, "daemon WS writer stopped; reconnecting");
                break;
            }
            _ = hb_interval.tick() => {
                let stale_threshold = Duration::from_millis(heartbeat_ms.saturating_mul(3).max(30_000));
                if last_heartbeat_ack.elapsed() > stale_threshold {
                    tracing::warn!("heartbeat ack stale; disconnecting to reconnect");
                    break;
                }
                let hb = DaemonWsMessage::Heartbeat {
                    daemon_instance_id: instance_id,
                    observed_platform: Some(serde_json::json!({
                        "os": std::env::consts::OS,
                        "arch": std::env::consts::ARCH,
                    })),
                };
                if ws_out_tx.try_send(WsOutbound::Protocol(hb)).is_err() {
                    tracing::warn!("outbound WS queue full or closed during heartbeat; reconnecting");
                    break;
                }
            }
            ws_item = ws_read.next() => {
                match ws_item {
                    None => {
                        tracing::warn!("daemon WebSocket stream ended (EOF); reconnecting");
                        break;
                    }
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "daemon WebSocket read error; reconnecting");
                        break;
                    }
                    Some(Ok(Message::Close(_))) => {
                        tracing::info!("daemon WebSocket closed by server; reconnecting");
                        break;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws_out_tx.try_send(WsOutbound::Pong(p));
                    }
                    Some(Ok(Message::Text(txt))) => {
                        let Ok(parsed) = serde_json::from_str::<DaemonWsMessage>(&txt) else {
                            tracing::warn!("ignoring unparseable daemon WS frame");
                            continue;
                        };
                        match parsed {
                            DaemonWsMessage::HeartbeatAck { next_heartbeat_after_ms } => {
                                last_heartbeat_ack = Instant::now();
                                let next_ms = next_heartbeat_after_ms.clamp(2_000, 120_000);
                                if next_ms != heartbeat_ms {
                                    heartbeat_ms = next_ms;
                                    hb_interval = tokio::time::interval(Duration::from_millis(heartbeat_ms));
                                    hb_interval.reset();
                                }
                            }
                            DaemonWsMessage::ProcessOffer {
                                process_id,
                                execution_spec,
                                cwd,
                                env,
                                wait_ms: _,
                                timeout_seconds,
                                execution_grant,
                            } => {
                                let verify_res = verifier.lock().await.verify_process_grant(
                                    execution_grant.as_ref(),
                                    &execution_spec,
                                    cwd.as_deref(),
                                    env.as_ref(),
                                    cfg.require_pqc_grants,
                                );
                                if let Err(reason) = verify_res {
                                    tracing::warn!(process_id = %process_id, reason = %reason, "rejected ProcessOffer grant");
                                    let report = finished_report(process_id, "denied", -1, reason);
                                    if ws_out_tx.try_send(WsOutbound::Protocol(report)).is_err() { break; }
                                    continue;
                                }
                                let allow_signed_path = execution_grant.is_some()
                                    && execution_spec.get("execution_intent").is_some();
                                match supervisor
                                    .spawn_process(
                                        process_id,
                                        execution_spec,
                                        cwd,
                                        env,
                                        allow_signed_path,
                                        timeout_seconds,
                                        cfg.ipc_socket.clone(),
                                        ws_out_tx.clone(),
                                    )
                                    .await
                                {
                                    Ok(()) => {}
                                    Err(error) => {
                                        let reply = if error.starts_with("duplicate active") {
                                            DaemonWsMessage::Error { error_code: Some("duplicate_process".to_owned()),
                                                error, process_id: Some(process_id), process_action_id: None }
                                        } else {
                                            finished_report(process_id, "failed", -1, error)
                                        };
                                        if ws_out_tx.try_send(WsOutbound::Protocol(reply)).is_err() { break; }
                                    }
                                }
                            }
                            DaemonWsMessage::ProcessTerminate { process_id } => {
                                if !supervisor.terminate(process_id).await {
                                    let reply = DaemonWsMessage::Error {
                                        error_code: Some("process_not_running".to_owned()),
                                        error: "process already exited or not found".to_owned(),
                                        process_id: Some(process_id), process_action_id: None,
                                    };
                                    if ws_out_tx.try_send(WsOutbound::Protocol(reply)).is_err() { break; }
                                }
                            }
                            DaemonWsMessage::ActionOffer {
                                process_id, process_action_id, action_kind, seq, payload,
                            } => {
                                if ws_out_tx.try_send(WsOutbound::Protocol(DaemonWsMessage::ActionAccept {
                                    process_id, process_action_id,
                                })).is_err() { break; }
                                let action_res = match ProcessAction::from_wire(&action_kind, &payload) {
                                    Ok(action) if process_action_id.kind() == IdKind::ProcessAction && seq > 0 =>
                                        supervisor.apply(process_id, action).await,
                                    Ok(_) => Err("invalid process action id or sequence".to_owned()),
                                    Err(error) => Err(error),
                                };
                                let ev = match action_res {
                                    Ok(()) => serde_json::json!({
                                        "kind": "action_completed",
                                        "process_id": process_id,
                                        "process_action_id": process_action_id,
                                        "seq": seq,
                                        "state": "succeeded",
                                    }),
                                    Err(err) => serde_json::json!({
                                        "kind": "action_completed",
                                        "process_id": process_id,
                                        "process_action_id": process_action_id,
                                        "seq": seq,
                                        "state": "failed",
                                        "error": err,
                                    }),
                                };
                                if ws_out_tx.try_send(WsOutbound::Protocol(
                                    DaemonWsMessage::Report { report_id: Uuid::now_v7(), event: ev },
                                )).is_err() { break; }
                            }
                            DaemonWsMessage::SkillOffer {
                                request_id,
                                skill_id,
                                revision_id,
                                download_token,
                                download_expires_at,
                                digest,
                            } => {
                                let c = client.clone();
                                let b = base.to_owned();
                                let tok = cfg.token.clone();
                                let sd = cfg.state_dir.clone();
                                let out_tx = ws_out_tx.clone();
                                tokio::spawn(async move {
                                    handle_skill_offer(
                                        c,
                                        b,
                                        tok,
                                        sd,
                                        request_id,
                                        skill_id,
                                        revision_id,
                                        download_token,
                                        download_expires_at,
                                        digest,
                                        out_tx,
                                    )
                                    .await;
                                });
                            }
                            DaemonWsMessage::ToolCallReport {
                                process_id,
                                ref key,
                                ..
                            } => {
                                let waiter = pending_tool_calls
                                    .lock()
                                    .await
                                    .remove(&(process_id, key.clone()));
                                if let Some(tx) = waiter {
                                    let _ = tx.send(parsed);
                                }
                            }
                            DaemonWsMessage::RuntimeEnded { error_code, error } => {
                                tracing::warn!(
                                    error_code = ?error_code,
                                    error = ?error,
                                    "control plane ended daemon runtime; reconnecting"
                                );
                                break;
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    // Disconnect cleanup: clear active WS sender, wait briefly for writer task, fail in-flight IPC waiters.
    {
        *ws_out_tx_slot.lock().await = None;
        pending_tool_calls.lock().await.clear();
    }
    supervisor.terminate_all().await;
    drop(ws_out_tx);
    if tokio::time::timeout(Duration::from_secs(2), &mut writer_handle)
        .await
        .is_err()
    {
        writer_handle.abort();
    }
    Ok(graceful_shutdown)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_daemon_loop(cfg: DaemonSessionConfig) -> Result<(), Box<dyn std::error::Error>> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });
    run_daemon_until(cfg, shutdown_rx).await
}

async fn run_daemon_until(
    cfg: DaemonSessionConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    ensure_private_dir(&cfg.state_dir)?;
    // Held until this function returns, and released by the kernel after a
    // crash. Nothing below may touch the PID file or socket without it.
    let instance = instance::claim(&cfg.state_dir, &cfg.ipc_socket).await?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    let verifier = broker_verifier(cfg.broker_pubkey_json.as_deref())?;
    let verifier = Arc::new(Mutex::new(verifier));

    let supervisor = ProcessSupervisor::new();
    let ws_out_tx_slot: Arc<Mutex<Option<mpsc::Sender<WsOutbound>>>> = Arc::new(Mutex::new(None));
    let pending_tool_calls: PendingToolCalls = Arc::new(Mutex::new(HashMap::new()));

    #[cfg(unix)]
    spawn_ipc_server(
        cfg.ipc_socket.clone(),
        &cfg.state_dir,
        Arc::clone(&ws_out_tx_slot),
        Arc::clone(&pending_tool_calls),
        shutdown_rx.clone(),
    )
    .await?;
    instance.publish_pid()?;

    let mut backoff_secs = MIN_RECONNECT_BACKOFF_SECS;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let session_started = Instant::now();
        match run_single_ws_session(
            &cfg,
            &client,
            &verifier,
            &supervisor,
            &ws_out_tx_slot,
            &pending_tool_calls,
            &mut shutdown_rx,
        )
        .await
        {
            Ok(true) => break,
            Ok(false) => {
                if session_started.elapsed() > Duration::from_secs(10) {
                    backoff_secs = MIN_RECONNECT_BACKOFF_SECS;
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, backoff_secs, "daemon session failed; retrying after backoff");
            }
        }

        let sleep = tokio::time::sleep(Duration::from_secs(backoff_secs));
        tokio::pin!(sleep);
        tokio::select! {
            _ = &mut sleep => {}
            () = shutdown_requested(&mut shutdown_rx) => break,
        }
        backoff_secs = (backoff_secs.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_SECS);
    }

    supervisor.terminate_all().await;
    let _ = std::fs::remove_file(&cfg.ipc_socket);
    Ok(())
}

#[cfg(unix)]
async fn invoke_ipc_tool_call(
    ipc_socket: &Path,
    tool: &str,
    input_json_str: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let input: serde_json::Value = serde_json::from_str(input_json_str)
        .map_err(|e| format!("invalid JSON for tool input: {e}"))?;
    let process_id = std::env::var("COBORDUM_PROCESS_ID")
        .ok()
        .and_then(|s| PublicId::parse_any(&s).ok())
        .unwrap_or_else(|| PublicId::new(IdKind::Process));

    let req = IpcToolCallRequest {
        process_id,
        key: Uuid::now_v7().to_string(),
        name: tool.to_owned(),
        input,
    };
    let mut stream = tokio::net::UnixStream::connect(ipc_socket)
        .await
        .map_err(|e| {
            format!(
                "failed to connect to daemon IPC socket '{}': {e}",
                ipc_socket.display()
            )
        })?;
    let line = format!("{}\n", serde_json::to_string(&req)?);
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream.take(DAEMON_MAX_MESSAGE_BYTES as u64));
    let mut resp_line = String::new();
    let n = tokio::time::timeout(
        Duration::from_secs(IPC_CALL_TIMEOUT_SECS + 5),
        reader.read_line(&mut resp_line),
    )
    .await
    .map_err(|_| "timed out waiting for daemon IPC tool call response")??;
    if n == 0 {
        return Err("daemon IPC socket closed before returning ToolCallReport".into());
    }
    Ok(resp_line.trim().to_owned())
}

#[cfg(not(unix))]
async fn invoke_ipc_tool_call(
    _ipc_socket: &Path,
    _tool: &str,
    _input_json_str: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    Err("local Unix domain socket IPC is only supported on Unix platforms".into())
}

async fn call_tool(
    ipc_socket: &Path,
    tool: &str,
    input: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = invoke_ipc_tool_call(ipc_socket, tool, input).await?;
    println!("{response}");
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&response)
        && val
            .pointer("/payload/state")
            .or_else(|| val.get("state"))
            .and_then(serde_json::Value::as_str)
            == Some("failed")
    {
        return Err(format!("tool call '{tool}' failed: {response}").into());
    }
    Ok(())
}

/// The API URL, grant requirement and broker key. What the caller omits comes
/// from the installed configuration, so an upgrade cannot drop it silently.
fn connection_settings(
    cli: &DaemonCli,
    saved: Option<&DaemonConfigFile>,
) -> (String, bool, Option<String>) {
    (
        cli.api_url
            .clone()
            .or_else(|| saved.map(|saved| saved.api_url.clone()))
            .unwrap_or_else(|| DEFAULT_API_URL.to_owned()),
        cli.require_pqc_grants
            .unwrap_or_else(|| saved.is_some_and(|saved| saved.require_pqc_grants)),
        cli.broker_pubkey_json
            .clone()
            .or_else(|| saved.and_then(|saved| saved.broker_pubkey_json.clone())),
    )
}

/// Where the running daemon listens: on the saved socket, whatever this
/// command line says, or on the given one if it was never installed.
async fn running_socket(
    state_dir: &Path,
    saved: Option<&DaemonConfigFile>,
    given: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let saved = saved
        .and_then(|saved| saved.ipc_socket.as_ref())
        .map_or_else(|| state_dir.join("daemon.sock"), PathBuf::from);
    let elsewhere = instance::find(state_dir, &saved).await?.is_none()
        && instance::find(state_dir, given).await?.is_some();
    Ok(if elsewhere { given.to_owned() } else { saved })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Subcommands print JSON on stdout.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    let args = DaemonCli::command().get_matches();
    let cli = DaemonCli::from_arg_matches(&args)?;
    let command = cli
        .command
        .clone()
        .unwrap_or(DaemonCommand::Start { no_service: true });
    // Supervised commands get the socket path but no HOME.
    if let DaemonCommand::Call { tool, input } = &command
        && let Some(socket) = &cli.ipc_socket
    {
        return call_tool(socket, tool, input).await;
    }
    let state_dir = resolve_state_dir(&cli)?;
    let saved_cfg = load_config_file(&state_dir);
    // `install` saves this path, which must work from any directory.
    let ipc_socket = std::path::absolute(resolve_ipc_socket(&cli, &state_dir, saved_cfg.as_ref()))?;

    match command {
        DaemonCommand::Start { .. } => {
            let token = cli
                .machine_token
                .clone()
                .or_else(|| saved_cfg.as_ref().map(|c| c.machine_token.clone()))
                .filter(|t| !t.trim().is_empty())
                .ok_or(
                    "COBORDUM_MACHINE_TOKEN (or installed config.json) is required to start daemon",
                )?;
            let (api_url, require_pqc_grants, broker_pubkey_json) =
                connection_settings(&cli, saved_cfg.as_ref());

            run_daemon_loop(DaemonSessionConfig {
                api_url,
                token,
                state_dir,
                ipc_socket,
                require_pqc_grants,
                broker_pubkey_json,
                ws_connect_timeout: WS_CONNECT_TIMEOUT,
            })
            .await?;
        }
        DaemonCommand::Install {
            release_manifest_url,
            no_start,
        } => {
            let token = cli
                .machine_token
                .clone()
                .or_else(|| saved_cfg.as_ref().map(|c| c.machine_token.clone()))
                .filter(|t| !t.trim().is_empty())
                .ok_or("COBORDUM_MACHINE_TOKEN is required for install")?;
            let (api_url, require_pqc_grants, broker_pubkey_json) =
                connection_settings(&cli, saved_cfg.as_ref());
            let broker_pubkey_json = match broker_pubkey_json {
                Some(raw) => Some(absolute_key_file(raw)?),
                None => None,
            };
            broker_verifier(broker_pubkey_json.as_deref())?;
            let cfg = DaemonConfigFile {
                api_url,
                machine_token: token,
                require_pqc_grants,
                broker_pubkey_json,
                ipc_socket: Some(ipc_socket.display().to_string()),
                release_manifest_url,
            };
            save_config_file(&state_dir, &cfg)?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "installed",
                    "state_dir": state_dir.display().to_string(),
                    "config_file": config_path(&state_dir).display().to_string(),
                    "ipc_socket": ipc_socket.display().to_string(),
                    "api_url": cfg.api_url,
                    "require_pqc_grants": cfg.require_pqc_grants,
                })
            );
            if !no_start {
                let running = running_socket(&state_dir, saved_cfg.as_ref(), &ipc_socket).await?;
                instance::stop(&state_dir, &running).await?;
                let pid = instance::spawn_installed(&state_dir, Vec::new()).await?;
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "started",
                        "pid": pid,
                    })
                );
            }
        }
        DaemonCommand::Stop => {
            let stopped = instance::stop(&state_dir, &ipc_socket).await?;
            println!(
                "{}",
                serde_json::json!({
                    "status": if stopped { "stopped" } else { "not_running" },
                    "state_dir": state_dir.display().to_string(),
                })
            );
        }
        DaemonCommand::Restart => {
            // Check this first: a failed restart must not stop the daemon.
            let installed = saved_cfg.is_some();
            if !installed && cli.machine_token.is_none() {
                return Err(format!(
                    "no daemon config found at '{}'; run `cobordum-daemon install` first",
                    config_path(&state_dir).display()
                )
                .into());
            }
            // An installed daemon ignores the variable, but not the flag.
            let flagged = args.value_source("broker_pubkey_json")
                == Some(clap::parser::ValueSource::CommandLine);
            let key = cli.broker_pubkey_json.as_deref();
            let key = key.filter(|_| flagged || !installed).or_else(|| {
                let saved = saved_cfg.as_ref()?;
                saved.broker_pubkey_json.as_deref()
            });
            broker_verifier(key)?;
            let running = running_socket(&state_dir, saved_cfg.as_ref(), &ipc_socket).await?;
            instance::stop(&state_dir, &running).await?;
            let flags = instance::given_flags(&args);
            let pid = if installed {
                instance::spawn_installed(&state_dir, flags).await?
            } else {
                instance::spawn_detached(&state_dir, flags).await?
            };
            println!(
                "{}",
                serde_json::json!({
                    "status": "restarted",
                    "pid": pid,
                    "state_dir": state_dir.display().to_string(),
                })
            );
        }
        DaemonCommand::Status => {
            let pid = instance::find(&state_dir, &ipc_socket)
                .await?
                .map(|daemon| daemon.pid);
            println!(
                "{}",
                serde_json::json!({
                    "status": if pid.is_some() { "running" } else { "stopped" },
                    "pid": pid,
                    "configured": saved_cfg.is_some(),
                    "api_url": connection_settings(&cli, saved_cfg.as_ref()).0,
                    "ipc_socket": ipc_socket.display().to_string(),
                    "ipc_socket_exists": ipc_socket.exists(),
                    "state_dir": state_dir.display().to_string(),
                })
            );
        }
        DaemonCommand::Uninstall { yes } => {
            if !yes {
                return Err("pass --yes to confirm daemon uninstall".into());
            }
            let _ = instance::stop(&state_dir, &ipc_socket).await?;
            let _ = std::fs::remove_file(config_path(&state_dir));
            let _ = std::fs::remove_file(pid_path(&state_dir));
            let _ = std::fs::remove_file(&ipc_socket);
            let skills_dir = state_dir.join("skills");
            if skills_dir.exists() {
                let _ = std::fs::remove_dir_all(&skills_dir);
            }
            println!(
                "{}",
                serde_json::json!({
                    "status": "uninstalled",
                    "state_dir": state_dir.display().to_string(),
                })
            );
        }
        DaemonCommand::Call { tool, input } => {
            call_tool(&ipc_socket, &tool, &input).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cobordum_domain::sandbox_contract::TaintLevel;
    use cobordum_ports::crypto::PqcSignerPort;

    fn make_intent_and_grant(
        signer: &HybridPqcSigner,
        tool_name: &str,
        capability: Capability,
        command: &str,
        expires_at: DateTime<Utc>,
    ) -> (ExecutionIntent, ExecutionGrant) {
        let intent = ExecutionIntent {
            intent_id: Uuid::now_v7(),
            tool_call_id: PublicId::new(IdKind::ToolCall),
            agent_id: PublicId::new(IdKind::Agent),
            turn_id: PublicId::new(IdKind::AgentTurn),
            tool_name: tool_name.to_owned(),
            capability,
            arguments: serde_json::json!({ "command": command }),
            target_machine_id: Some(PublicId::new(IdKind::Machine)),
            target_memory_store: None,
            taint: TaintLevel::Trusted,
            idempotency_key: "idem-1".to_owned(),
            issued_at: Utc::now(),
        };
        let mut grant = ExecutionGrant {
            grant_id: Uuid::now_v7(),
            contract_id: Uuid::now_v7(),
            contract_digest: "sha3-256:abc".to_owned(),
            intent_id: intent.intent_id,
            intent_hash: intent.canonical_hash(),
            tool_call_id: intent.tool_call_id,
            tool_name: tool_name.to_owned(),
            capability,
            human_approved: true,
            issued_at: Utc::now(),
            expires_at,
            signer_key_id: signer.key_id().to_owned(),
            hybrid_signature_b64: String::new(),
        };
        grant.hybrid_signature_b64 = signer.sign_hybrid(&grant.signing_payload()).unwrap();
        (intent, grant)
    }

    #[test]
    fn broker_pqc_verifier_enforces_capability_allowlist_intent_binding_and_replay() {
        let signer = HybridPqcSigner::generate("broker-key-1").unwrap();
        let pubkeys_json = serde_json::json!({
            "signature": {
                "key_id": signer.key_id(),
                "algorithm": signer.algorithm_name(),
                "public_key_bundle_b64": signer.public_key_bundle_b64(),
            }
        });
        let mut verifier = BrokerPqcVerifier::from_json_value(&pubkeys_json).unwrap();

        let plain_spec = serde_json::json!({ "command": "echo ok" });
        // Missing grant rejected when require_pqc_grants == true, allowed when false
        assert!(
            verifier
                .verify_process_grant(None, &plain_spec, None, None, true)
                .is_err()
        );
        assert!(
            verifier
                .verify_process_grant(None, &plain_spec, None, None, false)
                .is_ok()
        );

        // Valid grant + matching ExecutionIntent succeeds once, then replay is rejected
        let (intent, valid) = make_intent_and_grant(
            &signer,
            "run_command",
            Capability::ShellExec,
            "echo ok",
            Utc::now() + chrono::Duration::seconds(60),
        );
        let valid_spec = serde_json::json!({
            "command": "echo ok",
            "execution_intent": intent,
        });
        let valid_json = serde_json::to_value(&valid).unwrap();
        verifier
            .verify_process_grant(Some(&valid_json), &valid_spec, None, None, true)
            .unwrap();
        let replay_err = verifier
            .verify_process_grant(Some(&valid_json), &valid_spec, None, None, true)
            .unwrap_err();
        assert!(replay_err.contains("replayed"));

        // Missing execution_intent when require_pqc_grants == true MUST be rejected
        let (_, no_intent_grant) = make_intent_and_grant(
            &signer,
            "run_command",
            Capability::ShellExec,
            "echo ok",
            Utc::now() + chrono::Duration::seconds(60),
        );
        assert!(
            verifier
                .verify_process_grant(
                    Some(&serde_json::to_value(&no_intent_grant).unwrap()),
                    &plain_spec,
                    None,
                    None,
                    true,
                )
                .is_err()
        );

        // Command swap attack: grant signed for `echo safe`, spec attempts `rm -rf /` -> REJECTED!
        let (safe_intent, safe_grant) = make_intent_and_grant(
            &signer,
            "run_command",
            Capability::ShellExec,
            "echo safe",
            Utc::now() + chrono::Duration::seconds(60),
        );
        let swapped_spec = serde_json::json!({
            "command": "rm -rf /",
            "execution_intent": safe_intent,
        });
        let swap_err = verifier
            .verify_process_grant(
                Some(&serde_json::to_value(&safe_grant).unwrap()),
                &swapped_spec,
                None,
                None,
                true,
            )
            .unwrap_err();
        assert!(swap_err.contains("does not match"));

        // LD_PRELOAD, PATH injection, unexpected cwd, and mismatched shell are ALL rejected!
        let (env_intent, env_grant) = make_intent_and_grant(
            &signer,
            "run_command",
            Capability::ShellExec,
            "echo ok",
            Utc::now() + chrono::Duration::seconds(60),
        );
        let env_spec = serde_json::json!({
            "command": "echo ok",
            "execution_intent": env_intent,
        });
        let env_grant_val = serde_json::to_value(&env_grant).unwrap();

        let ld_err = verifier
            .verify_process_grant(
                Some(&env_grant_val),
                &env_spec,
                None,
                Some(&serde_json::json!({ "LD_PRELOAD": "/tmp/evil.so" })),
                true,
            )
            .unwrap_err();
        assert!(ld_err.contains("forbidden loader/shell-injection"));

        let path_err = verifier
            .verify_process_grant(
                Some(&env_grant_val),
                &env_spec,
                None,
                Some(&serde_json::json!({ "PATH": "/tmp/hijack" })),
                true,
            )
            .unwrap_err();
        assert!(path_err.contains("does not match"));

        let cwd_err = verifier
            .verify_process_grant(Some(&env_grant_val), &env_spec, Some("/etc"), None, true)
            .unwrap_err();
        assert!(cwd_err.contains("cwd"));

        let mut bash_spec = env_spec.clone();
        bash_spec["shell"] = serde_json::json!("bash");
        let shell_err = verifier
            .verify_process_grant(Some(&env_grant_val), &bash_spec, None, None, true)
            .unwrap_err();
        assert!(shell_err.contains("shell"));

        // Non-shell capability (e.g. MemoryRead) MUST be rejected even if execution_spec sets tool_name!
        let (mem_intent, mem_grant) = make_intent_and_grant(
            &signer,
            "read_memory_file",
            Capability::MemoryRead,
            "echo hi",
            Utc::now() + chrono::Duration::seconds(60),
        );
        let mem_spec = serde_json::json!({
            "tool_name": "read_memory_file",
            "command": "echo hi",
            "execution_intent": mem_intent,
        });
        assert!(
            verifier
                .verify_process_grant(
                    Some(&serde_json::to_value(&mem_grant).unwrap()),
                    &mem_spec,
                    None,
                    None,
                    true,
                )
                .is_err()
        );

        // Expired grant rejected
        let (exp_intent, expired) = make_intent_and_grant(
            &signer,
            "run_command",
            Capability::ShellExec,
            "echo ok",
            Utc::now() - chrono::Duration::seconds(5),
        );
        let exp_spec = serde_json::json!({
            "command": "echo ok",
            "execution_intent": exp_intent,
        });
        assert!(
            verifier
                .verify_process_grant(
                    Some(&serde_json::to_value(&expired).unwrap()),
                    &exp_spec,
                    None,
                    None,
                    true,
                )
                .is_err()
        );
    }

    #[tokio::test]
    async fn process_supervisor_protects_daemon_env_rejects_duplicates_and_terminates() {
        let tmp = tempfile::tempdir().unwrap();
        let supervisor = ProcessSupervisor::new();
        let (tx, mut rx) = mpsc::channel(16);
        let pid = PublicId::new(IdKind::Process);
        let expected_sock = tmp.path().join("daemon.sock");

        // Attempt to clobber COBORDUM_PROCESS_ID, COBORDUM_DAEMON_IPC_SOCK, LD_PRELOAD, and PATH via user env
        let echo_cmd = if cfg!(windows) {
            "echo %TEST_DAEMON_VAR%:%COBORDUM_PROCESS_ID%:%COBORDUM_DAEMON_IPC_SOCK%:%LD_PRELOAD%:%PATH%"
        } else {
            "echo $TEST_DAEMON_VAR:$COBORDUM_PROCESS_ID:$COBORDUM_DAEMON_IPC_SOCK:$LD_PRELOAD:$PATH"
        };
        supervisor
            .spawn_process(
                pid,
                serde_json::json!({
                    "command": echo_cmd
                }),
                Some(tmp.path().display().to_string()),
                Some(serde_json::json!({
                    "TEST_DAEMON_VAR": "pqc_ok",
                    "COBORDUM_PROCESS_ID": "spoofed_id",
                    "COBORDUM_DAEMON_IPC_SOCK": "/tmp/spoofed.sock",
                    "LD_PRELOAD": "/tmp/evil.so",
                    "PATH": "/tmp/hijack",
                })),
                false,
                10,
                expected_sock.clone(),
                tx.clone(),
            )
            .await
            .unwrap();

        assert!(
            matches!(rx.recv().await, Some(WsOutbound::Protocol(DaemonWsMessage::ProcessAccept {process_id})) if process_id == pid)
        );
        let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let WsOutbound::Protocol(DaemonWsMessage::Report { event, .. }) = msg else {
            panic!("expected Report message");
        };
        assert_eq!(event["state"], "exited");
        assert_eq!(event["exit_code"], 0);
        let out = event["output"].as_str().unwrap();
        assert!(out.contains(&format!(
            "pqc_ok:{}:{}:",
            pid.encode(),
            expected_sock.display()
        )));
        assert!(!out.contains("/tmp/evil.so"));
        assert!(!out.contains("/tmp/hijack"));

        // Long-running process: verify duplicate process_id rejection AND immediate terminate
        let sleep_spec = if cfg!(windows) {
            serde_json::json!({ "shell": "powershell", "command": "Start-Sleep -Seconds 30" })
        } else {
            serde_json::json!({ "command": "sleep 30" })
        };
        let pid2 = PublicId::new(IdKind::Process);
        supervisor
            .spawn_process(
                pid2,
                sleep_spec,
                None,
                None,
                false,
                30,
                expected_sock.clone(),
                tx.clone(),
            )
            .await
            .unwrap();
        assert!(
            supervisor
                .spawn_process(
                    pid2,
                    serde_json::json!({ "command": "echo dup" }),
                    None,
                    None,
                    false,
                    10,
                    expected_sock,
                    tx,
                )
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(supervisor.terminate(pid2).await);

        assert!(
            matches!(rx.recv().await, Some(WsOutbound::Protocol(DaemonWsMessage::ProcessAccept {process_id})) if process_id == pid2)
        );
        let msg2 = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let WsOutbound::Protocol(DaemonWsMessage::Report { event: ev2, .. }) = msg2 else {
            panic!("expected Report message for terminated proc");
        };
        assert_eq!(ev2["state"], "killed");
        assert_eq!(ev2["exit_code"], -1);
    }

    #[test]
    fn omitted_connection_settings_come_from_the_installed_config() {
        let saved = DaemonConfigFile {
            api_url: "https://cp.example/api/v1".to_owned(),
            machine_token: "cbdm_tok".to_owned(),
            require_pqc_grants: true,
            broker_pubkey_json: Some("{}".to_owned()),
            ipc_socket: None,
            release_manifest_url: None,
        };
        let settings = |args: &[&str], saved| {
            let cli = DaemonCli::try_parse_from(
                [&["cobordum-daemon"], args, &["install", "--no-start"]].concat(),
            )
            .unwrap();
            connection_settings(&cli, saved)
        };
        let installed = (saved.api_url.clone(), true, Some("{}".to_owned()));
        assert_eq!(settings(&[], Some(&saved)), installed);
        assert!(settings(&["--require-pqc-grants"], None).1);
        assert_eq!(
            settings(&[], None),
            (DEFAULT_API_URL.to_owned(), false, None)
        );
        let local = format!("--api-url={DEFAULT_API_URL}");
        assert_eq!(settings(&[&local], Some(&saved)).0, DEFAULT_API_URL);
        let changed = ["--api-url=https://new/api/v1", "--require-pqc-grants=false"];
        let (api_url, required, _) = settings(&changed, Some(&saved));
        assert_eq!((api_url.as_str(), required), ("https://new/api/v1", false));
    }

    #[test]
    fn skill_digest_and_atomic_private_config_persistence() {
        let content = b"---\nname: test\n---\n# Skill";
        let mut h2 = Sha256::new();
        h2.update(content);
        let d2 = format!("sha256:{}", hex::encode(h2.finalize()));
        verify_skill_digest(content, &d2).unwrap();
        assert!(verify_skill_digest(b"tampered", &d2).is_err());

        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("private-state");
        let cfg = DaemonConfigFile {
            api_url: "https://cp.cobordum.dev/api/v1".to_owned(),
            machine_token: "cbdm_tok".to_owned(),
            require_pqc_grants: true,
            broker_pubkey_json: None,
            ipc_socket: None,
            release_manifest_url: None,
        };
        save_config_file(&state, &cfg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&state).unwrap().permissions().mode() & 0o777;
            let cfg_mode = std::fs::metadata(config_path(&state))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(cfg_mode, 0o600);
        }
        let loaded = load_config_file(&state).unwrap();
        assert_eq!(loaded.machine_token, "cbdm_tok");
        assert!(loaded.require_pqc_grants);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_ipc_bridges_tool_call_and_rejects_duplicate_inflight_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let shared_parent = tmp.path().join("shared_run");
        std::fs::create_dir(&shared_parent).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shared_parent, std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let state_dir = tmp.path().join("state");
        let sock = shared_parent.join("test-daemon.sock");
        let (ws_tx, mut ws_rx) = mpsc::channel(8);
        let ws_slot = Arc::new(Mutex::new(Some(ws_tx)));
        let pending: PendingToolCalls = Arc::new(Mutex::new(HashMap::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        spawn_ipc_server(
            sock.clone(),
            &state_dir,
            ws_slot,
            Arc::clone(&pending),
            shutdown_rx,
        )
        .await
        .unwrap();

        // Pre-existing shared parent directory MUST NOT be chmod'd to 0o700; socket itself IS 0o600!
        {
            use std::os::unix::fs::PermissionsExt;
            let parent_mode = std::fs::metadata(&shared_parent)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(parent_mode, 0o755);
            assert_eq!(sock_mode, 0o600);
        }

        let pending_clone = Arc::clone(&pending);
        let responder = tokio::spawn(async move {
            if let Some(WsOutbound::Protocol(DaemonWsMessage::ToolCallOffer {
                process_id,
                key,
                name,
                ..
            })) = ws_rx.recv().await
            {
                assert_eq!(name, "get_time");
                if let Some(tx) = pending_clone
                    .lock()
                    .await
                    .remove(&(process_id, key.clone()))
                {
                    let _ = tx.send(DaemonWsMessage::ToolCallReport {
                        process_id,
                        key,
                        tool_call_id: None,
                        state: "completed".to_owned(),
                        outcome: Some("succeeded".to_owned()),
                        content: Some(serde_json::json!({"utc": "2026-12-21T00:00:00Z"})),
                        error_code: None,
                        error: None,
                    });
                }
            }
        });

        let resp_str = invoke_ipc_tool_call(&sock, "get_time", "{}").await.unwrap();
        responder.await.unwrap();

        let resp_val: serde_json::Value = serde_json::from_str(&resp_str).unwrap();
        assert_eq!(resp_val["type"], "tool_call_report");
        assert_eq!(resp_val["payload"]["state"], "completed");
        assert_eq!(
            resp_val["payload"]["content"]["utc"],
            "2026-12-21T00:00:00Z"
        );

        // Verify duplicate in-flight key is rejected rather than overwriting an active waiter
        let dup_pid = PublicId::new(IdKind::Process);
        let (held_tx, _held_rx) = oneshot::channel();
        pending
            .lock()
            .await
            .insert((dup_pid, "dup-key-1".to_owned()), held_tx);
        let mut s = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let req = serde_json::to_string(&IpcToolCallRequest {
            process_id: dup_pid,
            key: "dup-key-1".to_owned(),
            name: "get_time".to_owned(),
            input: serde_json::json!({}),
        })
        .unwrap();
        s.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        let mut reader = BufReader::new(s);
        let mut dup_resp = String::new();
        reader.read_line(&mut dup_resp).await.unwrap();
        let dup_val: serde_json::Value = serde_json::from_str(dup_resp.trim()).unwrap();
        assert_eq!(dup_val["error_code"], "duplicate_key");

        let _ = shutdown_tx.send(true);
    }

    /// A control plane that accepts requests to `stalled` and never answers.
    async fn stalling_control_plane(stalled: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let log = Arc::clone(&log);
            async move {
                log.lock().await.push(uri.path().to_owned());
                if uri.path().ends_with(stalled) {
                    std::future::pending::<()>().await;
                }
                axum::Json(serde_json::json!({"runtime": {"id": "r1"}}))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (url, seen)
    }

    async fn wait_for_requests(seen: &Mutex<Vec<String>>, suffix: &str, count: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while seen
                .lock()
                .await
                .iter()
                .filter(|p| p.ends_with(suffix))
                .count()
                < count
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    fn session_config(
        api_url: String,
        dir: &Path,
        ws_connect_timeout: Duration,
    ) -> DaemonSessionConfig {
        DaemonSessionConfig {
            api_url,
            token: "cbdm_tok".to_owned(),
            state_dir: dir.to_owned(),
            ipc_socket: dir.join("daemon.sock"),
            require_pqc_grants: false,
            broker_pubkey_json: None,
            ws_connect_timeout,
        }
    }

    #[tokio::test]
    async fn stalled_websocket_handshake_times_out_and_is_retried() {
        let tmp = tempfile::tempdir().unwrap();
        let (url, seen) = stalling_control_plane("/socket").await;
        let (_stop, stop_rx) = watch::channel(false);
        let cfg = session_config(url, tmp.path(), Duration::from_millis(100));
        tokio::select! {
            result = run_daemon_until(cfg, stop_rx) => panic!("daemon stopped: {result:?}"),
            () = wait_for_requests(&seen, "/socket", 2) => {}
        }
    }

    #[tokio::test]
    async fn shutdown_interrupts_a_stalled_session_setup() {
        for stalled in ["/daemon/bootstrap", "/daemon/runtimes", "/socket"] {
            let tmp = tempfile::tempdir().unwrap();
            let (url, seen) = stalling_control_plane(stalled).await;
            let (stop, stop_rx) = watch::channel(false);
            let cfg = session_config(url, tmp.path(), WS_CONNECT_TIMEOUT);
            let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(run_daemon_until(cfg, stop_rx), async {
                    wait_for_requests(&seen, stalled, 1).await;
                    stop.send(true).unwrap();
                })
            })
            .await
            .unwrap_or_else(|_| panic!("shutdown ignored while {stalled} stalls"));
            result.unwrap();
            let ended = seen.lock().await.iter().any(|p| p.ends_with("/end"));
            assert_eq!(ended, stalled == "/socket");
        }
    }

    #[tokio::test]
    async fn second_daemon_on_one_state_dir_is_refused_and_leaves_the_first_intact() {
        let tmp = tempfile::tempdir().unwrap();
        let (url, seen) = stalling_control_plane("/socket").await;
        let (stop, stop_rx) = watch::channel(false);
        let cfg = || session_config(url.clone(), tmp.path(), WS_CONNECT_TIMEOUT);
        let first = run_daemon_until(cfg(), stop_rx.clone());
        let second = async {
            wait_for_requests(&seen, "/socket", 1).await;
            let pid = std::fs::read_to_string(pid_path(tmp.path())).unwrap();
            let error = run_daemon_until(cfg(), stop_rx).await.unwrap_err();
            assert!(error.to_string().contains("already running"), "{error}");
            assert_eq!(std::fs::read_to_string(pid_path(tmp.path())).unwrap(), pid);
            #[cfg(unix)]
            tokio::net::UnixStream::connect(tmp.path().join("daemon.sock"))
                .await
                .unwrap();
            stop.send(true).unwrap();
        };
        let (result, ()) = tokio::join!(first, second);
        result.unwrap();
        assert!(!pid_path(tmp.path()).exists());
    }

    #[tokio::test]
    async fn skill_offer_uses_header_only_token_query_params_and_gzip_atomic_write() {
        use wiremock::matchers::{header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let signer = HybridPqcSigner::generate("broker-k2").unwrap();
        Mock::given(method("GET"))
            .and(path("/pqc/public-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "signature": {
                    "key_id": signer.key_id(),
                    "algorithm": signer.algorithm_name(),
                    "public_key_bundle_b64": signer.public_key_bundle_b64(),
                }
            })))
            .mount(&server)
            .await;

        let skill_id = PublicId::new(IdKind::Skill);
        let rev_id = PublicId::new(IdKind::SkillRevision);
        let expires_at = Utc::now() + chrono::Duration::seconds(60);
        // Gzip magic header bytes (0x1f 0x8b) -> must be stored as archive.tar.gz atomically
        let gzip_body = vec![0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let mut hasher = Sha256::new();
        hasher.update(&gzip_body);
        let digest = format!("sha256:{}", hex::encode(hasher.finalize()));

        Mock::given(method("GET"))
            .and(path(format!(
                "/daemon/skills/{}/archive",
                skill_id.encode()
            )))
            .and(header("X-Skill-Download-Token", "dl-tok-secret"))
            .and(query_param("revision_id", rev_id.encode()))
            .and(query_param(
                "expires_at",
                expires_at.timestamp().to_string(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(gzip_body.clone()))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let verifier = Arc::new(Mutex::new(BrokerPqcVerifier::empty()));
        fetch_broker_pqc_keys(&client, &server.uri(), "cbdm_tok", &verifier)
            .await
            .unwrap();
        let (intent, grant) = make_intent_and_grant(
            &signer,
            "run_command",
            Capability::ShellExec,
            "echo ok",
            Utc::now() + chrono::Duration::seconds(60),
        );
        let spec = serde_json::json!({ "command": "echo ok", "execution_intent": intent });
        verifier
            .lock()
            .await
            .verify_process_grant(
                Some(&serde_json::to_value(&grant).unwrap()),
                &spec,
                None,
                None,
                true,
            )
            .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        handle_skill_offer(
            client,
            server.uri(),
            "cbdm_tok".to_owned(),
            tmp.path().to_path_buf(),
            Uuid::now_v7(),
            skill_id,
            rev_id,
            "dl-tok-secret".to_owned(),
            expires_at,
            digest,
            tx,
        )
        .await;

        let rep = rx.recv().await.unwrap();
        assert!(matches!(
            rep,
            WsOutbound::Protocol(DaemonWsMessage::SkillReport { ref state, .. }) if state == "installed"
        ));
        // Confirm download_token was NOT leaked in query string!
        let reqs = server.received_requests().await.unwrap();
        let skill_req = reqs
            .iter()
            .find(|r| r.url.path().contains("/daemon/skills/"))
            .unwrap();
        assert!(!skill_req.url.as_str().contains("dl-tok-secret"));

        let written = std::fs::read(
            tmp.path()
                .join("skills")
                .join(skill_id.encode())
                .join(rev_id.encode())
                .join("archive.tar.gz"),
        )
        .unwrap();
        assert_eq!(written, gzip_body);
    }
}

#[cfg(all(test, unix))]
mod process_contract;

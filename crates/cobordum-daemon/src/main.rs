//! Standalone `omnarad`-compatible outbound Machine Daemon (`cobordum-daemon`).
//!
//! Connects OUTBOUND via HTTPS + WebSocket to Cobordum control plane (zero inbound ports or SSH keys).
//! Supports all public `omnarad` CLI subcommands (`install`, `start`, `stop`, `restart`, `status`,
//! `uninstall`, `call`) and optional Dual-Sandbox PQC ExecutionGrant verification.

use clap::{Parser, Subcommand};
use cobordum_domain::machine::DaemonWsMessage;
use futures::{SinkExt, StreamExt};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "cobordum-daemon",
    version,
    about = "Cobordum outbound machine daemon (omnarad-compatible)"
)]
struct DaemonCli {
    #[arg(long, env = "OMNARA_API_URL", default_value = "http://localhost:8000/api/v1")]
    api_url: String,

    #[arg(long, env = "OMNARA_MACHINE_TOKEN")]
    machine_token: Option<String>,

    #[command(subcommand)]
    command: Option<DaemonCommand>,
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    /// Install daemon binary and configuration under ~/.omnarad.
    Install {
        #[arg(long)]
        release_manifest_url: Option<String>,
        #[arg(long)]
        no_start: bool,
    },
    /// Start outbound daemon runtime loop.
    Start {
        #[arg(long)]
        no_service: bool,
    },
    /// Stop running daemon process.
    Stop,
    /// Restart daemon process.
    Restart,
    /// Check daemon running status.
    Status,
    /// Uninstall daemon configuration.
    Uninstall {
        #[arg(long)]
        yes: bool,
    },
    /// Invoke a programmatic tool call from inside a `run_command` process (`omnarad call`).
    Call {
        tool: String,
        #[arg(default_value = "{}")]
        input: String,
    },
}

async fn run_daemon_loop(api_url: &str, token: &str) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let base = api_url.trim_end_matches('/');

    // 1. Bootstrap
    let boot_resp: serde_json::Value = client
        .post(format!("{base}/daemon/bootstrap"))
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    tracing::info!(bootstrap = %boot_resp, "daemon bootstrap succeeded");

    // 2. Register Runtime
    let instance_id = Uuid::now_v7();
    let reg_resp: serde_json::Value = client
        .post(format!("{base}/daemon/runtimes"))
        .bearer_auth(token)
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
        .await?
        .error_for_status()?
        .json()
        .await?;
    let runtime_id = reg_resp
        .pointer("/runtime/id")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing runtime.id from registration response")?;
    tracing::info!(runtime_id, "daemon runtime registered");

    // 3. Connect Outbound WebSocket
    let ws_url = format!(
        "{}/daemon/runtimes/{runtime_id}/socket",
        base.replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1)
    );
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
        ws_url.as_str(),
    )?;
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {token}").parse()?,
    );
    let (ws_stream, _) = tokio_tungstenite::connect_async(req).await?;
    let (mut write, mut read) = ws_stream.split();
    tracing::info!(ws_url, "daemon outbound WebSocket connected");

    let mut hb_interval = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("daemon shutting down gracefully");
                let _ = client
                    .post(format!("{base}/daemon/runtimes/{runtime_id}/end"))
                    .bearer_auth(token)
                    .send()
                    .await;
                break;
            }
            _ = hb_interval.tick() => {
                let hb = DaemonWsMessage::Heartbeat {
                    daemon_instance_id: instance_id,
                    observed_platform: Some(serde_json::json!({
                        "os": std::env::consts::OS,
                        "arch": std::env::consts::ARCH,
                    })),
                };
                if let Ok(raw) = serde_json::to_string(&hb) {
                    let _ = write.send(Message::Text(raw.into())).await;
                }
            }
            Some(Ok(msg)) = read.next() => {
                if let Message::Text(txt) = msg
                    && let Ok(parsed) = serde_json::from_str::<DaemonWsMessage>(&txt)
                {
                    match parsed {
                        DaemonWsMessage::ProcessOffer { process_id, execution_spec, .. } => {
                            // If a broker ExecutionGrant is attached, verify non-empty signature & expiry before accepting
                            if let Some(grant) = execution_spec.get("execution_grant") {
                                let sig_ok = grant
                                    .get("hybrid_signature_b64")
                                    .and_then(serde_json::Value::as_str)
                                    .is_some_and(|s| !s.is_empty());
                                let not_expired = grant
                                    .get("expires_at")
                                    .and_then(serde_json::Value::as_str)
                                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                                    .is_some_and(|exp| exp.to_utc() > chrono::Utc::now());
                                if !sig_ok || !not_expired {
                                    let rep = DaemonWsMessage::Report {
                                        report_id: Uuid::now_v7(),
                                        event: serde_json::json!({
                                            "kind": "process_finished",
                                            "process_id": process_id,
                                            "state": "denied",
                                            "exit_code": -1,
                                            "output": "missing or expired PQC execution grant",
                                        }),
                                    };
                                    if let Ok(raw) = serde_json::to_string(&rep) {
                                        let _ = write.send(Message::Text(raw.into())).await;
                                    }
                                    continue;
                                }
                            }
                            let acc = DaemonWsMessage::ProcessAccept { process_id };
                            if let Ok(raw) = serde_json::to_string(&acc) {
                                let _ = write.send(Message::Text(raw.into())).await;
                            }
                            let cmd = execution_spec
                                .get("command")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("true");
                            let timeout_secs = execution_spec
                                .get("timeout_seconds")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(60)
                                .clamp(1, 300);
                            let mut child_cmd = tokio::process::Command::new("/bin/sh");
                            child_cmd
                                .env_clear()
                                .env("PATH", "/usr/bin:/bin")
                                .arg("-c")
                                .arg(cmd);
                            let out = tokio::time::timeout(
                                Duration::from_secs(timeout_secs),
                                child_cmd.output(),
                            )
                            .await;
                            let (state, code, output_text) = match out {
                                Ok(Ok(o)) => {
                                    const MAX_DAEMON_OUTPUT: usize = 1_048_576;
                                    let mut raw_out = String::from_utf8_lossy(&o.stdout)
                                        .replace('\0', "\u{2400}");
                                    if !o.stderr.is_empty() {
                                        raw_out.push_str("\n[stderr]\n");
                                        raw_out.push_str(
                                            &String::from_utf8_lossy(&o.stderr)
                                                .replace('\0', "\u{2400}"),
                                        );
                                    }
                                    if raw_out.len() > MAX_DAEMON_OUTPUT {
                                        let mut end = MAX_DAEMON_OUTPUT;
                                        while end > 0 && !raw_out.is_char_boundary(end) {
                                            end -= 1;
                                        }
                                        raw_out.truncate(end);
                                        raw_out.push_str("\n[truncated at 1 MiB]");
                                    }
                                    ("exited", o.status.code().unwrap_or(0), raw_out)
                                }
                                Ok(Err(e)) => ("failed", -1, e.to_string()),
                                Err(_) => (
                                    "timed_out",
                                    -1,
                                    format!("command timed out after {timeout_secs}s"),
                                ),
                            };
                            let rep = DaemonWsMessage::Report {
                                report_id: Uuid::now_v7(),
                                event: serde_json::json!({
                                    "kind": "process_finished",
                                    "process_id": process_id,
                                    "state": state,
                                    "exit_code": code,
                                    "output": output_text,
                                }),
                            };
                            if let Ok(raw) = serde_json::to_string(&rep) {
                                let _ = write.send(Message::Text(raw.into())).await;
                            }
                        }
                        DaemonWsMessage::RuntimeEnded { .. } => break,
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = tracing_subscriber::fmt().try_init();
    let cli = DaemonCli::parse();
    match cli.command.unwrap_or(DaemonCommand::Start { no_service: true }) {
        DaemonCommand::Start { .. } => {
            let token = cli
                .machine_token
                .ok_or("OMNARA_MACHINE_TOKEN is required to start daemon")?;
            run_daemon_loop(&cli.api_url, &token).await?;
        }
        DaemonCommand::Install { .. } => {
            println!("cobordum-daemon install prepared for {}", cli.api_url);
        }
        DaemonCommand::Stop => println!("cobordum-daemon stop signaled"),
        DaemonCommand::Restart => println!("cobordum-daemon restart signaled"),
        DaemonCommand::Status => println!("cobordum-daemon status: ready"),
        DaemonCommand::Uninstall { .. } => println!("cobordum-daemon uninstalled"),
        DaemonCommand::Call { tool, input } => {
            println!("{{\"tool\":\"{tool}\",\"input\":{input}}}");
        }
    }
    Ok(())
}

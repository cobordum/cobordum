//! One supervisor task owns each child's handles and its control channel.
//! ProcessAccept follows a successful spawn. Only a wait result establishes
//! the final exit status, independently of any control acknowledgements.
use super::*;
use cobordum_adapters::machine_providers::{PIPE_GRACE, PipeCapture, SupervisedChild};
use serde_json::json;
use std::process::ExitStatus;

struct Control {
    action: ProcessAction,
    reply: oneshot::Sender<Result<(), String>>,
}

struct RunningProc {
    cancel: watch::Sender<bool>,
    actions: mpsc::Sender<Control>,
}

#[derive(Clone, Default)]
pub(super) struct ProcessSupervisor {
    procs: Arc<Mutex<HashMap<PublicId, RunningProc>>>,
}

impl ProcessSupervisor {
    pub(super) fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn spawn_process(
        &self,
        process_id: PublicId,
        execution_spec: serde_json::Value,
        cwd: Option<String>,
        env: Option<serde_json::Value>,
        allow_signed_path: bool,
        timeout_seconds: u64,
        ipc_socket_path: PathBuf,
        ws_out_tx: mpsc::Sender<WsOutbound>,
    ) -> Result<(), String> {
        if process_id.kind() != IdKind::Process {
            return Err("invalid process_id".into());
        }
        let mut procs = self.procs.lock().await;
        if procs.contains_key(&process_id) {
            return Err(format!("duplicate active process_id '{process_id}'"));
        }
        let timeout = execution_spec
            .get("timeout_seconds")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(timeout_seconds)
            .min(timeout_seconds)
            .clamp(1, 3600);
        let mut command = build_process_command(
            &execution_spec,
            cwd.as_deref(),
            env.as_ref(),
            allow_signed_path,
            process_id,
            &ipc_socket_path,
        )?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let accepted = ws_out_tx
            .try_reserve()
            .map_err(|_| "daemon outbound queue unavailable".to_owned())?;
        let child = SupervisedChild::spawn(&mut command)
            .map_err(|e| format!("failed to spawn process: {e}"))?;
        let (cancel, cancel_rx) = watch::channel(false);
        let (actions, action_rx) = mpsc::channel(32);
        procs.insert(process_id, RunningProc { cancel, actions });
        drop(procs);
        accepted.send(WsOutbound::Protocol(DaemonWsMessage::ProcessAccept {
            process_id,
        }));
        let map = Arc::clone(&self.procs);
        tokio::spawn(async move {
            let (state, exit_code, output) = supervise(child, timeout, cancel_rx, action_rx).await;
            map.lock().await.remove(&process_id);
            let report = finished_report(process_id, state, exit_code, output);
            let _ = ws_out_tx.send(WsOutbound::Protocol(report)).await;
        });
        Ok(())
    }

    pub(super) async fn terminate(&self, id: PublicId) -> bool {
        self.procs
            .lock()
            .await
            .get(&id)
            .is_some_and(|p| p.cancel.send(true).is_ok())
    }

    pub(super) async fn apply(&self, id: PublicId, action: ProcessAction) -> Result<(), String> {
        let (reply, result) = oneshot::channel();
        let tx = self
            .procs
            .lock()
            .await
            .get(&id)
            .map(|p| p.actions.clone())
            .ok_or_else(|| format!("process {id} is not running"))?;
        tx.try_send(Control { action, reply })
            .map_err(|_| format!("process {id} control channel unavailable"))?;
        result
            .await
            .map_err(|_| format!("process {id} has exited"))?
    }

    pub(super) async fn terminate_all(&self) {
        let mut pending = Vec::new();
        for process in self.procs.lock().await.values() {
            let _ = process.cancel.send(true);
            pending.push(process.cancel.clone());
        }
        for cancel in pending {
            cancel.closed().await;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ChildEnd {
    Observed(ExitStatus),
    Stopped,
}

async fn stop_child(child: &mut SupervisedChild) -> std::io::Result<ChildEnd> {
    // A control can win select! even when the child has already exited.
    // Killing an already reaped child can return Ok on both platforms.
    if let Some(status) = child.try_wait()? {
        return Ok(ChildEnd::Observed(status));
    }
    let status = child.terminate().await?;
    if forced(status.code(), cfg!(windows)) {
        Ok(ChildEnd::Stopped)
    } else {
        Ok(ChildEnd::Observed(status))
    }
}

/// Unix reports death by signal without a code. std terminates a Windows
/// process with code 1, so any other code there is the child's own exit. A
/// child that exits with 1 while it is being stopped remains ambiguous.
fn forced(code: Option<i32>, windows: bool) -> bool {
    if windows {
        code == Some(1)
    } else {
        code.is_none()
    }
}

async fn supervise(
    mut child: SupervisedChild,
    timeout: u64,
    mut canceled: watch::Receiver<bool>,
    mut actions: mpsc::Receiver<Control>,
) -> (&'static str, i32, String) {
    let mut stdin = child.take_stdin();
    let stdout = PipeCapture::start(child.take_stdout(), MAX_DAEMON_OUTPUT_BYTES);
    let stderr = PipeCapture::start(child.take_stderr(), MAX_DAEMON_OUTPUT_BYTES / 4);
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let mut reason = None;
    let status = loop {
        tokio::select! {
            result = child.wait() => break result.map(ChildEnd::Observed),
            _ = tokio::time::sleep_until(deadline) => {
                let end = stop_child(&mut child).await;
                if matches!(end, Ok(ChildEnd::Stopped)) {
                    reason = Some(format!("command timed out after {timeout}s"));
                }
                break end;
            }
            _ = canceled.changed() => break stop_child(&mut child).await,
            Some(Control {action, reply}) = actions.recv() => {
                let result = match action {
                    ProcessAction::WriteStdin(data) => {
                        let write_deadline = deadline.min(Instant::now() + Duration::from_secs(2));
                        let write = async {
                            let stream = stdin.as_mut().ok_or_else(|| std::io::Error::other("stdin closed"))?;
                            stream.write_all(data.as_bytes()).await?;
                            stream.flush().await
                        };
                        match tokio::time::timeout_at(write_deadline, write).await {
                            Ok(result) => result.map_err(|error| error.to_string()),
                            Err(_) => Err("stdin write timed out, data may have been partially written".to_owned()),
                        }
                    }
                    ProcessAction::Interrupt => child.interrupt().map_err(|error| error.to_string()),
                    ProcessAction::Terminate => {
                        let end = stop_child(&mut child).await;
                        let _ = reply.send(match &end {
                            Ok(ChildEnd::Stopped) => Ok(()),
                            Ok(ChildEnd::Observed(_)) => Err("process already exited".to_owned()),
                            Err(error) => Err(error.to_string()),
                        });
                        break end;
                    }
                };
                let _ = reply.send(result);
            }
        }
    };
    drop(actions);
    drop(stdin);
    let (state, code) = match status {
        Ok(ChildEnd::Stopped) if reason.is_some() => ("timed_out", -1),
        Ok(ChildEnd::Stopped) => ("killed", -1),
        Ok(ChildEnd::Observed(status)) => match status.code() {
            Some(code) => ("exited", code),
            None => ("killed", -1),
        },
        Err(error) => {
            reason = Some(format!("wait failed: {error}"));
            ("failed", -1)
        }
    };
    let grace = Instant::now() + PIPE_GRACE;
    let (out, err) = tokio::join!(stdout.finish(grace), stderr.finish(grace));
    let mut text = String::from_utf8_lossy(&out.bytes).replace('\0', "␀");
    if !err.bytes.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str("[stderr]\n");
        text.push_str(&String::from_utf8_lossy(&err.bytes).replace('\0', "␀"));
    }
    if out.truncated || err.truncated {
        text.push_str("\n[output truncated]");
    }
    if out.open || err.open {
        text.push_str("\n[output may be incomplete: a background process still holds it open]");
    }
    if let Some(reason) = reason {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&reason);
    }
    (state, code, text)
}

/// Account for the exact tagged envelope and JSON escapes, including
/// six-byte escapes for ASCII controls. Never split a UTF-8 character.
pub(super) fn finished_report(
    process_id: PublicId,
    state: &str,
    exit_code: i32,
    mut output: String,
) -> DaemonWsMessage {
    let mut report = DaemonWsMessage::Report {
        report_id: Uuid::now_v7(),
        event: json!({"kind": "process_finished", "process_id": process_id,
            "state": state, "exit_code": exit_code, "output": ""}),
    };
    let envelope = serde_json::to_string(&report).map_or(DAEMON_MAX_MESSAGE_BYTES, |s| s.len());
    let budget = DAEMON_MAX_MESSAGE_BYTES.saturating_sub(envelope);
    const SUFFIX: &str = "[output truncated]";
    let mut encoded = 0;
    let mut cut = 0;
    for (i, byte) in output.bytes().enumerate() {
        encoded += match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 8 | 12 => 2,
            0..=31 => 6,
            _ => 1,
        };
        if encoded + SUFFIX.len() <= budget {
            cut = i + 1;
        }
        if encoded > budget {
            output.truncate(output.floor_char_boundary(cut));
            output.push_str(SUFFIX);
            break;
        }
    }
    if let DaemonWsMessage::Report { event, .. } = &mut report {
        event["output"] = serde_json::Value::String(output);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_late_stop_preserves_the_observed_nonzero_exit() {
        let mut command = build_process_command(
            &json!({"command": "exit 1"}),
            None,
            None,
            false,
            PublicId::new(IdKind::Process),
            Path::new("daemon.sock"),
        )
        .unwrap();
        let mut child = SupervisedChild::spawn(&mut command).unwrap();
        let status = child.wait().await.unwrap();
        assert_eq!(status.code(), Some(1));
        assert_eq!(
            stop_child(&mut child).await.unwrap(),
            ChildEnd::Observed(status)
        );

        let (_cancel, canceled) = watch::channel(false);
        let (_tx, actions) = mpsc::channel(1);
        let (state, code, _) = supervise(child, 5, canceled, actions).await;
        assert_eq!((state, code), ("exited", 1));
    }

    #[test]
    fn only_the_status_of_a_forced_stop_counts_as_stopped() {
        for code in [0, 2, 259, -1_073_741_819] {
            assert!(!forced(Some(code), true));
            assert!(!forced(Some(code), false));
        }
        assert!(forced(Some(1), true));
        assert!(!forced(Some(1), false));
        assert!(forced(None, false));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn output_survives_a_background_job_that_keeps_the_pipe_open() {
        let mut command = build_process_command(
            &json!({"command": "echo started; echo problem >&2; sleep 10 & exit 4"}),
            None,
            None,
            false,
            PublicId::new(IdKind::Process),
            Path::new("daemon.sock"),
        )
        .unwrap();
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = SupervisedChild::spawn(&mut command).unwrap();
        let (_cancel, canceled) = watch::channel(false);
        let (_tx, actions) = mpsc::channel(1);
        let started = Instant::now();
        let (state, code, output) = supervise(child, 30, canceled, actions).await;
        assert!(started.elapsed() < Duration::from_secs(8));
        assert_eq!((state, code), ("exited", 4));
        assert!(output.starts_with("started\n"), "{output}");
        assert!(output.contains("[stderr]\nproblem"), "{output}");
        assert!(output.contains("may be incomplete"), "{output}");
    }

    #[tokio::test]
    async fn explicit_termination_and_timeout_produce_distinct_final_reports() {
        let supervisor = ProcessSupervisor::new();
        let spec = if cfg!(windows) {
            json!({"shell": "powershell", "command": "Start-Sleep -Seconds 30"})
        } else {
            json!({"command": "sleep 30"})
        };
        for (limit, expected) in [(30, "killed"), (1, "timed_out")] {
            let id = PublicId::new(IdKind::Process);
            let (out, mut rx) = mpsc::channel(2);
            supervisor
                .spawn_process(
                    id,
                    spec.clone(),
                    None,
                    None,
                    false,
                    limit,
                    PathBuf::new(),
                    out,
                )
                .await
                .unwrap();
            assert!(matches!(
                rx.recv().await,
                Some(WsOutbound::Protocol(DaemonWsMessage::ProcessAccept { process_id })) if process_id == id
            ));
            if expected == "killed" {
                supervisor
                    .apply(id, ProcessAction::Terminate)
                    .await
                    .unwrap();
            }
            let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap();
            let Some(WsOutbound::Protocol(DaemonWsMessage::Report { event, .. })) = msg else {
                panic!("expected a final report");
            };
            assert_eq!(event["state"], expected);
            assert_eq!(event["exit_code"], -1);
            assert_eq!(
                event["output"].as_str().unwrap().contains("timed out"),
                expected == "timed_out"
            );
            assert!(!supervisor.terminate(id).await);
        }
    }

    #[test]
    fn report_budget_counts_escaped_control_bytes_and_multibyte_chars() {
        let process = PublicId::new(IdKind::Process);
        for fragment in ["a", "🎯", "\u{0002}\n\r\t\"\\", "é🎯\u{001f}"] {
            let text = fragment.repeat(2 * DAEMON_MAX_MESSAGE_BYTES / fragment.len());
            let report = finished_report(process, "exited", 0, text.clone());
            assert!(serde_json::to_vec(&report).is_ok_and(|s| s.len() <= DAEMON_MAX_MESSAGE_BYTES));
            let DaemonWsMessage::Report { event, .. } = report else {
                panic!("missing report")
            };
            let prefix = event["output"]
                .as_str()
                .and_then(|value| value.strip_suffix("[output truncated]"));
            assert!(prefix.is_some_and(|s| !s.is_empty() && text.starts_with(s)));
        }
    }

    #[tokio::test]
    async fn full_outbound_queue_rejects_spawn_before_running_the_command() {
        let (out, _rx) = mpsc::channel(1);
        let id = PublicId::new(IdKind::Process);
        assert!(
            out.try_send(WsOutbound::Protocol(DaemonWsMessage::ProcessAccept {
                process_id: id
            }))
            .is_ok()
        );
        let supervisor = ProcessSupervisor::new();
        let result = supervisor
            .spawn_process(
                id,
                json!({"command":"echo hello"}),
                None,
                None,
                false,
                1,
                PathBuf::new(),
                out,
            )
            .await;
        assert!(result.is_err_and(|e| e.contains("queue unavailable")));
        assert!(!supervisor.terminate(id).await);
    }
}

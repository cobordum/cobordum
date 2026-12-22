//! Exercise the real binary with only disposable database paths.
#![allow(clippy::unwrap_used)]
use cobordum_domain::public_id::{IdKind, PublicId};
use std::process::Command;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cobordum"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("COBORDUM_") {
            command.env_remove(name);
        }
    }
    command.env("RUST_LOG", "debug");
    command
}

#[test]
fn commands_for_saved_data_never_create_a_missing_store() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("wrong-directory.db");
    let url = format!("sqlite://{}?mode=rwc", db.display());
    let run = PublicId::new(IdKind::OpenFactoryRun).encode();
    let control = PublicId::new(IdKind::ToolCall).encode();
    for args in [
        vec!["audit-verify"],
        vec!["factory", "status", &run],
        vec!["factory", "worker", &run],
        vec![
            "factory",
            "worker",
            &run,
            "--tool-call",
            &control,
            "--result",
            r#"{"outcome":"failed","content_blocks":[]}"#,
        ],
        vec!["factory", "resume", &run, "--after-tool", &control],
    ] {
        let out = cli()
            .args(["--database-url", &url])
            .args(&args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}");
        assert!(!db.exists(), "{args:?} created a new database");
        assert!(out.stdout.is_empty());
    }
    // A valid but uninitialized SQLite file must also remain untouched.
    std::fs::write(&db, []).unwrap();
    let out = cli()
        .args(["--database-url", &url, "audit-verify"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(std::fs::metadata(db).unwrap().len(), 0);
}

#[test]
fn blank_prompts_and_remote_worker_selection_stop_before_local_startup() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("unused.db");
    let url = format!("sqlite://{}?mode=rwc", db.display());
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/agent-assistant.yaml");
    let blank = cli()
        .args(["--database-url", &url, "run"])
        .arg(manifest)
        .args(["--message", "  "])
        .output()
        .unwrap();
    assert!(!blank.status.success());
    assert!(String::from_utf8_lossy(&blank.stderr).contains("--message cannot be blank"));
    let run = PublicId::new(IdKind::OpenFactoryRun).encode();
    let remote = cli()
        .args(["--database-url", &url, "factory", "worker", &run])
        .env("COBORDUM_URL", "http://127.0.0.1:1")
        .output()
        .unwrap();
    assert!(!remote.status.success());
    assert!(String::from_utf8_lossy(&remote.stderr).contains("factory worker is local only"));
    assert!(!db.exists());
}

#[test]
fn audit_verification_preserves_json_stdout_with_tracing_enabled() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("audit.db");
    let url = format!("sqlite://{}?mode=rwc", db.display());
    assert!(
        cli()
            .args(["--database-url", &url, "migrate"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let bytes = std::fs::read(&db).unwrap();
    for flag in [None, Some("--log-json")] {
        let out = cli()
            .args(["--database-url", &url, "audit-verify"])
            .args(flag)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["verification"]["valid"], true);
        let trace = String::from_utf8(out.stderr).unwrap();
        assert!(trace.contains("SELECT"));
        assert!(!trace.contains("CREATE TABLE"));
    }
    assert_eq!(bytes, std::fs::read(db).unwrap());
}

#[test]
fn help_shows_environment_variable_names_without_bearer_or_database_credentials() {
    let out = cli()
        .args(["run", "--help"])
        .env(
            "COBORDUM_DATABASE_URL",
            "postgres://user:dummy-password@localhost/example",
        )
        .env("COBORDUM_TOKEN", "dummy-remote-token")
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(help.contains("COBORDUM_DATABASE_URL") && help.contains("COBORDUM_TOKEN"));
    assert!(!help.contains("dummy-"));
    assert!(help.contains("proj_"));
}

#[test]
fn validate_accepts_json_that_escapes_characters_as_surrogate_pairs() {
    let temp = tempfile::tempdir().unwrap();
    let manifest = temp.path().join("agent.json");
    let text = r#"{"version":"v1","instruction":"Smile \ud83d\ude00","model":{"provider_config":"local","name":"demo"}}"#;
    std::fs::write(&manifest, text).unwrap();
    let out = cli().arg("validate").arg(&manifest).output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

/// Which side sees the signal first is random, so try with several.
#[cfg(unix)]
#[test]
fn ctrl_c_works_while_a_worker_answer_is_read_from_stdin() {
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};
    let run = PublicId::new(IdKind::OpenFactoryRun).encode();
    let question = PublicId::new(IdKind::AgentInteraction).encode();
    let start = || {
        cli()
            .args(["factory", "worker", &run, "--question", &question])
            .args(["--resolution", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let end = |child: &mut Child| {
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
        None
    };
    // A busy computer can take seconds to start the program. A signal before
    // it has a handler ends it without an exit code: then wait longer.
    for delay in [1, 4, 16] {
        let mut children: Vec<_> = (0..8).map(|_| start()).collect();
        std::thread::sleep(Duration::from_secs(delay));
        for child in &mut children {
            assert!(
                child.try_wait().unwrap().is_none(),
                "it must wait for stdin"
            );
            Command::new("kill")
                .args(["-INT", &child.id().to_string()])
                .status()
                .unwrap();
        }
        let ended: Vec<_> = children.iter_mut().map(end).collect();
        assert!(ended.iter().all(Option::is_some), "Ctrl-C was ignored");
        if ended
            .iter()
            .flatten()
            .all(|status| status.code() == Some(130))
        {
            return;
        }
    }
    panic!("the program never handled the signal");
}

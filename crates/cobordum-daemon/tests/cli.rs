//! Black-box tests of the daemon binary: subcommands, state directory
//! ownership and output streams. The control plane is a closed port.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn daemon(state_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cobordum-daemon"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("--state-dir")
        .arg(state_dir)
        .args(["--api-url", "http://127.0.0.1:1"])
        .args(["--machine-token", "fixture"]);
    cmd
}

fn run(state_dir: &Path, args: &[&str]) -> Output {
    daemon(state_dir).args(args).output().unwrap()
}

fn json(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
}

fn is_running(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn eventually(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Never leave a daemon or stand-in behind when an assertion fails.
struct Reaped(Child);
impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `install` detaches its daemon, so this test process cannot reap it.
struct Installed<'a>(&'a Path);
impl Drop for Installed<'_> {
    fn drop(&mut self) {
        let _ = daemon(self.0).arg("stop").output();
    }
}

#[test]
fn install_replaces_the_running_daemon_and_stop_finds_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let _cleanup = Installed(dir);
    let install = || {
        let output = run(dir, &["install"]);
        assert!(output.status.success(), "{output:?}");
        let lines = String::from_utf8(output.stdout).unwrap();
        let started: Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
        assert_eq!(started["status"], "started");
        u32::try_from(started["pid"].as_u64().unwrap()).unwrap()
    };
    let first = install();
    let second = install();
    assert_ne!(first, second);
    eventually("the first daemon must be gone", || !is_running(first));
    let status = json(&run(dir, &["status"]));
    assert_eq!(
        (&status["status"], &status["pid"]),
        (&"running".into(), &second.into())
    );

    let start = run(dir, &["start"]);
    assert!(!start.status.success());
    assert!(String::from_utf8_lossy(&start.stderr).contains("already running"));
    assert!(is_running(second));

    // The lock must not outlive a crash.
    Command::new("kill")
        .args(["-KILL", &second.to_string()])
        .status()
        .unwrap();
    eventually("the second daemon must be gone", || !is_running(second));
    assert_eq!(json(&run(dir, &["status"]))["status"], "stopped");
    let third = install();
    assert_eq!(json(&run(dir, &["stop"]))["status"], "stopped");
    eventually("the third daemon must be gone", || !is_running(third));
    assert_eq!(json(&run(dir, &["stop"]))["status"], "not_running");
}

#[test]
fn the_installed_daemon_ignores_variables_that_a_flag_overrode() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let _cleanup = Installed(dir);
    let (flag, inherited) = (dir.join("flag.sock"), dir.join("env.sock"));
    let output = daemon(dir)
        .env("COBORDUM_DAEMON_IPC_SOCK", &inherited)
        .arg("--ipc-socket")
        .arg(&flag)
        .arg("install")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    eventually("the daemon listens on the saved socket", || flag.exists());
    assert!(!inherited.exists());

    let restart = |socket: Option<&Path>| {
        let mut command = daemon(dir);
        command.env("COBORDUM_DAEMON_IPC_SOCK", &inherited);
        if let Some(socket) = socket {
            command.arg("--ipc-socket").arg(socket);
        }
        let output = command.arg("restart").output().unwrap();
        assert_eq!(json(&output)["status"], "restarted");
    };
    restart(None);
    eventually("a restart keeps the saved socket", || flag.exists());
    assert!(!inherited.exists());
    let other = dir.join("other.sock");
    restart(Some(&other));
    eventually("a restart applies its flags", || other.exists());
}

#[test]
fn stop_never_signals_an_unrelated_process_named_by_a_stale_pid_file() {
    let tmp = tempfile::tempdir().unwrap();
    let mut unrelated = Reaped(Command::new("sleep").arg("60").spawn().unwrap());
    let pid_file = tmp.path().join("daemon.pid");
    std::fs::write(&pid_file, format!("{}\n", unrelated.0.id())).unwrap();
    assert_eq!(json(&run(tmp.path(), &["status"]))["pid"], Value::Null);
    assert_eq!(json(&run(tmp.path(), &["stop"]))["status"], "not_running");
    assert!(unrelated.0.try_wait().unwrap().is_none());
    assert!(!pid_file.exists());
}

/// Child mode of the next test, a no-op in a normal run.
#[test]
fn unlocked_daemon_stand_in() {
    let Ok(socket) = std::env::var("STAND_IN_SOCKET") else {
        return;
    };
    let _listener = UnixListener::bind(socket).unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn a_daemon_from_before_the_lock_is_recognised_by_its_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("daemon.sock");
    let mut old = Reaped(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unlocked_daemon_stand_in"])
            .env("STAND_IN_SOCKET", &socket)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    std::fs::write(tmp.path().join("daemon.pid"), old.0.id().to_string()).unwrap();
    eventually("the stand-in must listen", || socket.exists());

    let start = run(tmp.path(), &["start"]);
    assert!(!start.status.success());
    assert!(String::from_utf8_lossy(&start.stderr).contains("earlier release"));
    assert_eq!(json(&run(tmp.path(), &["status"]))["pid"], old.0.id());

    let stop = daemon(tmp.path())
        .arg("stop")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Reap it, or the PID stays visible as a zombie of this test.
    old.0.wait().unwrap();
    assert_eq!(json(&stop.wait_with_output().unwrap())["status"], "stopped");
}

#[test]
fn restart_stops_an_earlier_daemon_that_listens_elsewhere() {
    restart_replaces_an_earlier_daemon("daemon.sock", "new.sock");
}

#[test]
fn restart_stops_an_earlier_daemon_on_the_given_socket() {
    restart_replaces_an_earlier_daemon("own.sock", "own.sock");
}

/// No configuration was saved in either case.
fn restart_replaces_an_earlier_daemon(running: &str, given: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let _cleanup = Installed(dir);
    let socket = dir.join(running);
    let mut old = Reaped(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unlocked_daemon_stand_in"])
            .env("STAND_IN_SOCKET", &socket)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    std::fs::write(dir.join("daemon.pid"), old.0.id().to_string()).unwrap();
    eventually("the stand-in must listen", || socket.exists());
    let restart = daemon(dir)
        .arg("--ipc-socket")
        .arg(dir.join(given))
        .arg("restart")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while old.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the old daemon kept running");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        json(&restart.wait_with_output().unwrap())["status"],
        "restarted"
    );
}

#[test]
fn stop_keeps_diagnostics_out_of_its_json() {
    let tmp = tempfile::tempdir().unwrap();
    let lock = std::fs::File::create(tmp.path().join("daemon.lock")).unwrap();
    lock.try_lock().unwrap();
    let mut stubborn = Reaped(
        Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; echo ready; while :; do sleep 1; done"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut ready = String::new();
    BufReader::new(stubborn.0.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    std::fs::write(tmp.path().join("daemon.pid"), stubborn.0.id().to_string()).unwrap();

    let stop = daemon(tmp.path())
        .arg("stop")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The kernel would release the lock together with the process.
    stubborn.0.wait().unwrap();
    drop(lock);
    let output = stop.wait_with_output().unwrap();
    assert_eq!(json(&output)["status"], "stopped");
    assert!(String::from_utf8_lossy(&output.stderr).contains("escalating to SIGKILL"));
}

#[test]
fn call_needs_only_the_socket_it_was_given() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("ipc.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        stream.write_all(b"{\"state\":\"completed\"}\n").unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    });
    // The environment of a supervised command: no HOME and no state dir.
    let mut call = Command::new(env!("CARGO_BIN_EXE_cobordum-daemon"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("COBORDUM_DAEMON_IPC_SOCK", &socket)
        .args(["call", "get_time", "{\"zone\":\"utc\"}"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let status = call.wait().unwrap();
    assert!(status.success());
    let request = server.join().unwrap();
    assert_eq!(request["name"], "get_time");
    assert_eq!(request["input"]["zone"], "utc");
}

#[test]
fn help_does_not_show_the_machine_token() {
    let help = Command::new(env!("CARGO_BIN_EXE_cobordum-daemon"))
        .env("COBORDUM_MACHINE_TOKEN", "cbdm_private")
        .arg("--help")
        .output()
        .unwrap();
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("COBORDUM_MACHINE_TOKEN"), "{text}");
    assert!(!text.contains("cbdm_private"), "{text}");
}

#[test]
fn an_installed_daemon_restarts_from_another_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let state = home.join("state");
    let _cleanup = Installed(&state);
    std::fs::write(
        home.join("keys.json"),
        r#"{"key_id": "broker", "public_key_bundle_b64": "AAAA"}"#,
    )
    .unwrap();
    let install = daemon(Path::new("state"))
        .current_dir(&home)
        .args(["--broker-pubkey-json", "@keys.json", "install"])
        .output()
        .unwrap();
    assert!(install.status.success(), "{install:?}");
    let restart = daemon(&state)
        .current_dir("/")
        .arg("restart")
        .output()
        .unwrap();
    assert_eq!(json(&restart)["status"], "restarted");
    let status = json(&run(&state, &["status"]));
    assert_eq!(status["status"], "running");
    assert_eq!(
        status["ipc_socket"],
        state.join("daemon.sock").to_str().unwrap()
    );
}

#[test]
fn a_restart_that_cannot_succeed_leaves_the_daemon_running() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut running = Reaped(daemon(dir).arg("start").spawn().unwrap());
    eventually("the daemon must start", || dir.join("daemon.pid").exists());
    let restart = Command::new(env!("CARGO_BIN_EXE_cobordum-daemon"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("--state-dir")
        .arg(dir)
        .arg("restart")
        .output()
        .unwrap();
    assert!(!restart.status.success());
    assert!(String::from_utf8_lossy(&restart.stderr).contains("install"));
    // Nor may a key that the new daemon could not read.
    for command in ["restart", "install"] {
        let key = ["--broker-pubkey-json", "@/missing/keys.json", command];
        let refused = run(dir, &key);
        assert!(!refused.status.success(), "{command}");
        let error = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(error.contains("/missing/keys.json"), "{error}");
    }
    assert!(!dir.join("config.json").exists());
    assert!(running.0.try_wait().unwrap().is_none());
    assert_eq!(json(&run(dir, &["status"]))["pid"], running.0.id());
}

/// PID 1 is the daemon itself in a container that runs nothing else.
#[test]
fn status_finds_a_daemon_that_is_the_first_process_of_its_container() {
    let tmp = tempfile::tempdir().unwrap();
    let pid_file = tmp.path().join("daemon.pid");
    std::fs::write(&pid_file, "1").unwrap();
    assert_eq!(json(&run(tmp.path(), &["status"]))["pid"], Value::Null);
    let lock = std::fs::File::create(tmp.path().join("daemon.lock")).unwrap();
    lock.try_lock().unwrap();
    assert_eq!(json(&run(tmp.path(), &["status"]))["pid"], 1);
}

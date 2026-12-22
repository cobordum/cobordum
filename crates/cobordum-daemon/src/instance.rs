//! One daemon per state directory. The owner holds a kernel lock that is
//! released when the process dies, however it dies. `daemon.pid` only names
//! the owner: without a held lock it may refer to an unrelated process.
use super::*;
use std::fs::{File, TryLockError};

const POLL: Duration = Duration::from_millis(100);

/// Exclusive ownership of a state directory.
pub(super) struct Instance {
    state_dir: PathBuf,
    _lock: File,
}

impl Instance {
    /// Called once the daemon is up, which is what `install` waits for.
    pub(super) fn publish_pid(&self) -> std::io::Result<()> {
        std::fs::write(
            pid_path(&self.state_dir),
            format!("{}\n", std::process::id()),
        )
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(pid_path(&self.state_dir));
    }
}

fn lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join("daemon.lock")
}

/// Never unlink this file: a later opener would lock a different inode.
fn open_lock(state_dir: &Path) -> std::io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(lock_path(state_dir))
}

pub(super) async fn claim(
    state_dir: &Path,
    ipc_socket: &Path,
) -> Result<Instance, Box<dyn std::error::Error>> {
    let shown = state_dir.display();
    let lock = open_lock(state_dir).map_err(|e| format!("cannot open lock in '{shown}': {e}"))?;
    let mut attempts = 0;
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            // `stop` and `status` hold a shared lock for an instant.
            Err(TryLockError::WouldBlock) if attempts < 10 => attempts += 1,
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "a daemon is already running in '{shown}'; run `cobordum-daemon stop` first"
                )
                .into());
            }
            Err(TryLockError::Error(e)) => return Err(format!("cannot lock '{shown}': {e}").into()),
        }
        tokio::time::sleep(POLL).await;
    }
    if let Some(pid) = unlocked_daemon(state_dir, ipc_socket).await {
        return Err(format!(
            "a daemon from an earlier release is running in '{shown}' (pid {pid}); run `cobordum-daemon stop` first"
        )
        .into());
    }
    let instance = Instance {
        state_dir: state_dir.to_owned(),
        _lock: lock,
    };
    // From now on the lock vouches for the PID file, so drop a stale one.
    let _ = std::fs::remove_file(pid_path(state_dir));
    Ok(instance)
}

fn is_locked(state_dir: &Path) -> std::io::Result<bool> {
    let lock = match File::open(lock_path(state_dir)) {
        Ok(lock) => lock,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    match lock.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

fn read_pid_file(state_dir: &Path) -> Option<u32> {
    std::fs::read_to_string(pid_path(state_dir))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| pid > 0 && pid != std::process::id())
}

/// A daemon from before the lock existed has only a PID file. Require proof
/// of identity, because that PID can belong to another process by now.
async fn unlocked_daemon(state_dir: &Path, ipc_socket: &Path) -> Option<u32> {
    // PID 1 always runs. Only the lock can show that it is a daemon.
    let pid = read_pid_file(state_dir).filter(|&pid| pid > 1 && is_pid_running(pid))?;
    if is_daemon(pid, ipc_socket).await {
        return Some(pid);
    }
    tracing::warn!(
        pid,
        "ignoring daemon.pid: the process is not a daemon of this state directory"
    );
    None
}

#[cfg(unix)]
async fn is_daemon(pid: u32, ipc_socket: &Path) -> bool {
    let connect = tokio::net::UnixStream::connect(ipc_socket);
    let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(1), connect).await else {
        return false;
    };
    stream
        .peer_cred()
        .is_ok_and(|peer| peer.pid().and_then(|p| u32::try_from(p).ok()) == Some(pid))
}

#[cfg(windows)]
async fn is_daemon(pid: u32, _ipc_socket: &Path) -> bool {
    tasklist_row(pid).is_some_and(|row| row.to_ascii_lowercase().contains("cobordum-daemon"))
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RunningDaemon {
    pub(super) pid: u32,
    locked: bool,
}

impl RunningDaemon {
    fn is_alive(self, state_dir: &Path) -> bool {
        if self.locked {
            // A service manager may already have started a successor.
            is_locked(state_dir).unwrap_or(true) && read_pid_file(state_dir) == Some(self.pid)
        } else {
            is_pid_running(self.pid)
        }
    }

    async fn exits_within(self, state_dir: &Path, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while self.is_alive(state_dir) {
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(POLL).await;
        }
        true
    }
}

pub(super) async fn find(
    state_dir: &Path,
    ipc_socket: &Path,
) -> Result<Option<RunningDaemon>, Box<dyn std::error::Error>> {
    for _ in 0..20 {
        if !is_locked(state_dir)? {
            let old = unlocked_daemon(state_dir, ipc_socket).await;
            return Ok(old.map(|pid| RunningDaemon { pid, locked: false }));
        }
        if let Some(pid) = read_pid_file(state_dir) {
            return Ok(Some(RunningDaemon { pid, locked: true }));
        }
        // A starting daemon owns the lock before it publishes its PID.
        tokio::time::sleep(POLL).await;
    }
    Err(format!(
        "a daemon owns '{}' but has not published daemon.pid",
        state_dir.display()
    )
    .into())
}

pub(super) async fn stop(
    state_dir: &Path,
    ipc_socket: &Path,
) -> Result<bool, Box<dyn std::error::Error>> {
    let Some(daemon) = find(state_dir, ipc_socket).await? else {
        remove_leftovers(state_dir, ipc_socket);
        return Ok(false);
    };
    let pid = daemon.pid;
    let _ = send_signal(pid, "-TERM");
    if !daemon.exits_within(state_dir, Duration::from_secs(3)).await {
        tracing::warn!(pid, "daemon did not exit on SIGTERM; escalating to SIGKILL");
        let _ = send_signal(pid, "-KILL");
        if !daemon.exits_within(state_dir, Duration::from_secs(2)).await {
            return Err(format!(
                "failed to stop daemon process pid {pid}; leaving daemon.pid intact"
            )
            .into());
        }
    }
    remove_leftovers(state_dir, ipc_socket);
    Ok(true)
}

/// Clean up after a dead daemon, never after its successor.
fn remove_leftovers(state_dir: &Path, ipc_socket: &Path) {
    if pid_path(state_dir).exists()
        && let Ok(lock) = open_lock(state_dir)
        && lock.try_lock().is_ok()
    {
        let _ = std::fs::remove_file(pid_path(state_dir));
        let _ = std::fs::remove_file(ipc_socket);
    }
}

/// Start a detached daemon and report success only once it owns `state_dir`.
/// Start with the settings that `install` saved, apart from the given flags.
/// Inherited variables could differ from both, so the new process gets none.
pub(super) async fn spawn_installed(
    state_dir: &Path,
    flags: Vec<Setting>,
) -> Result<u32, Box<dyn std::error::Error>> {
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    for (_, variable) in SETTINGS {
        cmd.env_remove(variable);
    }
    cmd.envs(flags);
    spawn(cmd, state_dir).await
}

/// Without saved settings, the new process also inherits the variables.
pub(super) async fn spawn_detached(
    state_dir: &Path,
    flags: Vec<Setting>,
) -> Result<u32, Box<dyn std::error::Error>> {
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.envs(flags);
    spawn(cmd, state_dir).await
}

/// The variable and value of one connection setting.
pub(super) type Setting = (&'static str, std::ffi::OsString);

/// Each connection flag and its variable.
const SETTINGS: [(&str, &str); 5] = [
    ("api_url", "COBORDUM_API_URL"),
    ("machine_token", "COBORDUM_MACHINE_TOKEN"),
    ("ipc_socket", "COBORDUM_DAEMON_IPC_SOCK"),
    ("broker_pubkey_json", "COBORDUM_BROKER_PUBKEY_JSON"),
    ("require_pqc_grants", "COBORDUM_REQUIRE_PQC_GRANTS"),
];

/// The connection flags of this command line. A new process gets them as
/// variables, so that the token never shows up in `ps`.
pub(super) fn given_flags(args: &clap::ArgMatches) -> Vec<Setting> {
    let given = |id| args.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    SETTINGS
        .into_iter()
        .filter(|(id, _)| given(id))
        .filter_map(|(id, variable)| Some((variable, args.get_raw(id)?.next()?.to_owned())))
        .collect()
}

async fn spawn(
    mut cmd: std::process::Command,
    state_dir: &Path,
) -> Result<u32, Box<dyn std::error::Error>> {
    let mut child = cmd
        .arg("--state-dir")
        .arg(state_dir)
        .arg("start")
        .arg("--no-service")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Err(format!(
                "daemon exited during startup ({status}); run `cobordum-daemon start` to see why"
            )
            .into());
        }
        if read_pid_file(state_dir) == Some(pid) && is_locked(state_dir)? {
            return Ok(pid);
        }
        tokio::time::sleep(POLL).await;
    }
    Err(format!("daemon process {pid} did not finish starting").into())
}

#[cfg(unix)]
fn is_pid_running(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(windows)]
fn is_pid_running(pid: u32) -> bool {
    tasklist_row(pid).is_some()
}

#[cfg(windows)]
fn tasklist_row(pid: u32) -> Option<String> {
    let sys_root = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let filter = format!("PID eq {pid}");
    let out = std::process::Command::new(format!(r"{sys_root}\System32\tasklist.exe"))
        .args(["/FI", &filter, "/NH", "/FO", "CSV"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let row = String::from_utf8_lossy(&out.stdout).into_owned();
    (out.status.success() && row.contains(&format!("\"{pid}\""))).then_some(row)
}

#[cfg(unix)]
fn send_signal(pid: u32, sig: &str) -> bool {
    std::process::Command::new("kill")
        .args([sig, &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(windows)]
fn send_signal(pid: u32, sig: &str) -> bool {
    let sys_root = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let mut args = vec!["/PID".to_owned(), pid.to_string(), "/T".to_owned()];
    if sig == "-KILL" {
        args.push("/F".to_owned());
    }
    std::process::Command::new(format!(r"{sys_root}\System32\taskkill.exe"))
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

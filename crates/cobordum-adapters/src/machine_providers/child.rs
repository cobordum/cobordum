//! Shared child lifecycle for the daemon and the explicitly enabled local
//! executor. Never retain a numeric PID after its child has been reaped.
use std::io;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

#[derive(Debug)]
pub struct SupervisedChild {
    child: Child,
}

impl SupervisedChild {
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        #[cfg(unix)]
        cmd.process_group(0);
        cmd.kill_on_drop(true).spawn().map(|child| Self { child })
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    #[cfg(unix)]
    fn signal_group(&self, signal: rustix::process::Signal) -> io::Result<()> {
        use rustix::process::{Pid, kill_process_group};
        let group = self
            .child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&id| id > 1)
            .and_then(Pid::from_raw)
            .ok_or_else(|| io::Error::other("process has already exited"))?;
        kill_process_group(group, signal).map_err(Into::into)
    }

    pub fn interrupt(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.signal_group(rustix::process::Signal::INT)
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interrupt is unavailable on this platform",
            ))
        }
    }

    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait().await
    }

    /// Wait for the exit without reaping. The PID keeps naming this process
    /// group, so `kill_group` cannot hit an unrelated one.
    #[cfg(unix)]
    pub async fn exited(&mut self) -> io::Result<()> {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        // Subscribe first, or an exit between check and wait would be lost.
        let mut changed = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
        while let Some(pid) = self
            .child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
        {
            if waitid(WaitId::Pid(pid), options)?.is_some() {
                break;
            }
            changed.recv().await;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub async fn exited(&mut self) -> io::Result<()> {
        self.wait().await.map(|_| ())
    }

    /// Kill what the command left in its process group. Only Unix has one.
    pub fn kill_group(&self) {
        #[cfg(unix)]
        let _ = self.signal_group(rustix::process::Signal::KILL);
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    pub async fn terminate(&mut self) -> io::Result<ExitStatus> {
        #[cfg(unix)]
        let signalled = self.signal_group(rustix::process::Signal::KILL).is_ok();
        #[cfg(not(unix))]
        let signalled = false;
        if !signalled {
            self.child.start_kill()?;
        }
        self.wait().await
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.child.id().is_some() {
            let _ = self.signal_group(rustix::process::Signal::KILL);
        }
    }
}

/// A background process can hold a pipe open long after the command itself
/// has exited. Wait this long for the rest of the output.
pub const PIPE_GRACE: Duration = Duration::from_secs(2);

/// Bounded output of one pipe. `open` means that the pipe was still open
/// when the capture ended, so later output is missing.
#[derive(Debug, Default)]
pub struct Captured {
    pub bytes: Vec<u8>,
    pub truncated: bool,
    pub open: bool,
}

/// Reads one pipe in the background. What was read so far survives when the
/// wait for end of file is given up.
#[derive(Debug)]
pub struct PipeCapture {
    shared: Arc<Mutex<Captured>>,
    task: JoinHandle<()>,
}

impl PipeCapture {
    /// Preserve a bounded prefix but keep draining the pipe to prevent deadlock.
    pub fn start(
        reader: Option<impl AsyncRead + Send + Unpin + 'static>,
        max_bytes: usize,
    ) -> Self {
        let shared = Arc::new(Mutex::new(Captured::default()));
        let sink = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let Some(mut reader) = reader else { return };
            let mut chunk = [0u8; 8192];
            loop {
                let read = reader.read(&mut chunk).await;
                let mut out = sink.lock().unwrap_or_else(PoisonError::into_inner);
                match read {
                    Ok(0) => break,
                    Ok(n) => {
                        let keep = n.min(max_bytes.saturating_sub(out.bytes.len()));
                        out.bytes.extend_from_slice(&chunk[..keep]);
                        out.truncated |= keep < n;
                    }
                    Err(_) => {
                        out.truncated = true;
                        break;
                    }
                }
            }
        });
        Self { shared, task }
    }

    pub async fn finish(mut self, deadline: Instant) -> Captured {
        let open = timeout_at(deadline, &mut self.task).await.is_err();
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let captured = std::mem::take(&mut *shared);
        Captured { open, ..captured }
    }
}

impl Drop for PipeCapture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

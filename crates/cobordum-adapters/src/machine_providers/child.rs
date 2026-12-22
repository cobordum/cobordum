//! Shared child lifecycle for the daemon and the explicitly enabled local
//! executor. Never retain a numeric PID after its child has been reaped.
use std::io;
use std::process::ExitStatus;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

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

/// Preserve a bounded prefix but keep draining the pipe to prevent deadlock.
pub async fn read_bounded_pipe<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let keep = n.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&chunk[..keep]);
        truncated |= keep < n;
    }
    Ok((out, truncated))
}

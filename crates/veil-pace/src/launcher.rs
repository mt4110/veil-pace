//! Linux launcher lifetime. The reaper stays alive until the sandbox has no processes.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus, Stdio};

use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitOptions, kill_process, pidfd_open, wait, waitpid,
};

use crate::guard::{build_bwrap_args, install_supervisor_seccomp};

/// The supervisor's control and data pipes for one sandbox, and its waitable reaper.
pub struct LauncherChild {
    reaper: Pid,
    control: Option<File>,
    launcher_pid: Pid,
    launcher_fd: OwnedFd,
    status: Option<ExitStatus>,
    /// Control input to the sandbox worker.
    pub stdin: Option<File>,
    /// Frames from the sandbox worker.
    pub stdout: Option<File>,
}

impl LauncherChild {
    /// PID of the direct parent of the namespaced worker.
    pub fn id(&self) -> u32 {
        self.launcher_pid.as_raw_nonzero().get() as u32
    }

    /// Stable identity of the launcher, acquired before the reaper can reap it.
    pub fn pidfd(&self) -> &OwnedFd {
        &self.launcher_fd
    }

    /// Requests termination. Dropping the control FD also does this if the supervisor dies.
    pub fn kill(&mut self) {
        self.control.take();
    }

    /// Waits for the reaper to confirm the sandbox has no remaining processes.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.wait_with(WaitOptions::empty())?
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ECHILD))
    }

    /// Checks whether the reaper has finished without blocking.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.wait_with(WaitOptions::NOHANG)
    }

    fn wait_with(&mut self, options: WaitOptions) -> io::Result<Option<ExitStatus>> {
        while self.status.is_none() {
            match waitpid(Some(self.reaper), options) {
                Ok(Some((_, status))) => self.status = Some(ExitStatus::from_raw(status.as_raw())),
                Ok(None) => break,
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(self.status)
    }
}

/// Starts the fixed bubblewrap launcher under a subreaper.
///
/// # Safety
/// Call from the single-threaded supervisor before installing seccomp. The caller must
/// have verified the configured launcher and must pass only the worker and status pipe.
pub unsafe fn spawn_launcher(
    launcher: &str,
    worker: File,
    status_write: OwnedFd,
) -> io::Result<LauncherChild> {
    let (control_read, control_write) = pipe_with(PipeFlags::CLOEXEC)?;
    let (pid_read, pid_write) = pipe_with(PipeFlags::CLOEXEC)?;
    let (stdin_read, stdin_write) = pipe_with(PipeFlags::CLOEXEC)?;
    let (stdout_read, stdout_write) = pipe_with(PipeFlags::CLOEXEC)?;

    // SAFETY: The callers are single-threaded. The child runs only this private launcher
    // path and uses _exit, so it never unwinds through the CLI's state.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        drop((control_write, pid_read, stdin_write, stdout_read));
        let result = reap_sandbox(
            launcher,
            worker,
            status_write,
            File::from(control_read),
            File::from(pid_write),
            stdin_read,
            stdout_write,
        );
        let code = match result {
            Ok(true) => 0,
            Ok(false) => 1,
            Err(_) => 2,
        };
        // SAFETY: The forked reaper must terminate without unwinding through the caller.
        unsafe { libc::_exit(code) }
    }
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    let reaper = Pid::from_raw(pid).ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))?;
    drop((
        control_read,
        pid_write,
        stdin_read,
        stdout_write,
        worker,
        status_write,
    ));
    let mut control = File::from(control_write);
    let handshake = (|| {
        let mut raw = [0; 4];
        File::from(pid_read).read_exact(&mut raw)?;
        let pid = Pid::from_raw(i32::from_ne_bytes(raw))
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))?;
        let fd = pidfd_open(pid, PidfdFlags::empty())?;
        control.write_all(&[1])?;
        Ok::<_, io::Error>((pid, fd))
    })();
    match handshake {
        Ok((launcher_pid, launcher_fd)) => Ok(LauncherChild {
            reaper,
            control: Some(control),
            launcher_pid,
            launcher_fd,
            status: None,
            stdin: Some(File::from(stdin_write)),
            stdout: Some(File::from(stdout_read)),
        }),
        Err(e) => {
            drop(control);
            while matches!(
                waitpid(Some(reaper), WaitOptions::empty()),
                Err(Errno::INTR)
            ) {}
            Err(e)
        }
    }
}

fn reap_sandbox(
    launcher: &str,
    worker: File,
    status_write: OwnedFd,
    mut control: File,
    mut pid_report: File,
    stdin_read: OwnedFd,
    stdout_write: OwnedFd,
) -> io::Result<bool> {
    // SAFETY: This calls prctl with scalar arguments on the dedicated reaper.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut children = File::open("/proc/thread-self/children")?;
    let mut adopted = String::new();
    children.read_to_string(&mut adopted)?;
    children.rewind()?;

    let worker_fd = worker.as_raw_fd();
    let status_fd = status_write.as_raw_fd();
    let mut cmd = Command::new(launcher);
    cmd.args(build_bwrap_args(worker_fd, status_fd))
        .env_clear()
        .stdin(Stdio::from(stdin_read))
        .stdout(Stdio::from(stdout_write))
        .stderr(Stdio::null());

    // SAFETY: The hook only clears close-on-exec for the two explicit worker/status FDs.
    unsafe {
        cmd.pre_exec(move || {
            for fd in [worker_fd, status_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    drop((cmd, worker, status_write));
    let launcher_pid = Pid::from_child(&child);
    let watch = (|| {
        install_supervisor_seccomp().map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
        let launcher_fd = pidfd_open(launcher_pid, PidfdFlags::empty())?;

        // Keep the launcher waitable until the supervisor holds its own pidfd.
        pid_report.write_all(&launcher_pid.as_raw_nonzero().get().to_ne_bytes())?;
        drop(pid_report);
        let mut ack = [0];
        control.read_exact(&mut ack)?;
        if ack != [1] {
            return Err(io::Error::from_raw_os_error(libc::EPROTO));
        }
        let mut fds = [
            libc::pollfd {
                fd: control.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: launcher_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            // SAFETY: Both open FDs and their poll array are live throughout this call.
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) } > 0 {
                return Ok(fds[0].revents == 0 && fds[1].revents & libc::POLLIN != 0);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    })();

    let clean_exit = matches!(watch, Ok(true));
    if !clean_exit {
        let _ = child.kill();
    }
    let status = child.wait();
    reap_adopted_children(&mut children, adopted)?;
    Ok(clean_exit && status?.success())
}

fn reap_adopted_children(children: &mut File, mut pids: String) -> io::Result<()> {
    loop {
        // Bubblewrap starts a new session, so check children in every process group.
        match wait(WaitOptions::NOHANG) {
            Ok(Some(_)) | Err(Errno::INTR) => continue,
            Err(Errno::CHILD) => return Ok(()),
            Err(e) => return Err(e.into()),
            Ok(None) => {}
        }

        // After the launcher exits, the subreaper adopts its descendants even
        // if bubblewrap was killed before the namespace child could exec or
        // arm its own parent-death signal. Unreaped direct children pin their PIDs.
        pids.clear();
        children.rewind()?;
        children.read_to_string(&mut pids)?;
        for pid in pids
            .split_whitespace()
            .filter_map(|item| item.parse::<i32>().ok())
            .filter(|&pid| pid > 0)
            .filter_map(Pid::from_raw)
        {
            if let Err(error) = kill_process(pid, Signal::KILL)
                && error != Errno::SRCH
            {
                return Err(error.into());
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

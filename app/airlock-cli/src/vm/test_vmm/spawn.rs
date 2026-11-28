//! Host processes of the fake guest.
//!
//! Starts processes with a terminal or with pipes, and relays their input,
//! output, signals and exit code to the host CLI. Each process leads its
//! own process group, so a stop can kill all processes that it started.

use std::cell::RefCell;
use std::ffi::CString;
use std::os::unix::io::{AsRawFd, RawFd};
use std::process::Stdio;
use std::rc::Rc;

use airlock_common::supervisor_capnp::{data_frame, process, process_input, stdin};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Child;
use tokio::sync::mpsc;

/// Process groups of the processes that the fake guest started.
#[derive(Default)]
pub(super) struct Groups(RefCell<Vec<i32>>);

impl Groups {
    /// Record the process group `pgid`.
    fn add(&self, pgid: i32) {
        self.0.borrow_mut().push(pgid);
    }

    /// Wait until `child` exits, and forget its group. Only a group whose
    /// leader is not reaped stays recorded. A reaped leader frees its PID,
    /// and the kill must not hit a new group with the same number.
    /// Returns:
    ///   The exit code, or `-1` for an exit by a signal or a wait error.
    pub(super) async fn wait(&self, child: &mut Child) -> i32 {
        let pgid = child.id().map(u32::cast_signed);
        let code = match child.wait().await {
            Ok(status) => status.code().unwrap_or(-1),
            Err(_) => -1,
        };
        // No await between the reap and the removal.
        if let Some(pgid) = pgid {
            self.0.borrow_mut().retain(|&g| g != pgid);
        }
        code
    }

    /// Send SIGKILL to all recorded groups.
    pub(super) fn kill_all(&self) {
        for &pgid in self.0.borrow().iter() {
            // SAFETY: `killpg` has no memory effects.
            unsafe { libc::killpg(pgid, libc::SIGKILL) };
        }
    }

    /// Tell if all recorded groups are gone and their leaders are reaped.
    pub(super) fn all_gone(&self) -> bool {
        self.0.borrow().iter().all(|&g| !group_alive(g))
    }
}

/// Tell if the process group `pgid` has a process. A zombie that is not
/// reaped counts.
fn group_alive(pgid: i32) -> bool {
    // SAFETY: Signal 0 only checks the group.
    let r = unsafe { libc::killpg(pgid, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// A program to start on the host.
pub(super) struct Command {
    /// Program to run.
    pub cmd: String,
    /// Arguments of the program.
    pub args: Vec<String>,
    /// Full environment. Nothing is inherited.
    pub env: Vec<(String, String)>,
    /// Working directory. If it does not exist, the process starts in `/`.
    pub cwd: String,
}

/// Standard files of a started process.
pub(super) enum StdFiles {
    /// A new terminal with the size `(rows, cols)`.
    Pty(u16, u16),
    /// Pipes to the fake guest.
    Pipes,
    /// No input, and the output to the given files.
    Logs {
        /// File for stdout.
        stdout: std::fs::File,
        /// File for stderr.
        stderr: std::fs::File,
    },
}

/// Start `command` as the leader of a new process group, and record the
/// group in `groups`.
/// Returns:
///   The child, and the terminal if `files` asks for one.
pub(super) fn start(
    command: &Command,
    files: StdFiles,
    groups: &Groups,
) -> std::io::Result<(Child, Option<pty_process::Pty>)> {
    let hook = pre_exec(&command.cwd);
    let (child, pty) = if let StdFiles::Pty(rows, cols) = files {
        let (pty, pts) = pty_process::open().map_err(std::io::Error::other)?;
        pty.resize(pty_process::Size::new(rows, cols))
            .map_err(std::io::Error::other)?;
        // The child gets a new session, so it leads its own group.
        let builder = pty_process::Command::new(&command.cmd)
            .args(&command.args)
            .env_clear()
            .envs(command.env.iter().cloned());
        // SAFETY: The hook uses only async-signal-safe calls.
        let child = unsafe { builder.pre_exec(hook) }
            .spawn(pts)
            .map_err(std::io::Error::other)?;
        (child, Some(pty))
    } else {
        let mut builder = tokio::process::Command::new(&command.cmd);
        builder
            .args(&command.args)
            .env_clear()
            .envs(command.env.iter().cloned())
            .process_group(0);
        match files {
            StdFiles::Logs { stdout, stderr } => {
                builder.stdin(Stdio::null()).stdout(stdout).stderr(stderr);
            }
            _ => {
                builder
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            }
        }
        // SAFETY: The hook uses only async-signal-safe calls.
        unsafe { builder.pre_exec(hook) };
        (builder.spawn()?, None)
    };
    if let Some(pid) = child.id() {
        groups.add(pid.cast_signed());
    }
    Ok((child, pty))
}

/// Make the hook that runs in the child after fork: change to `cwd` (or
/// `/` if that fails), and on Linux stop the child when its parent dies.
fn pre_exec(cwd: &str) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
    // Allocate before fork. The hook can only make raw syscalls.
    let cwd = CString::new(cwd).unwrap_or_else(|_| c"/".into());
    move || {
        // SAFETY: Both calls are async-signal-safe and get valid C strings.
        unsafe {
            if libc::chdir(cwd.as_ptr()) != 0 {
                libc::chdir(c"/".as_ptr());
            }
        }
        // A killed sandbox process then leaves no processes behind.
        #[cfg(target_os = "linux")]
        // SAFETY: `prctl` with these values has no memory effects.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        }
        Ok(())
    }
}

/// Start `command` for the host CLI and relay its I/O.
/// Args:
///  - `command`: The program to start
///  - `pty`: `(rows, cols)` to run it in a terminal, `None` for pipes
///  - `input`: Host capability for the process input
///  - `groups`: Record of the process groups
///
/// Returns:
///   The `Process` capability for the host, or error if the start fails.
pub(super) fn spawn(
    command: &Command,
    pty: Option<(u16, u16)>,
    input: stdin::Client,
    groups: &Rc<Groups>,
) -> std::io::Result<process::Client> {
    let files = pty.map_or(StdFiles::Pipes, |(rows, cols)| StdFiles::Pty(rows, cols));
    let (mut child, pty) = start(command, files, groups)?;
    let (frames_tx, frames_rx) = mpsc::channel(1);
    let (signals_tx, signals_rx) = mpsc::channel(1);
    let streams = if let Some(pty) = pty {
        let fd = pty.as_raw_fd();
        let (read, write) = pty.into_split();
        Streams {
            stdout: Box::new(read),
            stderr: None,
            pty_fd: Some(fd),
            input: tokio::task::spawn_local(relay_pty_input(input, write)),
        }
    } else {
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(std::io::Error::other("no pipes"));
        };
        Streams {
            stdout: Box::new(stdout),
            stderr: Some(Box::new(stderr)),
            pty_fd: None,
            input: tokio::task::spawn_local(relay_pipe_input(input, stdin)),
        }
    };
    let pgid = child.id().map(u32::cast_signed);
    let signals = tokio::task::spawn_local(relay_signals(signals_rx, pgid, streams.pty_fd));
    tokio::task::spawn_local(relay(child, streams, signals, frames_tx, Rc::clone(groups)));
    Ok(capnp_rpc::new_client(ProcessImpl {
        frames: RefCell::new(frames_rx),
        signals: signals_tx,
    }))
}

/// Output streams of a started process.
struct Streams {
    /// stdout, or the terminal.
    stdout: Box<dyn AsyncRead + Unpin>,
    /// stderr. `None` with a terminal.
    stderr: Option<Box<dyn AsyncRead + Unpin>>,
    /// Terminal for the control characters of signals.
    pty_fd: Option<RawFd>,
    /// Task that relays the host input.
    input: tokio::task::JoinHandle<()>,
}

impl Drop for Streams {
    fn drop(&mut self) {
        self.input.abort();
    }
}

/// An output frame of a process for the host.
enum Frame {
    Stdout(Bytes),
    Stderr(Bytes),
    /// Exit code. The last frame.
    Exit(i32),
}

/// A request of the host to the relay of a process.
enum Signal {
    /// Send this Linux signal number.
    Num(i32),
    /// Kill the process group and stop the relay.
    Kill,
}

/// Relay the output of `child` until the output ends, then send the exit
/// code.
/// Args:
///  - `child`: The process
///  - `streams`: Its output streams
///  - `signals`: Task that relays the signals. It stops with the relay.
///  - `frames`: Receiver of the output frames
///  - `groups`: Record of the process groups
async fn relay(
    mut child: Child,
    mut streams: Streams,
    signals: tokio::task::JoinHandle<()>,
    frames: mpsc::Sender<Frame>,
    groups: Rc<Groups>,
) {
    let mut out_buf = [0u8; 4096];
    let mut err_buf = [0u8; 4096];
    let mut out_open = true;
    while out_open || streams.stderr.is_some() {
        tokio::select! {
            r = streams.stdout.read(&mut out_buf), if out_open => match r {
                Ok(n) if n > 0 => {
                    let _ = frames.send(Frame::Stdout(Bytes::copy_from_slice(&out_buf[..n]))).await;
                }
                _ => out_open = false,
            },
            r = read_opt(&mut streams.stderr, &mut err_buf), if streams.stderr.is_some() => match r {
                Ok(n) if n > 0 => {
                    let _ = frames.send(Frame::Stderr(Bytes::copy_from_slice(&err_buf[..n]))).await;
                }
                _ => streams.stderr = None,
            },
        }
    }
    let code = groups.wait(&mut child).await;
    // Stop the signals before the next await: the PID of the group is free
    // now.
    signals.abort();
    drop(streams);
    let _ = frames.send(Frame::Exit(code)).await;
}

/// Apply the signal requests of the host to the process group `pgid`. A
/// kill, or the release of the process by the host, kills the group. The
/// output of the killed group then ends, and so does the relay.
/// Args:
///  - `signals`: Requests of the host
///  - `pgid`: The process group
///  - `pty_fd`: Terminal of the process, if any
async fn relay_signals(
    mut signals: mpsc::Receiver<Signal>,
    pgid: Option<i32>,
    pty_fd: Option<RawFd>,
) {
    loop {
        match signals.recv().await {
            Some(Signal::Num(num)) => send_signal(pgid, pty_fd, num),
            Some(Signal::Kill) | None => {
                send_signal(pgid, None, libc::SIGKILL);
                return;
            }
        }
    }
}

/// Read from an optional stream. The caller polls it only when it is
/// `Some`.
async fn read_opt(
    stream: &mut Option<Box<dyn AsyncRead + Unpin>>,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    match stream {
        Some(s) => s.read(buf).await,
        None => Ok(0),
    }
}

/// Send the Linux signal `num` to the process group `pgid`. With a
/// terminal, SIGINT and SIGQUIT go to the terminal as control characters,
/// as from a real terminal.
fn send_signal(pgid: Option<i32>, pty_fd: Option<RawFd>, num: i32) {
    let ctrl = match num {
        2 => Some(0x03u8),
        3 => Some(0x1cu8),
        _ => None,
    };
    if let (Some(fd), Some(ch)) = (pty_fd, ctrl) {
        // SAFETY: `fd` is open while the relay has the terminal.
        unsafe { libc::write(fd, (&raw const ch).cast(), 1) };
        return;
    }
    if let (Some(pgid), Some(sig)) = (pgid, host_signal(num)) {
        // SAFETY: `killpg` has no memory effects.
        unsafe { libc::killpg(pgid, sig) };
    }
}

/// Map a Linux signal number of the host CLI to the signal of this host.
/// Some numbers are different on macOS, for example SIGUSR1.
/// Returns:
///   The host signal, or `None` for an unknown number.
pub(super) fn host_signal(linux: i32) -> Option<i32> {
    Some(match linux {
        1 => libc::SIGHUP,
        2 => libc::SIGINT,
        3 => libc::SIGQUIT,
        6 => libc::SIGABRT,
        9 => libc::SIGKILL,
        10 => libc::SIGUSR1,
        12 => libc::SIGUSR2,
        13 => libc::SIGPIPE,
        14 => libc::SIGALRM,
        15 => libc::SIGTERM,
        18 => libc::SIGCONT,
        19 => libc::SIGSTOP,
        20 => libc::SIGTSTP,
        28 => libc::SIGWINCH,
        _ => return None,
    })
}

/// Read one input message from the host.
/// Returns:
///   The data, a new terminal size, or `None` at the end of the input.
async fn next_input(input: &stdin::Client) -> Option<Input> {
    let response = input.read_request().send().promise.await.ok()?;
    let msg = response.get().ok()?.get_input().ok()?;
    match msg.which().ok()? {
        process_input::Stdin(frame) => match frame.ok()?.which().ok()? {
            data_frame::Data(data) => Some(Input::Data(data.ok()?.to_vec())),
            data_frame::Eof(()) => None,
        },
        process_input::Resize(size) => {
            let size = size.ok()?;
            Some(Input::Resize(size.get_rows(), size.get_cols()))
        }
    }
}

/// One input message from the host.
enum Input {
    Data(Vec<u8>),
    Resize(u16, u16),
}

/// Write the host input to the terminal and apply the size changes.
async fn relay_pty_input(input: stdin::Client, mut pty: pty_process::OwnedWritePty) {
    while let Some(msg) = next_input(&input).await {
        let ok = match msg {
            Input::Data(data) => pty.write_all(&data).await.is_ok(),
            Input::Resize(rows, cols) => pty.resize(pty_process::Size::new(rows, cols)).is_ok(),
        };
        if !ok {
            return;
        }
    }
}

/// Write the host input to the stdin pipe. The end of the input closes the
/// pipe.
async fn relay_pipe_input(input: stdin::Client, mut pipe: impl AsyncWrite + Unpin) {
    while let Some(msg) = next_input(&input).await {
        if let Input::Data(data) = msg
            && pipe.write_all(&data).await.is_err()
        {
            return;
        }
    }
}

/// `Process` capability of a host process.
struct ProcessImpl {
    /// Output frames from the relay.
    frames: RefCell<mpsc::Receiver<Frame>>,
    /// Requests to the relay.
    signals: mpsc::Sender<Signal>,
}

impl process::Server for ProcessImpl {
    // The host makes one poll at a time.
    #[allow(clippy::await_holding_refcell_ref)]
    async fn poll(
        self: Rc<Self>,
        _params: process::PollParams,
        mut results: process::PollResults,
    ) -> Result<(), capnp::Error> {
        let frame = self.frames.borrow_mut().recv().await;
        let mut next = results.get().init_next();
        match frame {
            Some(Frame::Stdout(data)) => next.init_stdout().set_data(&data),
            Some(Frame::Stderr(data)) => next.init_stderr().set_data(&data),
            Some(Frame::Exit(code)) => next.set_exit(code),
            None => return Err(capnp::Error::failed("process already exited".into())),
        }
        Ok(())
    }

    async fn signal(
        self: Rc<Self>,
        params: process::SignalParams,
        _results: process::SignalResults,
    ) -> Result<(), capnp::Error> {
        let num = params.get()?.get_signum();
        let _ = self.signals.send(Signal::Num(num)).await;
        Ok(())
    }

    async fn kill(
        self: Rc<Self>,
        _params: process::KillParams,
        _results: process::KillResults,
    ) -> Result<(), capnp::Error> {
        let _ = self.signals.send(Signal::Kill).await;
        Ok(())
    }
}

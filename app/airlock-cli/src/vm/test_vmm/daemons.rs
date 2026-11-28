//! Daemons of the fake guest.
//!
//! Runs the configured daemons as host processes with their output in log
//! files. Starts a daemon again after it exits, as its restart policy and
//! restart limit tell. A graceful stop sends the configured signal and
//! kills the daemon after the timeout.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use airlock_common::supervisor_capnp::{DaemonState, RestartPolicy, daemon_spec, daemon_status};
use tokio::process::Child;
use tokio::sync::oneshot;

use super::spawn::{self, Command, Groups, StdFiles};
use crate::util::VerifiedPath;

/// One daemon to run.
pub(super) struct Daemon {
    /// Name of the daemon. Also the name of its log dir.
    pub name: String,
    /// Program, arguments, env and cwd.
    pub command: Command,
    /// Linux signal number of the graceful stop.
    pub signal: i32,
    /// Time to wait after the signal before the kill. `0` waits forever.
    pub timeout_ms: u32,
    /// Restart policy.
    pub restart: RestartPolicy,
    /// Maximum number of restarts. `0` means no limit.
    pub max_restarts: u32,
}

/// Read the daemon `spec` of a boot request.
/// Args:
///  - `spec`: The daemon of the boot request
///  - `env`: Makes the host env from the guest env of the daemon
pub(super) fn parse(
    spec: daemon_spec::Reader<'_>,
    env: impl Fn(&[String]) -> Vec<(String, String)>,
) -> Result<Daemon, capnp::Error> {
    let texts = |list: capnp::text_list::Reader<'_>| -> Result<Vec<String>, capnp::Error> {
        list.iter().map(|t| Ok(t?.to_str()?.to_string())).collect()
    };
    let mut argv = texts(spec.get_command()?)?;
    if argv.is_empty() {
        return Err(capnp::Error::failed("daemon without command".into()));
    }
    let cmd = argv.remove(0);
    Ok(Daemon {
        name: spec.get_name()?.to_str()?.to_string(),
        command: Command {
            cmd,
            args: argv,
            env: env(&texts(spec.get_env()?)?),
            cwd: spec.get_cwd()?.to_str()?.to_string(),
        },
        signal: spec.get_signal(),
        timeout_ms: spec.get_timeout_ms(),
        restart: spec.get_restart()?,
        max_restarts: spec.get_max_restarts(),
    })
}

/// State of each daemon by name.
type States = Rc<RefCell<BTreeMap<String, DaemonState>>>;

/// The running daemons.
#[derive(Default)]
pub(super) struct DaemonSet {
    states: States,
    stops: RefCell<Vec<oneshot::Sender<()>>>,
}

impl DaemonSet {
    /// Start `daemons`, each with its log files in
    /// `<log_root>/<name>/{stdout,stderr}.log`.
    /// Returns:
    ///   The set, or error if a log file cannot be made.
    pub(super) fn start(
        daemons: Vec<Daemon>,
        log_root: &VerifiedPath,
        groups: &Rc<Groups>,
    ) -> anyhow::Result<Self> {
        let set = Self::default();
        for daemon in daemons {
            let (stdout, stderr) = open_logs(&log_root.join(&daemon.name)?)?;
            let (stop_tx, stop_rx) = oneshot::channel();
            set.states
                .borrow_mut()
                .insert(daemon.name.clone(), DaemonState::Running);
            set.stops.borrow_mut().push(stop_tx);
            tokio::task::spawn_local(run(
                daemon,
                Logs { stdout, stderr },
                Rc::clone(groups),
                stop_rx,
                Rc::clone(&set.states),
            ));
        }
        Ok(set)
    }

    /// Write the state of each daemon to `list`. Call it with a list of
    /// [`Self::len`] entries.
    pub(super) fn write_states(
        &self,
        mut list: capnp::struct_list::Builder<'_, daemon_status::Owned>,
    ) {
        for (i, (name, state)) in self.states.borrow().iter().enumerate() {
            let mut entry = list.reborrow().get(u32::try_from(i).unwrap_or(u32::MAX));
            entry.set_name(name);
            entry.set_state(*state);
        }
    }

    /// Get the number of daemons.
    pub(super) fn len(&self) -> u32 {
        u32::try_from(self.states.borrow().len()).unwrap_or(u32::MAX)
    }

    /// Start the graceful stop of all daemons.
    pub(super) fn shutdown(&self) {
        for stop in self.stops.borrow_mut().drain(..) {
            let _ = stop.send(());
        }
    }
}

/// Log files of a daemon.
struct Logs {
    stdout: std::fs::File,
    stderr: std::fs::File,
}

/// Make the log dir `dir` and open new log files in it.
fn open_logs(dir: &VerifiedPath) -> anyhow::Result<(std::fs::File, std::fs::File)> {
    dir.mkdirs()?;
    let open = |name: &str| -> anyhow::Result<std::fs::File> {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        Ok(dir.join(name)?.open_with(&options)?)
    };
    Ok((open("stdout.log")?, open("stderr.log")?))
}

/// Run one daemon until its restart policy ends it or a stop comes.
async fn run(
    daemon: Daemon,
    logs: Logs,
    groups: Rc<Groups>,
    mut stop: oneshot::Receiver<()>,
    states: States,
) {
    let set_state = |state| {
        states.borrow_mut().insert(daemon.name.clone(), state);
    };
    let mut attempts: u32 = 0;
    loop {
        if attempts > 0 {
            // The wait gets longer with each restart, as in the real guest.
            let wait = Duration::from_secs(u64::from(attempts));
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _ = &mut stop => break,
            }
        }
        let started = clone_logs(&logs).and_then(|(stdout, stderr)| {
            spawn::start(&daemon.command, StdFiles::Logs { stdout, stderr }, &groups)
        });
        attempts += 1;
        let code = match started {
            Ok((mut child, _)) => {
                tokio::select! {
                    code = groups.wait(&mut child) => code,
                    _ = &mut stop => {
                        let killed =
                            graceful_stop(child, &groups, daemon.signal, daemon.timeout_ms).await;
                        set_state(if killed { DaemonState::Killed } else { DaemonState::Stopped });
                        return;
                    }
                }
            }
            Err(e) => {
                tracing::warn!("test vm: daemon {}: {e}", daemon.name);
                -1
            }
        };
        let restart = match daemon.restart {
            RestartPolicy::Always => true,
            RestartPolicy::OnFailure => code != 0,
        };
        if !restart || (daemon.max_restarts > 0 && attempts > daemon.max_restarts) {
            break;
        }
    }
    set_state(DaemonState::Stopped);
}

/// Make copies of the log files for one start. All starts write to the
/// same files, one after the other.
fn clone_logs(logs: &Logs) -> std::io::Result<(std::fs::File, std::fs::File)> {
    Ok((logs.stdout.try_clone()?, logs.stderr.try_clone()?))
}

/// Send the Linux signal `signal` to the group of `child` and wait for its
/// exit. Kill the group after `timeout_ms` (`0` waits forever).
/// Returns:
///   `true` if the kill was necessary.
async fn graceful_stop(mut child: Child, groups: &Groups, signal: i32, timeout_ms: u32) -> bool {
    // The group stays recorded until the wait reaps the leader, so the PID
    // is not free before the kill below.
    let pgid = child.id().map(u32::cast_signed);
    if let (Some(pgid), Some(sig)) = (pgid, spawn::host_signal(signal)) {
        // SAFETY: `killpg` has no memory effects.
        unsafe { libc::killpg(pgid, sig) };
    }
    if timeout_ms == 0 {
        groups.wait(&mut child).await;
        return false;
    }
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    if tokio::time::timeout(timeout, groups.wait(&mut child))
        .await
        .is_ok()
    {
        return false;
    }
    if let Some(pgid) = pgid {
        // SAFETY: `killpg` has no memory effects.
        unsafe { libc::killpg(pgid, libc::SIGKILL) };
    }
    groups.wait(&mut child).await;
    true
}

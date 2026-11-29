//! Environment of the user's shell on the host.
//!
//! Runs the shell of the user as an interactive login shell in a project
//! directory and reads the environment that its startup files make. Tools
//! that the shell activates, for example mise, can thus set the variables
//! of the project. A sandbox that an editor starts then gets the same
//! environment as a sandbox that the user starts from a terminal.
//!
//! The shell runs airlock again to write the environment. Thus the output
//! format does not depend on the shell type or on the host tools.

use std::ffi::{CStr, OsStr, OsString};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::messages;
use crate::util::VerifiedPath;

/// Time limit for the startup files and the environment output.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Size limit of the shell output.
const OUTPUT_CAP: usize = 4 * 1024 * 1024;

/// Text before and after the environment in the shell output. The startup
/// files can write other text.
const MARKER: &[u8] = b"__AIRLOCK_SHELL_ENV__";

/// Variable that gives the shell the program that writes the environment.
/// The program does not write it.
const WRITER_VAR: &str = "AIRLOCK_SHELL_ENV_WRITER";

/// Environment variables as name and value pairs.
pub type ShellEnv = Vec<(OsString, OsString)>;

/// The shell of the user and the program that writes its environment.
#[derive(Clone, Debug)]
pub struct HostShell {
    /// Shell program of the user.
    pub shell: OsString,
    /// Program that writes the environment as `write_env` does. The shell
    /// runs it with the arguments `internal shell-env`.
    pub writer: OsString,
}

impl HostShell {
    /// Get the shell of the user: the value of `SHELL`, else the login
    /// shell of the user account, else `/bin/sh`. The writer is this
    /// airlock binary.
    /// Returns:
    ///   The shell, or error if the airlock binary is not found.
    pub fn of_user() -> anyhow::Result<Self> {
        let shell = std::env::var_os("SHELL")
            .filter(|shell| !shell.is_empty())
            .or_else(account_shell)
            .unwrap_or_else(|| "/bin/sh".into());
        let (exe, _) = super::launch::sandbox_process_program()?;
        Ok(Self {
            shell,
            writer: exe.to_path()?.as_os_str().to_owned(),
        })
    }
}

/// Get the login shell of the user account of this process.
/// Returns:
///   The shell, or `None` if the account has no shell entry.
// Editors that a desktop launcher starts can have no `SHELL`.
fn account_shell() -> Option<OsString> {
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: an all-zero `passwd` is valid. `getpwuid_r` writes into it
    // and into `buf`, and it is thread-safe.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call, and `buf.len()` is the
    // size of `buf`.
    let rc = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &raw mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() || pwd.pw_shell.is_null() {
        return None;
    }
    // SAFETY: `pw_shell` points to a NUL-terminated string in `buf`.
    let shell = unsafe { CStr::from_ptr(pwd.pw_shell) };
    let shell = OsStr::from_bytes(shell.to_bytes());
    (!shell.is_empty()).then(|| shell.to_owned())
}

/// Write the environment of this process between two markers to the
/// standard output, as NUL-terminated `NAME=VALUE` entries. The user's
/// shell runs this as `airlock internal shell-env`.
/// Returns:
///   The exit code: 0, or 1 if the write fails.
pub fn write_env() -> i32 {
    let out = env_bytes(std::env::vars_os());
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(&out).and_then(|()| stdout.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Make the output of [`write_env`] for the variables `vars`.
fn env_bytes(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<u8> {
    let mut out = MARKER.to_vec();
    for (name, value) in vars {
        if name == WRITER_VAR {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(MARKER);
    out
}

/// Get the environment of the user's shell in `dir`.
/// Args:
///  - `host`: The shell and the program that writes the environment
///  - `dir`: Working directory of the shell: the project directory
///
/// Returns:
///   The environment, or error if the shell does not start, or does not
///   give its environment in the time limit.
pub async fn capture(host: &HostShell, dir: &VerifiedPath) -> anyhow::Result<ShellEnv> {
    let name = host.shell.to_string_lossy();
    let mut cmd = tokio::process::Command::new(&host.shell);
    // Interactive: mise and similar tools activate in the rc files of the
    // interactive shell. Login: macOS terminals start login shells. The
    // writer path is in a variable, because the quote rules of shells are
    // different.
    cmd.args(["-l", "-i", "-c", &format!("\"${WRITER_VAR}\" internal shell-env")])
        .env(WRITER_VAR, &host.writer)
        .current_dir(dir.to_path()?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // SAFETY: `setsid` is async-signal-safe.
    // A new session has no controlling terminal. Thus the interactive shell
    // cannot stop on terminal access. The shell is also the leader of a new
    // process group, so the guard below stops all of its processes.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow::anyhow!(messages::shell_env::start_failed(&name, e)))?;
    let mut stdout = child.stdout.take().expect("stdout is piped");
    // Drops before `child`: the group must stop while the shell is not
    // reaped, so that its group ID is not free for a new process.
    let group = GroupGuard(child.id());
    let result = tokio::time::timeout(TIMEOUT, read_env(&mut stdout)).await;
    // The shell can still run, for example its logout files, or jobs that
    // the startup files started. The environment is complete, so stop them.
    drop(group);
    if let Err(e) = child.wait().await {
        tracing::debug!("wait for shell: {e}");
    }
    match result {
        Ok(Some(env)) => Ok(env),
        Ok(None) => Err(anyhow::anyhow!(messages::shell_env::no_env(&name))),
        Err(_) => Err(anyhow::anyhow!(messages::shell_env::timeout(
            &name,
            TIMEOUT.as_secs()
        ))),
    }
}

/// Stops the process group of the shell when it drops, also when the
/// caller stops the capture.
struct GroupGuard(Option<u32>);

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            crate::util::process::kill_group(pid);
        }
    }
}

/// Read the shell output until the environment is complete.
/// Returns:
///   The environment, or `None` if the output ends or gets too large
///   before the end marker.
async fn read_env(out: &mut (impl AsyncRead + Unpin)) -> Option<ShellEnv> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    // Position after the start marker, when it is found.
    let mut start = None;
    // No marker starts before this position.
    let mut scanned = 0;
    loop {
        let n = out.read(&mut chunk).await.ok()?;
        if n == 0 || buf.len() + n > OUTPUT_CAP {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        while let Some(pos) = find_marker(&buf[scanned..]).map(|p| p + scanned) {
            scanned = pos + MARKER.len();
            match start {
                None => start = Some(scanned),
                Some(start) => return Some(parse(&buf[start..pos])),
            }
        }
        // A marker can start in the last bytes and end in the next read.
        scanned = scanned.max(buf.len().saturating_sub(MARKER.len() - 1));
    }
}

/// Find the first marker in `data`.
fn find_marker(data: &[u8]) -> Option<usize> {
    data.windows(MARKER.len()).position(|w| w == MARKER)
}

/// Parse NUL-terminated `NAME=VALUE` entries. Skips entries without a
/// name.
fn parse(data: &[u8]) -> ShellEnv {
    data.split(|b| *b == 0)
        .filter_map(|entry| {
            // A name is not empty. Thus the separator is after the first
            // byte.
            let eq = entry.iter().skip(1).position(|b| *b == b'=')? + 1;
            Some((
                OsString::from_vec(entry[..eq].to_vec()),
                OsString::from_vec(entry[eq + 1..].to_vec()),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::ReadBuf;

    use super::*;

    /// Reader that gives one byte per read.
    struct OneByteReader<'a>(&'a [u8]);

    impl AsyncRead for OneByteReader<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some((first, rest)) = self.0.split_first() {
                buf.put_slice(&[*first]);
                self.0 = rest;
            }
            Poll::Ready(Ok(()))
        }
    }

    /// Test that the shell output reader gets the variables that the
    /// writer writes, also with other text and small reads. The reader and
    /// the writer must use the same format.
    ///   1. Write variables with `=`, a new line and the writer variable
    ///   2. Put a banner before and after the output
    ///   3. Read the output one byte at a time, so that the markers split
    ///   4. Check that the variables are the same, without the writer
    ///      variable
    #[test]
    fn reader_gets_writer_variables_from_banner_output_in_small_reads() {
        let var = |n: &str, v: &str| (OsString::from(n), OsString::from(v));
        let vars = vec![
            var("A", "x=y z"),
            var("MULTI", "line 1\nline 2"),
            var(WRITER_VAR, "/bin/airlock"),
            var("EMPTY", ""),
        ];
        let mut output = b"welcome\n__AIRLOCK".to_vec();
        output.extend(env_bytes(vars.clone()));
        output.extend_from_slice(b"bye\n");
        let mut mock = OneByteReader(&output);
        let env = crate::test_cfg::block_on_local(read_env(&mut mock)).unwrap();
        let expected: ShellEnv = vars.into_iter().filter(|(n, _)| n != WRITER_VAR).collect();
        assert_eq!(env, expected);
    }
}

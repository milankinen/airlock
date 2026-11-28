//! Sandbox that boots with the test VM backend: the real host side of the
//! boot, and host processes in place of the VM.

use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::mpsc;

use super::packs::test_packs;
use super::start::{StartProject, fake_image};
use crate::approval::{Approval, Approver, Decision, GrantPrompt};
use crate::cli::LogLevel;
use crate::rpc::{Process, ProcessEvent};
use crate::sandbox::process::vm::session::session_boot;
use crate::sandbox::{self, BootOptions, NoticeLog, ProcessSpec, SandboxLock, Vm};
use crate::services::Services;

/// Name of the image of the test sandboxes.
const IMAGE: &str = "test-vm-image";

/// A project with a sandbox for boots with the test backend.
pub struct TestVmProject {
    start: StartProject,
    toml: String,
}

impl TestVmProject {
    /// Make a project with the project file `toml` and make its sandbox
    /// with the fake start steps. Call it out of a runtime.
    pub fn new(toml: &str) -> Self {
        let toml = format!("image = \"{IMAGE}\"\n{toml}");
        let start = StartProject::new(test_packs());
        start.start(&toml, true).unwrap();
        Self { start, toml }
    }

    /// The project with the sandbox.
    pub fn start(&self) -> &StartProject {
        &self.start
    }

    /// Boot the sandbox with the test backend, as a session does. Call it
    /// in a `LocalSet`.
    pub async fn boot(&self) -> TestVm {
        let (lock, project) = self.start.open(&self.toml).await;
        let image = fake_image(IMAGE);
        let options = BootOptions {
            log_level: LogLevel::Info,
            quiet: true,
            project_share: true,
            vmm: crate::vm::load_backend(crate::settings::Vmm::Test).unwrap(),
        };
        let approver: Rc<dyn Approver> = Rc::new(DenyAll);
        let boot = session_boot(project, &image, options, approver, NoticeLog::new()).unwrap();
        let vm = sandbox::boot(boot.spec).await.unwrap();
        TestVm {
            vm,
            _services: boot.services,
            _lock: lock,
        }
    }
}

/// A booted sandbox of the test backend.
pub struct TestVm {
    /// The booted VM.
    pub vm: Vm,
    _services: Services,
    _lock: SandboxLock,
}

impl TestVm {
    /// Start `argv` in the sandbox.
    /// Args:
    ///  - `argv`: Command and arguments
    ///  - `pty`: Terminal size, or `None` for pipes
    ///
    /// Returns:
    ///   The process, and the sender of its stdin. Drop the sender for end
    ///   of file.
    pub async fn spawn(
        &self,
        argv: &[&str],
        pty: Option<(u16, u16)>,
    ) -> (Process, mpsc::Sender<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(4);
        let process = self
            .vm
            .spawn(ProcessSpec {
                argv: argv.iter().map(ToString::to_string).collect(),
                cwd: None,
                env: vec![],
                unset: vec![],
                stdin: crate::sandbox::process::channel_stdin(rx),
                pty,
            })
            .await
            .unwrap();
        (process, tx)
    }

    /// Stop the sandbox.
    pub async fn shutdown(self) {
        Box::pin(self.vm.shutdown()).await.unwrap();
    }
}

/// Output of a process to its exit.
#[derive(Debug, Default)]
pub struct Output {
    /// All stdout bytes as text.
    pub stdout: String,
    /// All stderr bytes as text.
    pub stderr: String,
    /// Exit code. `-1` if a signal stopped the process.
    pub code: i32,
}

/// Read the output of `process` until it exits. Fails after 10 s.
pub async fn output(process: &Process) -> Output {
    let mut out = Output::default();
    let read = async {
        loop {
            match process.poll().await.unwrap() {
                ProcessEvent::Stdout(data) => out.stdout.push_str(&String::from_utf8_lossy(&data)),
                ProcessEvent::Stderr(data) => out.stderr.push_str(&String::from_utf8_lossy(&data)),
                ProcessEvent::Exit(code) => {
                    out.code = code;
                    return;
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("process exits in time");
    out
}

/// Approver that denies all requests.
struct DenyAll;

impl Approver for DenyAll {
    fn approve(
        &self,
        _prompt: GrantPrompt,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Approval> + 'static>> {
        Box::pin(std::future::ready(Decision::Deny("test".into()).into()))
    }
}

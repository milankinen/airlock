//! Tests for the boot of the test backend and its processes.

use crate::test_cfg::block_on_local;
use crate::test_cfg::test_vm::{TestVmProject, output};

/// Linux signal number of SIGTERM, as the host CLI sends it.
const SIGTERM: i32 = 15;

/// Test that a booted test sandbox runs commands with pipes and with a
/// terminal, and gives their output and exit code to the host. The host
/// CLI flow must work without a VM.
///   1. Boot a sandbox with the test backend
///   2. Run a shell command with pipes and check stdout, stderr and the
///      exit code
///   3. Run the same command in a terminal and check the output
///   4. Run `pwd` and check that it runs in the project dir
///   5. Send input to `cat` and check that it comes back after end of file
#[test]
fn processes_run_with_pipes_and_terminal_and_give_output_and_exit_code() {
    let project = TestVmProject::new("");
    let dir = project.start().project_dir();
    block_on_local(async {
        let vm = project.boot().await;

        let script = ["sh", "-c", "echo hi; echo err >&2; exit 3"];
        let (process, _stdin) = vm.spawn(&script, None).await;
        let out = output(&process).await;
        assert_eq!(
            (out.stdout.as_str(), out.stderr.as_str(), out.code),
            ("hi\n", "err\n", 3)
        );

        let (process, _stdin) = vm.spawn(&script, Some((24, 80))).await;
        let out = output(&process).await;
        // The terminal gives both streams as one, with CR LF line ends.
        assert!(out.stdout.contains("hi\r\n"), "{out:?}");
        assert!(out.stdout.contains("err\r\n"), "{out:?}");
        assert_eq!(out.code, 3);

        let (process, _stdin) = vm.spawn(&["pwd", "-P"], None).await;
        assert_eq!(output(&process).await.stdout.trim(), dir.to_str().unwrap());

        let (process, stdin) = vm.spawn(&["cat"], None).await;
        stdin.send(b"echo me".to_vec()).await.unwrap();
        drop(stdin);
        let out = output(&process).await;
        assert_eq!((out.stdout.as_str(), out.code), ("echo me", 0));

        vm.shutdown().await;
    });
}

/// Test that a signal and a kill of the host stop a process, and that the
/// sandbox stop leaves no process. A stopped sandbox must not leave host
/// processes behind.
///   1. Start `sleep` two times and stop one with SIGTERM and one with a
///      kill. Check exit code -1 for both.
///   2. Start a shell that prints its PID and then waits
///   3. Stop the sandbox and check that the shell process is gone
#[test]
fn signal_kill_and_stop_end_processes() {
    let project = TestVmProject::new("");
    block_on_local(async {
        let vm = project.boot().await;

        let (process, _stdin) = vm.spawn(&["sleep", "30"], None).await;
        process.signal(SIGTERM).await.unwrap();
        assert_eq!(output(&process).await.code, -1);

        let (process, _stdin) = vm.spawn(&["sleep", "30"], Some((24, 80))).await;
        process.kill().await.unwrap();
        assert_eq!(output(&process).await.code, -1);

        let (process, _stdin) = vm.spawn(&["sh", "-c", "echo $$; sleep 30"], None).await;
        let pid: i32 = match process.poll().await.unwrap() {
            crate::rpc::ProcessEvent::Stdout(data) => {
                String::from_utf8(data).unwrap().trim().parse().unwrap()
            }
            _ => panic!("no PID"),
        };
        vm.shutdown().await;
        // SAFETY: Signal 0 only checks the process.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "process {pid} is alive");
    });
}

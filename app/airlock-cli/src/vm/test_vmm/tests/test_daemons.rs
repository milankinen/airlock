//! Tests for the daemons of the test backend.

use std::time::Duration;

use crate::rpc::DaemonState;
use crate::test_cfg::block_on_local;
use crate::test_cfg::test_vm::TestVmProject;

/// Daemons of the test: one that fails and restarts two times, one that
/// stops on SIGTERM, and one that ignores SIGTERM.
const DAEMONS: &str = r#"
[daemons.flaky]
command = ["sh", "-c", "echo run; exit 1"]
restart = "on-failure"
max_restarts = 2

[daemons.polite]
command = ["sleep", "30"]
timeout = 1

[daemons.stubborn]
command = ["sh", "-c", "trap '' TERM; sleep 30"]
timeout = 1
"#;

/// Test that the test backend runs the configured daemons with their
/// restart policy, writes their logs and stops them gracefully. Tests of
/// the daemon flow of the host need this behavior.
///   1. Boot a sandbox with three daemons
///   2. Wait until the failing daemon is stopped after two restarts, and
///      check that its log has three runs
///   3. Stop the daemons and check that the daemon that ignores SIGTERM is
///      killed and the other daemon is stopped
#[test]
fn daemons_restart_write_logs_and_stop_gracefully() {
    let project = TestVmProject::new(DAEMONS);
    let logs = project.start().sandbox_dir().join("process/daemons");
    block_on_local(async {
        let vm = project.boot().await;
        let supervisor = vm.vm.supervisor();
        let state = async |name: &str| {
            let states = supervisor.poll_daemons().await.unwrap();
            states.into_iter().find(|(n, _)| n == name).unwrap().1
        };

        // The restarts wait 1 s and then 2 s.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while state("flaky").await != DaemonState::Stopped {
            assert!(tokio::time::Instant::now() < deadline, "flaky still runs");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let log = std::fs::read_to_string(logs.join("flaky/stdout.log")).unwrap();
        assert_eq!(log, "run\nrun\nrun\n");
        assert_eq!(state("polite").await, DaemonState::Running);

        supervisor.shutdown_daemons().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while state("stubborn").await == DaemonState::Running
            || state("polite").await == DaemonState::Running
        {
            assert!(tokio::time::Instant::now() < deadline, "daemons still run");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(state("polite").await, DaemonState::Stopped);
        assert_eq!(state("stubborn").await, DaemonState::Killed);

        vm.shutdown().await;
    });
}

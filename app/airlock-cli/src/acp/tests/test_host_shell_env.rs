//! Tests for a sandbox that an agent starts with the environment of the
//! user's shell.

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{Value, json};

use crate::acp::agent::launcher::SandboxProcessLauncher;
use crate::cli::LogLevel;
use crate::sandbox::HostShell;
use crate::sandbox::process::client::{LaunchOpts, ProcessLauncher};
use crate::sandbox::process::init::Mode;
use crate::test_cfg::acp::{TestClient, test_config};
use crate::test_cfg::oci::verified_dir;
use crate::test_cfg::sandboxes::data_dir_sandbox;
use crate::test_cfg::{block_on_local, temp_dir, test_context};
use crate::vault::{Vault, VaultStorageType};

/// A shell that reads a variable from a file in its working directory, as
/// mise does from the project config. Its startup also writes a banner
/// to the output. Then it runs the command of `-c`.
const USER_SHELL: &str = r#"#!/bin/sh
[ "$1 $2 $3" = "-l -i -c" ] || exit 9
FROM_SHELL="$(cat ./shell-value)"
export FROM_SHELL
echo 'welcome to the shell'
exec /bin/sh -c "$4"
"#;

/// A shell that stops in its startup files and runs no command.
const BROKEN_SHELL: &str = "#!/bin/sh\necho 'rc file error'\nexit 1\n";

/// Writes the environment in the format of `airlock internal shell-env`.
/// The test binary cannot run airlock commands.
const ENV_WRITER: &str = "#!/bin/sh\n\
printf '__AIRLOCK_SHELL_ENV__'\n\
env -0\n\
printf '__AIRLOCK_SHELL_ENV__'\n";

/// A sandbox process that writes its variable from the shell and its
/// working directory as the error, and fails.
const REPORTING_SANDBOX_PROCESS: &str = r#"read -r init <&$1
echo "env: $FROM_SHELL in $PWD" >&2
exit 4"#;

/// Write an executable script.
fn write_script(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Register a prepared sandbox for a new project with the file
/// `shell-value`, and send `session/new` for it. The proxy starts the
/// sandbox with the environment of `shell`.
/// Returns:
///   The response and the project dir.
fn new_session_with_shell(shell: &str) -> (Value, String) {
    let home = temp_dir();
    let context = test_context(
        home.path(),
        Vault::for_storage_type(VaultStorageType::Disabled),
    );
    let project_tmp = temp_dir();
    let project = std::fs::canonicalize(project_tmp.path()).unwrap();
    let (_, dir) = data_dir_sandbox(&context, &project);
    // A sandbox that `airlock start` prepared: a disk and a last config.
    std::fs::write(dir.join(crate::vm::disk::DISK_FILE), b"").unwrap();
    crate::sandbox::meta::save_last_run_config(
        &verified_dir(&dir),
        json!({}),
        crate::sandbox::meta::HostPaths::default(),
    )
    .unwrap();
    std::fs::write(project.join("shell-value"), "a=b c").unwrap();
    let shell_path = home.path().join("user-shell");
    write_script(&shell_path, shell);
    let writer_path = home.path().join("env-writer");
    write_script(&writer_path, ENV_WRITER);

    let opts = LaunchOpts {
        log_level: LogLevel::Info,
        verbose: false,
        quiet: true,
        mode: Mode::Acp,
        host_shell: Some(HostShell {
            shell: shell_path.into_os_string(),
            writer: writer_path.into_os_string(),
        }),
    };
    let args: Vec<OsString> = vec!["-c".into(), REPORTING_SANDBOX_PROCESS.into(), "bash".into()];
    let process_launcher =
        ProcessLauncher::with_program(opts, verified_dir("/bin/bash".as_ref()), args);
    // The test launcher takes the shell from its own launch options.
    let launcher = SandboxProcessLauncher {
        context,
        follow_git_worktree: false,
        env: vec![],
        log_level: LogLevel::Info,
        host_shell: None,
        launcher: Some(process_launcher),
    };

    let response = block_on_local(async {
        let mut client = TestClient::start(launcher, test_config(true));
        client.initialize(json!({})).await;
        let params = json!({ "cwd": project.to_str().unwrap(), "mcpServers": [] });
        client.request(2, "session/new", params).await.0
    });
    (response, project.display().to_string())
}

/// Test that a sandbox that an agent starts gets the environment of the
/// user's shell in the project dir. Tools such as mise set the project
/// variables only in the shell of the user.
///   1. Register a sandbox with the config of a last start
///   2. Use a user shell that sets a variable from a project file and
///      writes a banner, and a sandbox process that writes the variable
///      and its dir as an error
///   3. Send `session/new` for the project
///   4. Check that the error has the variable value and the project dir
#[test]
fn agent_sandbox_start_gets_environment_of_user_shell_in_project_dir() {
    let (response, project) = new_session_with_shell(USER_SHELL);
    let expected = format!("airlock: env: a=b c in {project}");
    assert_eq!(response["error"]["message"], expected, "{response}");
}

/// Test that a user shell that gives no environment fails the session
/// request with a clear error. A start with the editor environment would
/// show only later as missing variables.
///   1. Use a user shell that exits in its startup files
///   2. Send `session/new` for the project
///   3. Check that the error names the shell and the missing environment
#[test]
fn user_shell_without_environment_fails_session_request() {
    let (response, _) = new_session_with_shell(BROKEN_SHELL);
    let message = response["error"]["message"].as_str().unwrap();
    assert!(message.contains("user-shell"), "{response}");
    assert!(
        message.contains("did not give its environment"),
        "{response}"
    );
}

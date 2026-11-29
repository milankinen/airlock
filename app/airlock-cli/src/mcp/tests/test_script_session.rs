//! Tests for script MCP servers: the host runs only the script content
//! that the user approved.

use std::path::Path;

use airlock_common::supervisor_capnp::mcp_host;

use crate::mcp::script::{PrepareInput, prepare};
use crate::sandbox::meta::HostPaths;
use crate::sandbox::start::config_change::host_paths;
use crate::test_cfg::mcp_session::{Event, next, open, send};
use crate::test_cfg::oci::verified_dir;
use crate::test_cfg::{
    block_on_local, host_env_vault, resolve_project_toml, rpc_loopback, temp_dir,
};

/// Project config with one script server.
const TOOL: &str = r#"
[mcp.tool]
script = "./tool.sh"
args = ["arg1"]
"#;

/// Script that writes its version, its argument and its path, then each
/// input line back.
fn script(version: &str) -> String {
    format!("#!/bin/sh\necho \"{version} $1 $0\"\nwhile read -r l; do echo \"$l\"; done\n")
}

/// Check the scripts of `TOOL` in the project `cwd` against `approved` and
/// serve the servers to a guest client over RPC.
/// Returns:
///   The client, or error if a copy cannot be made.
fn served(cwd: &Path, sandbox: &Path, approved: &HostPaths) -> anyhow::Result<mcp_host::Client> {
    let config = resolve_project_toml(TOOL).unwrap().values;
    let cwd = verified_dir(cwd);
    let scripts = prepare(&PrepareInput {
        config: &config.mcp,
        approved,
        home: &cwd,
        cwd: &cwd,
        sandbox_dir: &verified_dir(sandbox),
    })?;
    let host = crate::mcp::resolve(&config.mcp, &scripts, &host_env_vault(&[]), &cwd)
        .unwrap()
        .expect("enabled servers");
    Ok(rpc_loopback(
        capnp_rpc::new_client::<mcp_host::Client, _>(host).client,
    ))
}

/// Test that a script server runs a copy of the approved script, and that
/// a script that changed after the approval refuses its server at the
/// next start. Code in
/// the sandbox can change the script in the project dir.
///   1. Write the script and get its approved hash from the config check
///   2. Serve the server, then change the script in the project dir
///   3. Open a session and check that the approved version runs from the
///      sandbox dir, with the configured argument
///   4. Serve again with the same approval and check that the guest
///      cannot open the server and gets the reason
#[test]
fn script_server_runs_approved_copy_and_refuses_changed_script() {
    let project = temp_dir();
    let sandbox = temp_dir();
    let cwd = project.path().canonicalize().unwrap();
    let sandbox_dir = sandbox.path().canonicalize().unwrap();
    let file = cwd.join("tool.sh");
    std::fs::write(&file, script("v1")).unwrap();
    let values = resolve_project_toml(TOOL).unwrap().values;
    let approved = host_paths(&values, &verified_dir(&cwd), &verified_dir(&cwd));

    block_on_local(async {
        let host = served(&cwd, &sandbox_dir, &approved).unwrap();
        std::fs::write(&file, script("v2")).unwrap();
        let (session, mut events) = open(&host, "tool", false).await.unwrap();
        let Event::Message(first) = next(&mut events).await else {
            panic!("no first line");
        };
        let copy = sandbox_dir.join("mcp-scripts/tool/tool.sh");
        assert_eq!(first, format!("v1 arg1 {}", copy.display()));
        send(&session, r#"{"id":1}"#).await.unwrap();
        assert_eq!(
            next(&mut events).await,
            Event::Message(r#"{"id":1}"#.into())
        );
    });

    // A changed script refuses only its server. The sandbox still starts.
    block_on_local(async {
        let host = served(&cwd, &sandbox_dir, &approved).unwrap();
        let Err(err) = open(&host, "tool", false).await else {
            panic!("changed script started");
        };
        assert!(
            err.contains("changed after the configuration check"),
            "{err}"
        );
    });
}

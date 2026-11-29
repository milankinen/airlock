//! Script MCP servers.
//!
//! A host MCP server can run a script file instead of a command, for
//! example a project tool with a `#!` line. Code in the sandbox can change
//! the files of the project. Thus the config check also compares a hash of
//! the script content, and the user must approve a changed script.
//!
//! At the sandbox start, the host reads each script one time and compares
//! it with the approved hash. A script that is different from the approved
//! one stops the start. The host keeps a private copy of the approved
//! content, and the server sessions run that copy. Thus a change of the
//! script after the check has no effect until the user approves it at a
//! later start.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use sha2::{Digest, Sha256};

use crate::config::config_values::McpServer;
use crate::messages;
use crate::sandbox::HostPaths;
use crate::util::VerifiedPath;

/// Maximum size of a script file.
const SCRIPT_CAP: u64 = 4 * 1024 * 1024;

/// Name of the directory in the sandbox directory with the script copies.
const COPY_DIR: &str = "mcp-scripts";

/// Return the config key of the script of the server `name`. The host
/// paths of the config check use it.
pub(crate) fn config_key(name: &str) -> String {
    format!("mcp.{name}.script")
}

/// Read the script file `path`.
/// Returns:
///   The content and its SHA-256 hash in hex, or error if the read fails
///   or the file is too large.
pub(crate) fn read(path: &VerifiedPath) -> io::Result<(Vec<u8>, String)> {
    let mut content = Vec::new();
    path.open()?
        .take(SCRIPT_CAP.saturating_add(1))
        .read_to_end(&mut content)?;
    if content.len() as u64 > SCRIPT_CAP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            messages::util::file_too_large(path, SCRIPT_CAP),
        ));
    }
    let hash = hex::encode(Sha256::digest(&content));
    Ok((content, hash))
}

/// The resolved path text of `path` for the host paths of the config
/// check.
/// Returns:
///   The path, or error if it does not resolve or is not UTF-8. A lossy
///   text could make two paths equal.
pub(crate) fn resolved_text(path: &VerifiedPath) -> io::Result<String> {
    path.to_entry_path()?
        .to_str()
        .map(ToString::to_string)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, messages::mcp::PATH_NOT_UTF8))
}

/// Where the script copies go and which scripts the user approved.
pub(crate) struct PrepareInput<'a> {
    /// The `[mcp]` entries of the config
    pub(crate) config: &'a BTreeMap<String, McpServer>,
    /// Host paths that the user approved, with the script hashes (the host
    /// paths of the last run)
    pub(crate) approved: &'a HostPaths,
    /// Home dir of the user. It expands `~`
    pub(crate) home: &'a VerifiedPath,
    /// Project directory. Relative script paths start here
    pub(crate) cwd: &'a VerifiedPath,
    /// Sandbox directory. The script copies go here
    pub(crate) sandbox_dir: &'a VerifiedPath,
}

/// The prepared scripts of the script servers.
#[derive(Debug, Default)]
pub(crate) struct Scripts {
    /// Program path of the private copy, by server name
    pub(crate) programs: BTreeMap<String, String>,
    /// Reason by server name, for each server whose script does not read
    /// or is not the approved script. The guest cannot start these
    /// servers.
    pub(crate) refused: BTreeMap<String, String>,
}

/// Check the scripts of the enabled script servers against the approved
/// hashes, and make a private copy of each one. Removes the copies of an
/// earlier start. A script that does not read or is not approved refuses
/// only its server: the sandbox can start without it.
/// Returns:
///   The prepared scripts, or error if a copy cannot be made.
pub(crate) fn prepare(input: &PrepareInput<'_>) -> anyhow::Result<Scripts> {
    let copy_dir = input.sandbox_dir.join(COPY_DIR)?;
    // The sandbox lock allows one boot at a time. Thus no session of an
    // other boot runs a copy in this dir.
    match copy_dir.remove_dir_all() {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut scripts = Scripts::default();
    for (name, server) in input.config.iter().filter(|(_, s)| s.enabled) {
        let Some(script) = &server.script else {
            continue;
        };
        match check(input, name, script) {
            Ok((path, content)) => {
                let program = write_copy(&copy_dir.join(name)?, &path, &content)?;
                scripts.programs.insert(name.clone(), program);
            }
            Err(reason) => {
                tracing::warn!("{reason}");
                scripts.refused.insert(name.clone(), reason);
            }
        }
    }
    Ok(scripts)
}

/// Read the script `script` of the server `name` and compare it with the
/// approved entry. The entry must have the same file and the same
/// content. A missing entry, for example in the config of an older
/// airlock, is not an approval.
/// Returns:
///   The script path and its content, or the reason of the refusal.
fn check(
    input: &PrepareInput<'_>,
    name: &str,
    script: &str,
) -> Result<(VerifiedPath, Vec<u8>), String> {
    let failed = |e: &dyn std::fmt::Display| messages::mcp::script_read_failed(name, script, e);
    let path =
        crate::vm::mount::host_path(script, input.home, input.cwd).map_err(|e| failed(&e))?;
    let (content, hash) = read(&path).map_err(|e| failed(&e))?;
    let resolved = resolved_text(&path).map_err(|e| failed(&e))?;
    let approved = input
        .approved
        .get(&config_key(name))
        .is_some_and(|a| a.resolved == resolved && a.sha256.as_deref() == Some(&hash));
    if !approved {
        return Err(messages::mcp::script_not_approved(name, script));
    }
    Ok((path, content))
}

/// Write `content` of the script `path` to a new executable file in `dir`.
/// Keeps the file name: a tool can use it.
/// Returns:
///   The path of the copy.
fn write_copy(dir: &VerifiedPath, path: &VerifiedPath, content: &[u8]) -> anyhow::Result<String> {
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!(messages::mcp::script_no_file_name(path)))?;
    dir.mkdirs()?;
    let copy = dir.join(file_name)?;
    copy.open_with(
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700),
    )?
    .write_all(content)?;
    Ok(resolved_text(&copy)?)
}

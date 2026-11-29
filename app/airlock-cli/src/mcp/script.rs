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
pub(crate) fn resolved_text(path: &VerifiedPath) -> io::Result<String> {
    Ok(path.to_entry_path()?.display().to_string())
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

/// Check the scripts of the enabled script servers against the approved
/// hashes, and make a private copy of each one. Removes the copies of
/// an earlier start.
/// Returns:
///   The path of the copy by server name, or error if a script does not
///   read or is not the approved script.
pub(crate) fn prepare(input: &PrepareInput<'_>) -> anyhow::Result<BTreeMap<String, String>> {
    let copy_dir = input.sandbox_dir.join(COPY_DIR)?;
    match copy_dir.remove_dir_all() {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut copies = BTreeMap::new();
    for (name, server) in input.config.iter().filter(|(_, s)| s.enabled) {
        let Some(script) = &server.script else {
            continue;
        };
        let failed = |e: &dyn std::fmt::Display| {
            anyhow::anyhow!(messages::mcp::script_read_failed(name, script, e))
        };
        let path =
            crate::vm::mount::host_path(script, input.home, input.cwd).map_err(|e| failed(&e))?;
        let (content, hash) = read(&path).map_err(|e| failed(&e))?;
        let resolved = resolved_text(&path).map_err(|e| failed(&e))?;
        // The approved entry must have the same file and the same content.
        // A missing entry, for example in the config of an older airlock,
        // is not an approval.
        let approved = input
            .approved
            .get(&config_key(name))
            .is_some_and(|a| a.resolved == resolved && a.sha256.as_deref() == Some(&hash));
        if !approved {
            anyhow::bail!(messages::mcp::script_not_approved(name, script));
        }
        // Keep the file name: a tool can use it, for example the lock file
        // name of `uv`.
        let file_name = path.file_name().ok_or_else(|| failed(&"no file name"))?;
        let dir = copy_dir.join(name)?;
        dir.mkdirs()?;
        let copy = dir.join(file_name)?;
        copy.open_with(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700),
        )?
        .write_all(&content)?;
        let program = copy
            .to_path()?
            .to_str()
            .ok_or_else(|| failed(&"path is not UTF-8"))?;
        copies.insert(name.clone(), program.to_string());
    }
    Ok(copies)
}

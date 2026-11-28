//! Helpers that make sandboxes of both kinds: in the data directory, and in
//! the project directory as older airlock versions made them.

use std::path::{Path, PathBuf};

use airlock_test_utils::block_on_local;

use crate::context::Context;
use crate::sandbox::{SandboxLock, registry};

/// Make a stopped sandbox in `project/.airlock/sandbox` as an older airlock
/// made it: the record files, and a disk image with its identity. The
/// `lock` file is not made.
/// Returns:
///   The sandbox directory.
pub fn legacy_sandbox(project: &Path) -> PathBuf {
    let dir = project.join(".airlock/sandbox");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.json"), "{}").unwrap();
    std::fs::write(
        dir.join("run.json"),
        r#"{"last_run":7,"guest_cwd":"/work"}"#,
    )
    .unwrap();
    std::fs::write(dir.join("installs.json"), r#"{"version":1}"#).unwrap();
    std::fs::write(dir.join("disk.img"), b"disk").unwrap();
    std::fs::write(dir.join("disk.id"), "0123456789abcdef0123456789abcdef\n").unwrap();
    dir
}

/// Make the directory `dir` of a stopped sandbox, with the lock files that
/// a run leaves.
///
/// Takes no lock. A lock that the test takes and releases can stay held for
/// a short time, because a `fork` in a parallel test copies the open lock
/// file.
pub fn stopped_sandbox_dir(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("run.lock"), b"").unwrap();
    std::fs::write(dir.join("startup.lock"), b"").unwrap();
}

/// Make a stopped sandbox of the project `project` in the data directory of
/// `context`.
/// Returns:
///   The registry id and the sandbox directory.
pub fn data_dir_sandbox(context: &Context, project: &Path) -> (String, PathBuf) {
    let boxes = &context.data.sandboxes;
    let id = block_on_local(registry::find_or_register(
        &context.db,
        boxes,
        &super::oci::verified_dir(project),
    ))
    .unwrap();
    let dir = context.data.sandboxes.given().join(&id);
    stopped_sandbox_dir(&dir);
    (id, dir)
}

/// Get the registry id of the sandbox that `lock` holds: the name of its
/// directory.
pub fn lock_id(lock: &SandboxLock) -> String {
    lock.dir()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

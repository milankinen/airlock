//! File drop flows: copies, mapping to mounts, refusals and the store.

mod test_import_copies;
mod test_import_mapping;
mod test_import_refusals;
mod test_import_storage;

use std::path::{Path, PathBuf};

use super::*;
use crate::test_cfg::oci::verified_dir;
use crate::test_cfg::{TempDir, temp_dir};

/// A file drop store in a temp directory. The allowlist allows all files in
/// `root`, so each test changes only the rule that it checks.
pub(super) struct Fixture {
    /// Keeps the temp directory until the test ends.
    _dir: TempDir,
    /// Resolved temp directory. On macOS the system temp path is a symlink.
    pub(super) root: PathBuf,
    pub(super) imports: Imports,
}

impl Fixture {
    /// Make a store in `<root>/store` that allows all files in `root`.
    pub(super) fn new() -> Self {
        let dir = temp_dir();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let pattern = format!("{}/**", wax::escape(root.to_str().unwrap()));
        let imports = Imports::create(
            &verified_dir(&root.join("store")),
            Rules::default(),
            policy(&[pattern]),
        )
        .unwrap();
        Self {
            _dir: dir,
            root,
            imports,
        }
    }

    /// Get the host path of a copy from its sandbox path.
    pub(super) fn copy_path(&self, guest: &str) -> PathBuf {
        let rel = guest.strip_prefix(GUEST_ROOT).unwrap();
        self.imports
            .0
            .lock()
            .share
            .join(rel.trim_start_matches('/'))
            .unwrap()
            .to_path()
            .unwrap()
            .to_path_buf()
    }

    /// Get the number of published batches in the share.
    pub(super) fn published(&self) -> usize {
        self.imports.0.lock().share.read_dir().unwrap().count()
    }
}

/// Write a file in `dir` and return its path as text.
pub(super) fn put(dir: &Path, name: &str, bytes: &[u8]) -> String {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

/// Make a policy with the default limits.
pub(super) fn policy(allow: &[String]) -> Policy {
    let settings = FileDropSettings {
        allow: allow.to_vec(),
        ..FileDropSettings::default()
    };
    Policy::new(&settings, &verified_dir(Path::new("/home/me"))).unwrap()
}

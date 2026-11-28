//! Tests of the sandbox location step of `airlock start`: where a new
//! sandbox goes, and the re-create of a sandbox that an older version kept
//! in the project directory.

use std::path::{Path, PathBuf};

use crate::context::Context;
use crate::messages;
use crate::sandbox::start::Exit;
use crate::sandbox::{self, FindOpts, registry};
use crate::test_cfg::packs::test_packs;
use crate::test_cfg::sandboxes::legacy_sandbox;
use crate::test_cfg::start::{StartProject, locate_sandbox};
use crate::test_cfg::{TempDir, block_on_local, eventually, temp_dir, test_context};
use crate::util::VerifiedPath;
use crate::vault::{Vault, VaultStorageType};

/// A config with one pack that has a setup script.
const ONE: &str = "[packs]\nalpha = { version = 1 }\n";

/// A home with the user settings `settings`, its context and a canonical
/// project directory.
struct Home {
    _dir: TempDir,
    _project: TempDir,
    context: Context,
    project: PathBuf,
}

impl Home {
    /// Make the home with the settings file `settings` (TOML).
    fn new(settings: &str) -> Self {
        let home = temp_dir();
        std::fs::write(home.path().join("settings.toml"), settings).unwrap();
        let context = test_context(
            home.path(),
            Vault::for_storage_type(VaultStorageType::Disabled),
        );
        let project_dir = temp_dir();
        let project = std::fs::canonicalize(project_dir.path()).unwrap();
        Self {
            _dir: home,
            _project: project_dir,
            context,
            project,
        }
    }

    /// Run the location step without a terminal. `yes` is `--yes`. Panics
    /// if the step fails (see [`Self::try_lock`]).
    /// Returns:
    ///   The sandbox directory. The lock is released.
    fn lock(&self, yes: bool) -> PathBuf {
        self.try_lock(yes).unwrap_or_else(|e| panic!("{e:?}"))
    }

    /// Run the location step without a terminal. `yes` is `--yes`.
    ///
    /// The lock of a previous step can stay held for a short time after it
    /// drops: a process that a parallel test starts has a copy of the lock
    /// descriptor until it execs. Thus the step waits until the lock is
    /// free, and tries again if it finds the lock held (as
    /// [`StartProject::start`] does).
    /// Returns:
    ///   The sandbox directory, or the exit of the step. The lock is
    ///   released.
    fn try_lock(&self, yes: bool) -> Result<PathBuf, Exit> {
        let project = crate::test_cfg::oci::verified_dir(&self.project);
        eventually("sandbox lock is free", || {
            // Wait until the lock of the old or the registered sandbox is
            // free.
            let old = VerifiedPath::new_follow(self.project_sandbox(), None).unwrap();
            let found = block_on_local(sandbox::find(&self.context, &project, FindOpts::default())).unwrap();
            if sandbox::lock::is_running(&old) || found.is_some_and(|f| f.is_running()) {
                return None;
            }
            match block_on_local(locate_sandbox(&self.context, &project, false, yes)) {
                Ok(lock) => Some(Ok(lock.dir().to_path().unwrap().to_path_buf())),
                Err(e) if format!("{e:?}").contains(messages::start::START_ALREADY_RUNNING) => None,
                Err(e) if format!("{e:?}").contains(messages::project::SANDBOX_IN_USE) => None,
                Err(e) => Some(Err(e)),
            }
        })
    }

    /// The registered sandboxes.
    fn registered(&self) -> Vec<registry::Entry> {
        block_on_local(registry::list(&self.context.db)).unwrap()
    }

    /// The project sandbox directory.
    fn project_sandbox(&self) -> PathBuf {
        self.project.join(".airlock/sandbox")
    }
}

/// Test that a new sandbox goes to the data directory with its records,
/// and that the project directory gets no sandbox data.
///   1. Start a project with one pack
///   2. Check that the sandbox is registered and is in the data directory
///   3. Check that the project has no `.airlock` directory
///   4. Check that the sandbox has the CA, the run data and the install
///      records
///   5. Start again and check that the same sandbox is used
#[test]
fn new_sandbox_goes_to_data_dir_and_project_gets_no_sandbox_data() {
    let project = StartProject::new(test_packs());
    project.start(ONE, false).unwrap();

    let found = project.sandbox().unwrap();
    let id = &found.id;
    let dir = found.dir.to_path().unwrap();
    let boxes = &project.context().data.sandboxes;
    assert_eq!(found.dir, boxes.join(id).unwrap());
    assert!(!project.project_dir().join(".airlock").exists());
    for name in ["ca.json", "run.json", "installs.json"] {
        assert!(dir.join(name).is_file(), "{name}");
    }

    project.start(ONE, false).unwrap();
    let entries = block_on_local(registry::list(&project.context().db)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(&entries[0].id, id);
}

/// Test that `--yes` removes an older project sandbox with all of
/// `.airlock`, also unknown files. The old sandbox is not supported
/// anymore.
///   1. Make a sandbox with record files and a disk in the project, and a
///      config, a `.gitignore`, a log and an unknown file next to it
///   2. Run the location step with `--yes`
///   3. Check that the new sandbox is registered and is in the data
///      directory
///   4. Check that the `.airlock` directory of the project is gone
#[test]
fn yes_removes_old_project_sandbox_with_airlock_dir() {
    let home = Home::new("");
    legacy_sandbox(&home.project);
    let airlock = home.project.join(".airlock");
    for (name, content) in [
        ("airlock.toml", "[vm]\n"),
        (".gitignore", "*\n"),
        ("airlock.log", "log"),
        (".init-done", ""),
    ] {
        std::fs::write(airlock.join(name), content).unwrap();
    }

    let dir = home.lock(true);

    let entries = home.registered();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].project, home.project.as_os_str());
    let boxes = home.context.data.sandboxes.to_path().unwrap();
    assert_eq!(dir, boxes.join(&entries[0].id));
    assert!(!airlock.exists());
}

/// Test that without a terminal and without `--yes`, an older project
/// sandbox stops the start and changes nothing. A script must not delete
/// the old disk without consent.
///   1. Make a sandbox with record files in the project
///   2. Run the location step without a terminal and without `--yes`
///   3. Check exit code 1, that the files in the project stay the same,
///      and that the registry and the data directory have no sandbox
///   4. Run the step with `--yes` and check that `.airlock` is gone
#[test]
fn old_sandbox_without_terminal_stops_start_and_changes_nothing() {
    let home = Home::new("");
    legacy_sandbox(&home.project);
    let before = tree(&home.project);

    assert!(matches!(home.try_lock(false), Err(Exit::Code(1))));
    assert_eq!(tree(&home.project), before);
    assert!(home.registered().is_empty());
    let boxes = home.context.data.sandboxes.to_path().unwrap();
    assert!(std::fs::read_dir(boxes).map_or(true, |mut d| d.next().is_none()));

    let dir = home.lock(true);
    assert!(dir.starts_with(boxes));
    assert!(!home.project.join(".airlock").exists());
}

/// Test that a `--yes` start with an older project sandbox makes a new
/// sandbox and starts it.
///   1. Make an older project sandbox with a disk
///   2. Start with `--yes` and check that it starts
///   3. Check that the sandbox is in the data directory, and that
///      `.airlock` is gone
#[test]
fn yes_start_recreates_old_project_sandbox() {
    let project = StartProject::new(test_packs());
    legacy_sandbox(&project.project_dir());

    project.start("", true).unwrap();

    let dir = project.sandbox_dir();
    assert!(dir.starts_with(project.context().data.sandboxes.to_path().unwrap()));
    assert!(!project.project_dir().join(".airlock").exists());
}

/// The files under `dir`, with their content, in name order. A symlink
/// is not followed: its content is the link target.
fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    use std::os::unix::ffi::OsStrExt;
    let mut files = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(next) = todo.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                todo.push(path);
            } else if kind.is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                files.push((path, target.as_os_str().as_bytes().to_vec()));
            } else {
                files.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    files.sort();
    files
}

/// Test that a file at `.airlock/sandbox` is not an old sandbox. The guest
/// can write the project, and a planted file must not stop scripted starts
/// or make `--yes` remove `.airlock`.
///   1. Write a file at `.airlock/sandbox` in the project
///   2. Run the location step without a terminal and without `--yes`
///   3. Check that the step makes a sandbox, and that the file stays
#[test]
fn file_at_project_sandbox_path_is_not_old_sandbox() {
    let home = Home::new("");
    std::fs::create_dir_all(home.project.join(".airlock")).unwrap();
    std::fs::write(home.project_sandbox(), "").unwrap();

    let dir = home.lock(false);

    let boxes = home.context.data.sandboxes.to_path().unwrap();
    assert!(dir.starts_with(boxes));
    assert!(home.project_sandbox().is_file());
}

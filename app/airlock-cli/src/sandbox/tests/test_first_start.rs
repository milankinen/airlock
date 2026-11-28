//! Tests for the removal of a new sandbox after a failed first start.

use crate::sandbox::first_start::FirstStart;
use crate::sandbox::registry;
use crate::test_cfg::oci::verified_dir;
use crate::test_cfg::sandboxes::lock_id;
use crate::test_cfg::start::lock_sandbox;
use crate::test_cfg::{block_on_local, temp_dir, test_context};
use crate::vault::{Vault, VaultStorageType};

/// Test that a failed first start removes the new sandbox, and that a
/// sandbox with a disk stays. The next start must see a new sandbox, but a
/// failed start must never delete user data.
///   1. Register and lock a new sandbox, as the `start` client does
///   2. Remove it as after a failed first start, and check that the
///      directory and the registry entry are gone
///   3. Lock the sandbox again, add a disk, and check that the removal
///      keeps it
#[test]
fn failed_first_start_removes_only_new_sandbox_without_user_files() {
    let home = temp_dir();
    let context = test_context(
        home.path(),
        Vault::for_storage_type(VaultStorageType::Disabled),
    );
    let project_tmp = temp_dir();
    let project = verified_dir(&std::fs::canonicalize(project_tmp.path()).unwrap());
    let registered = || block_on_local(registry::list(&context.db)).unwrap().len();

    let lock = block_on_local(lock_sandbox(&context, &project)).unwrap();
    let dir = lock.dir().to_path().unwrap().to_path_buf();
    let first = FirstStart::check(&lock);
    assert!(first.is_new());
    block_on_local(first.remove(&context.db, &lock, &lock_id(&lock)));
    drop(lock);
    assert!(!dir.exists());
    assert_eq!(registered(), 0);

    let lock = block_on_local(lock_sandbox(&context, &project)).unwrap();
    std::fs::write(lock.dir().to_path().unwrap().join("disk.img"), b"disk").unwrap();
    let first = FirstStart::check(&lock);
    assert!(!first.is_new());
    block_on_local(first.remove(&context.db, &lock, &lock_id(&lock)));
    assert!(lock.dir().to_path().unwrap().join("disk.img").is_file());
    assert_eq!(registered(), 1);
}

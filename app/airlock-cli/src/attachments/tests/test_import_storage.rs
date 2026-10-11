//! The store on the host: where it can be and how a new run starts it.

use std::os::unix::fs::symlink;

use super::super::{Rules, validate_storage};
use super::{Fixture, GUEST_ROOT, Imports, policy, put};
use crate::test_cfg::oci::verified_dir;
use crate::vm::mount::{MountType, ResolvedMount};

/// Test that the store is refused when the guest could write to it or
/// when its guest path conflicts with other mounts. The host writes copies
/// while the guest runs, so a writable alias would let the guest redirect
/// these writes.
///   1. Check a store next to a writable mount
///   2. Mount the parent of the store writable, also through a symlink
///   3. Make the mount read-only, then give it the guest path of the share
///   4. Check file mounts and overlays on the guest path of the share
#[test]
fn store_under_writable_mount_or_on_taken_guest_path_is_refused() {
    let fx = Fixture::new();
    let root = fx.root.join("sandbox/imports");
    std::fs::create_dir_all(fx.root.join("project")).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    symlink(fx.root.join("sandbox"), fx.root.join("alias")).unwrap();
    let root = verified_dir(&root);
    let mut mount = ResolvedMount {
        mount_type: MountType::Dir {
            key: "project".into(),
        },
        name: "project".into(),
        given: fx.root.join("project").to_str().unwrap().into(),
        source: verified_dir(&fx.root.join("project")),
        target: "/workspace".into(),
        read_only: false,
    };
    assert!(validate_storage(&root, std::slice::from_ref(&mount), &[]).is_ok());

    for source in [fx.root.clone(), fx.root.join("alias")] {
        mount.source = verified_dir(&source);
        assert!(validate_storage(&root, std::slice::from_ref(&mount), &[]).is_err());
    }

    mount.read_only = true;
    assert!(validate_storage(&root, std::slice::from_ref(&mount), &[]).is_ok());
    mount.target = GUEST_ROOT.into();
    assert!(validate_storage(&root, std::slice::from_ref(&mount), &[]).is_err());

    mount.target = "/airlock".into();
    mount.mount_type = MountType::File {
        mount_key: "file".into(),
    };
    assert!(validate_storage(&root, &[mount], &[]).is_err());
    for target in ["/airlock", GUEST_ROOT, "/airlock/imports/child"] {
        assert!(validate_storage(&root, &[], &[target.into()]).is_err());
    }
}

/// Test that a new run starts with an empty store and that the removal of
/// the old store does not follow symlinks in it. After a crash, the old
/// store is still on disk.
///   1. Leave old copies and a symlink to another directory in the store
///   2. Make the store again
///   3. Check that the store is empty and that the other directory is
///      unchanged
#[test]
fn new_run_removes_old_store_without_following_symlinks() {
    let fx = Fixture::new();
    let keep = put(&fx.root.join("outside"), "keep", b"untouched");
    let root = fx.root.join("old-store");
    put(&root.join("files/0123"), "0-old.png", b"stale");
    symlink(fx.root.join("outside"), root.join("files/link")).unwrap();

    let imports = Imports::create(&verified_dir(&root), Rules::default(), policy(&[])).unwrap();

    let share = imports.0.lock().share.clone();
    assert_eq!(share.read_dir().unwrap().count(), 0);
    assert_eq!(std::fs::read(&keep).unwrap(), b"untouched");
}

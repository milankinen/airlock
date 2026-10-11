//! Copies of dropped files: content, names, limits and the end of the run.

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::{Fixture, put};

/// Test that a drop gives the sandbox a read-only copy that does not change
/// with the original, and that the copy goes away when the sandbox stops.
///   1. Drop a file with spaces and non-ASCII characters in its name
///   2. Check the sandbox path, the content, the mode and that the copy is
///      a different file
///   3. Change the original and check that the copy keeps the old content
///   4. Close the store and check that the copy is removed and that a new
///      drop fails
#[test]
fn dropped_file_becomes_independent_read_only_copy_until_close() {
    let fx = Fixture::new();
    let source = put(&fx.root, "Screenshot 猫 2026.png", b"image");

    let guest = fx.imports.import(std::slice::from_ref(&source)).unwrap();
    let copy = fx.copy_path(&guest);
    let extension = std::path::Path::new(&guest).extension();
    assert!(
        extension == Some("png".as_ref()) && !guest.contains(' '),
        "{guest}"
    );
    assert_eq!(std::fs::read(&copy).unwrap(), b"image");
    let meta = std::fs::metadata(&copy).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o444);
    assert_ne!(meta.ino(), std::fs::metadata(&source).unwrap().ino());

    std::fs::write(&source, b"changed").unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), b"image");

    let session = fx.imports.clone();
    fx.imports.close();
    assert!(!copy.exists());
    assert!(session.import(&[source]).is_err());
}

/// Test that a drop of the same file two times, or of two files with the
/// same name, never overwrites an earlier copy.
///   1. Drop the same file two times in one paste
///   2. Change the file and drop it again
///   3. Check that the three copies have different paths and their own
///      content
#[test]
fn same_name_drops_get_separate_copies() {
    let fx = Fixture::new();
    let source = put(&fx.root, "image.png", b"first");

    let both = fx
        .imports
        .import(&[source.clone(), source.clone()])
        .unwrap();
    let paths: Vec<_> = both.split(' ').collect();
    std::fs::write(&source, b"second").unwrap();
    let later = fx.imports.import(&[source]).unwrap();

    assert_ne!(paths[0], paths[1]);
    assert_ne!(paths[0], later);
    assert_eq!(std::fs::read(fx.copy_path(paths[0])).unwrap(), b"first");
    assert_eq!(std::fs::read(fx.copy_path(&later)).unwrap(), b"second");
}

/// Test that a paste with one bad file publishes nothing and does not use
/// the limits. A failure must not leave a part of a batch in the sandbox.
///   1. Paste a good file with a file over the size limit
///   2. Paste a good file with a file over the total limit
///   3. On Linux, paste a good file with a procfs file whose size changes
///      during the copy
///   4. Check that no batch is published and that the limits are not used
#[test]
fn paste_with_refused_file_publishes_nothing_and_keeps_limits() {
    let fx = Fixture::new();
    let first = put(&fx.root, "first.png", b"ok");
    let large = put(&fx.root, "large.png", &[0; 16]);
    fx.imports.0.lock().policy.max_file_size = 8;

    let err = fx.imports.import(&[first.clone(), large]).unwrap_err();
    assert!(format!("{err:#}").contains("max_file_size"), "{err:#}");

    fx.imports.0.lock().policy.max_total_size = 4;
    let second = put(&fx.root, "second.png", b"three");
    let err = fx.imports.import(&[first.clone(), second]).unwrap_err();
    assert!(format!("{err:#}").contains("size limit"), "{err:#}");
    fx.imports.0.lock().policy.max_total_size = 1 << 20;

    // procfs reports the size 0 but gives content, so the copy step fails.
    #[cfg(target_os = "linux")]
    {
        let status = format!("/proc/{}/status", std::process::id());
        fx.imports.0.lock().policy = super::policy(&[
            format!("{}/**", wax::escape(fx.root.to_str().unwrap())),
            "/proc/**".into(),
        ]);
        let err = fx.imports.import(&[first, status]).unwrap_err();
        assert!(
            format!("{err:#}").contains("changed during the copy"),
            "{err:#}"
        );
    }

    let store = fx.imports.0.lock();
    assert_eq!((store.bytes, store.files), (0, 0));
    drop(store);
    assert_eq!(fx.published(), 0);
}

/// Test that sessions that drop files at the same time share the count
/// limit. The terminal and `airlock exec` sessions use one store.
///   1. Set the used count to one below the limit
///   2. Drop two files from two sessions at the same time
///   3. Check that exactly one drop gets a copy
#[tokio::test]
async fn concurrent_drops_share_file_count_limit() {
    let fx = Fixture::new();
    let a = put(&fx.root, "a.png", b"a").into_bytes();
    let b = put(&fx.root, "b.png", b"b").into_bytes();
    let max = fx.imports.0.lock().policy.max_files;
    fx.imports.0.lock().files = max - 1;

    let (out_a, out_b) = tokio::join!(fx.imports.rewrite(a.clone()), fx.imports.rewrite(b.clone()));

    assert_ne!(out_a == a, out_b == b, "exactly one drop must fit");
    assert_eq!(fx.imports.0.lock().files, max);
}

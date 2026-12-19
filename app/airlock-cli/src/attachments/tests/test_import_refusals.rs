//! Dropped paths that must not give the sandbox a copy.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;

use super::{Fixture, put};
use crate::test_cfg::oci::verified_dir;
use crate::test_cfg::temp_dir;

/// Test that only regular files are copied. A FIFO must not block the
/// terminal, and directories, devices and `..` paths are not dropped files.
///   1. Drop a FIFO, a directory, `/dev/null` and a path with `..`
///   2. Check that each drop is refused and that nothing is published
#[test]
fn special_files_directories_and_parent_paths_are_refused() {
    let fx = Fixture::new();
    put(&fx.root, "file.png", b"x");
    let fifo = fx.root.join("pipe.png");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `name` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

    for path in [
        fifo.to_str().unwrap().to_owned(),
        fx.root.to_str().unwrap().to_owned(),
        "/dev/null".to_owned(),
        format!("{}/sub/../file.png", fx.root.display()),
    ] {
        assert!(
            fx.imports.import(std::slice::from_ref(&path)).is_err(),
            "{path}"
        );
    }
    assert_eq!(fx.published(), 0);
}

/// Test that a file outside the allowlist is refused and that the paste
/// then goes to the sandbox unchanged. The same applies to text that is
/// not a list of paths.
///   1. Paste a file outside the allowlist, paths that do not exist, text
///      and bytes that are not UTF-8
///   2. Check that each paste is unchanged and that nothing is published
#[tokio::test]
async fn paste_outside_allowlist_or_not_paths_is_sent_unchanged() {
    let fx = Fixture::new();
    let other = temp_dir();
    let outside = put(other.path(), "outside.png", b"x");

    for bytes in [
        outside.as_bytes(),
        b"/does-not-exist.png",
        b"/does-not-exist.png is broken",
        b"Describe /etc/passwd",
        b"\xff",
    ] {
        assert_eq!(fx.imports.rewrite(bytes.to_vec()).await, bytes);
    }
    assert_eq!(fx.published(), 0);
}

/// Test that files in hidden paths are copied only when the user allows
/// hidden paths. Such paths often contain secrets, for example `~/.ssh`.
///   1. Drop a file in a hidden directory and a hidden file
///   2. Check that both are refused
///   3. Turn on `allow_hidden` and check that both are copied
#[test]
fn hidden_paths_are_copied_only_with_allow_hidden() {
    let fx = Fixture::new();
    let key = put(&fx.root.join(".ssh"), "id_ed25519", b"secret");
    let dotfile = put(&fx.root, ".gitconfig", b"[user]");

    for path in [&key, &dotfile] {
        let err = fx.imports.import(std::slice::from_ref(path)).unwrap_err();
        assert!(format!("{err:#}").contains("allow_hidden"), "{err:#}");
    }

    fx.imports.0.lock().policy.allow_hidden = true;
    assert!(fx.imports.import(&[key, dotfile]).is_ok());
}

/// Test that a masked path is refused also through another name for the
/// same directory, because the check uses the file identity.
///   1. Mask a directory through a symlink to it
///   2. Drop a file by the real path of the directory
///   3. Check that the drop is refused
#[test]
fn masked_path_is_refused_through_other_name() {
    let fx = Fixture::new();
    let secret = put(&fx.root.join("masked"), "secret.png", b"secret");
    symlink(fx.root.join("masked"), fx.root.join("alias")).unwrap();
    let alias = fx.root.join("alias");
    fx.imports.0.lock().rules.blocked.push(verified_dir(&alias));

    let err = fx.imports.import(&[secret]).unwrap_err();
    assert!(format!("{err:#}").contains("masked"), "{err:#}");
}

/// Test that a symlink resolves to its target before the checks, so the
/// target must match the allowlist. On macOS, for example, `/tmp` and
/// `/var` are symlinks, and dropped files are often there.
///   1. Drop a file through a symlinked directory and through a symlink to
///      a file in the allowed directory
///   2. Check that both give a copy of the target
///   3. Drop a symlink to a file outside the allowlist
///   4. Check that the drop is refused
#[test]
fn symlinks_resolve_and_target_must_match_allowlist() {
    let fx = Fixture::new();
    let target = put(&fx.root.join("real"), "shot.png", b"image");
    symlink(fx.root.join("real"), fx.root.join("dir-link")).unwrap();
    symlink(&target, fx.root.join("file-link.png")).unwrap();
    let other = temp_dir();
    let outside = put(other.path(), "outside.png", b"x");
    symlink(&outside, fx.root.join("outside-link.png")).unwrap();

    for path in ["dir-link/shot.png", "file-link.png"] {
        let path = fx.root.join(path).to_str().unwrap().to_owned();
        let guest = fx.imports.import(&[path]).unwrap();
        assert_eq!(std::fs::read(fx.copy_path(&guest)).unwrap(), b"image");
    }

    let link = fx
        .root
        .join("outside-link.png")
        .to_str()
        .unwrap()
        .to_owned();
    let err = fx.imports.import(&[link]).unwrap_err();
    assert!(format!("{err:#}").contains("allow"), "{err:#}");
}

/// Shell syntax in a literal filename must not select another file.
#[tokio::test]
async fn ambiguous_literal_paths_are_forwarded_unchanged() {
    let fx = Fixture::new();
    put(&fx.root, "ab.png", b"other");
    for name in [r"a\b.png", "a'b'.png", r#"a"b".png"#] {
        let path = put(&fx.root, name, b"literal").into_bytes();
        assert_eq!(fx.imports.rewrite(path.clone()).await, path);
    }
    assert_eq!(fx.published(), 0);
}

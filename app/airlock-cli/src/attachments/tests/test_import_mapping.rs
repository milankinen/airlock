//! Dropped files that a mount already shows to the sandbox.

use super::super::Mapping;
use super::{Fixture, GUEST_ROOT, put};
use crate::test_cfg::oci::verified_dir;

/// Add a directory mount from `source` to `target`.
fn mount(fx: &Fixture, source: &std::path::Path, target: &str) {
    fx.imports.0.lock().rules.mappings.push(Mapping {
        source: verified_dir(source),
        target: target.into(),
        dir: true,
    });
}

/// Test that a file in a mount gets its sandbox path without a copy, but
/// gets a copy when a cache overlay hides that path, and is refused when a
/// mask hides it.
///   1. Mount the temp directory and drop a file in it
///   2. Check the sandbox path and that no copy was made
///   3. Hide the path with a mask and check that the drop is refused
///   4. Cover the mount with a cache overlay and check that the drop gets a
///      copy
#[test]
fn file_in_mount_maps_to_sandbox_path_unless_overlay_or_mask_hides_it() {
    let fx = Fixture::new();
    let source = put(&fx.root, "image.png", b"image");
    mount(&fx, &fx.root, "/workspace");

    let mapped = fx.imports.import(std::slice::from_ref(&source)).unwrap();
    assert_eq!(mapped, "/workspace/image.png");
    assert_eq!(fx.imports.0.lock().files, 0);

    let hidden = "/workspace/image.png".into();
    fx.imports.0.lock().rules.hidden.push(hidden);
    assert!(fx.imports.import(std::slice::from_ref(&source)).is_err());
    fx.imports.0.lock().rules.hidden.clear();

    let shadowed = "/workspace".into();
    fx.imports.0.lock().rules.shadowed.push(shadowed);
    let copied = fx.imports.import(&[source]).unwrap();
    assert!(copied.starts_with(GUEST_ROOT), "{copied}");
}

/// Test that nested mounts give the path in the most specific mount, and
/// that a file under a nested mount target, which shows other content,
/// gets a copy.
///   1. Mount the temp directory and its `sub` directory
///   2. Check the sandbox paths of a file in each directory
///   3. Point the nested mount at other content and check that a file in
///      `sub` gets a copy
#[test]
fn nested_mounts_map_to_most_specific_target() {
    let fx = Fixture::new();
    let outer = put(&fx.root, "outer.png", b"outer");
    let inner = put(&fx.root.join("sub"), "inner.png", b"inner");
    mount(&fx, &fx.root, "/workspace");
    mount(&fx, &fx.root.join("sub"), "/workspace/sub");

    assert_eq!(fx.imports.import(&[outer]).unwrap(), "/workspace/outer.png");
    assert_eq!(
        fx.imports.import(std::slice::from_ref(&inner)).unwrap(),
        "/workspace/sub/inner.png"
    );

    fx.imports.0.lock().rules.mappings[1].source = verified_dir(&fx.root.join("elsewhere"));
    let copied = fx.imports.import(&[inner]).unwrap();
    assert!(copied.starts_with(GUEST_ROOT), "{copied}");
}

/// Test that a hidden file in a mount keeps its sandbox path. The sandbox
/// can read it already, so the hidden-path rule does not apply.
///   1. Mount the temp directory and drop `.env` in it
///   2. Check the sandbox path
#[test]
fn hidden_file_in_mount_maps_to_sandbox_path() {
    let fx = Fixture::new();
    let dotfile = put(&fx.root, ".env", b"KEY=1");
    mount(&fx, &fx.root, "/workspace");

    assert_eq!(fx.imports.import(&[dotfile]).unwrap(), "/workspace/.env");
}

/// Safe-looking symlinks must not inject control bytes into terminal input.
#[tokio::test]
async fn mapped_symlink_targets_with_controls_are_refused() {
    let fx = Fixture::new();
    mount(&fx, &fx.root, "/workspace");
    for (index, name) in ["a\nb", "a\x1b[201~b"].iter().enumerate() {
        let target = put(&fx.root, name, b"image");
        let link = fx.root.join(format!("link-{index}"));
        std::os::unix::fs::symlink(target, &link).unwrap();
        let input = link.to_str().unwrap().as_bytes();
        assert_eq!(fx.imports.rewrite(input.to_vec()).await, input);
    }
    assert_eq!(fx.published(), 0);
}

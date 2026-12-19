//! Tests for the `share` key of pack entries: the pack directory moves to
//! the named share, and share names that are not valid are refused.

use crate::config::ResolvedConfig;
use crate::test_cfg::{ConfigDirs, project_toml_error};

/// Return the host source of the mount `name`.
fn mount_source<'a>(resolved: &'a ResolvedConfig, name: &str) -> &'a str {
    &resolved.values.mounts[name].source
}

/// Test that `share` in `airlock.local.toml` moves the pack directory of
/// only that pack into the named share. Thus a project can use its own
/// agent sign-in, and the other packs stay in the default share.
///   1. Enable the claude and codex packs in `airlock.toml`
///   2. Set `share` for claude in `airlock.local.toml`
///   3. Check that the claude mount source is in the `work` share
///   4. Check that the codex mount source is in the `all` share
#[test]
fn pack_share_in_local_file_moves_only_that_pack_directory() {
    let dirs = ConfigDirs::new();
    dirs.project_file(
        "airlock.toml",
        "[packs]\nclaude = { version = 2 }\ncodex = { version = 2 }\n",
    )
    .project_file(
        "airlock.local.toml",
        "[packs]\nclaude = { share = \"work\" }\n",
    );
    let resolved = dirs.resolve().unwrap();

    let claude = mount_source(&resolved, "claude-dir");
    assert!(
        claude.ends_with("/share/work/packs/claude/claude"),
        "{claude}"
    );
    let codex = mount_source(&resolved, "codex-dir");
    assert!(codex.ends_with("/share/all/packs/codex/codex"), "{codex}");
}

/// Test that share names that are not valid are refused. The name is a
/// part of a host path, so it must not leave the share directory or
/// collide on a file system that ignores case.
///   1. Resolve a claude entry with each bad share value
///   2. Check that the config error names the `share` key
#[test]
fn pack_share_with_invalid_name_is_refused() {
    for value in ["\"../x\"", "\"a/b\"", "\"Work\"", "\"\"", "\"-x\"", "1"] {
        let err = project_toml_error(&format!(
            "[packs]\nclaude = {{ version = 2, share = {value} }}\n"
        ));
        assert!(
            err.contains("`packs.claude.share` must be a string of 1 to 64 lowercase"),
            "{value}: {err}"
        );
    }
}

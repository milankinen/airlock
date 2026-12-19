//! Allowlist of host files that a file drop can copy into the sandbox.
//!
//! The user writes absolute glob patterns. `~` at the start of a pattern
//! means the home directory. The literal start of each pattern resolves
//! like a real path, so a pattern for a symlinked directory also matches
//! the files in its target.

use anyhow::{Context, bail};
use wax::{Glob, Program};

use crate::messages::attachments as messages;
use crate::util::VerifiedPath;

/// Compiled allowlist patterns.
pub(crate) struct Allowlist {
    /// Resolved literal prefix of each pattern and the glob for the rest.
    /// `None` means that the pattern is a literal path.
    patterns: Vec<(VerifiedPath, Option<Glob<'static>>)>,
}

impl Allowlist {
    /// Compile the allowlist patterns.
    /// Args:
    ///  - `patterns`: Glob patterns from `terminal.file_drop.allow`
    ///  - `home`: Home directory for a `~` prefix
    ///
    /// Returns:
    ///   The allowlist, or error if a pattern is not absolute or not a valid
    ///   glob.
    pub(crate) fn new(patterns: &[String], home: &VerifiedPath) -> anyhow::Result<Self> {
        let home = home.to_path()?.to_str().context(messages::HOME_NOT_UTF8)?;
        let mut compiled = Vec::new();
        for pattern in patterns {
            // The home path is literal text, so its glob characters must not
            // have a special meaning.
            let expanded = match pattern.strip_prefix('~') {
                Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                    format!("{}{rest}", wax::escape(home))
                }
                _ => pattern.clone(),
            };
            if !expanded.starts_with('/') {
                bail!(messages::pattern_not_absolute(pattern));
            }
            let glob = Glob::new(&expanded)
                .map(Glob::into_owned)
                .with_context(|| messages::pattern_invalid(pattern))?;
            let (prefix, glob) = glob.partition();
            // A prefix that does not exist yet stays as written.
            let prefix = VerifiedPath::new_follow(prefix, None)?;
            compiled.push((prefix, glob));
        }
        Ok(Self { patterns: compiled })
    }

    /// Check if the allowlist has no patterns. File drops are then off.
    pub(crate) fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Check if a pattern matches a resolved host path.
    pub(crate) fn allows(&self, path: &VerifiedPath) -> bool {
        self.patterns.iter().any(|(prefix, glob)| {
            let (Ok(path), Ok(prefix)) = (path.to_path(), prefix.to_path()) else {
                return false;
            };
            path.strip_prefix(prefix).is_ok_and(|rest| match glob {
                Some(glob) => glob.is_match(rest),
                None => rest.as_os_str().is_empty(),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::*;
    use crate::test_cfg::oci::verified_dir;
    use crate::test_cfg::temp_dir;

    /// Test that the patterns match the files that the user expects: one
    /// directory level for `*`, all levels for `**`, an exact file for a
    /// literal path, and `~` as the home directory.
    ///   1. Compile patterns with `*`, `**`, a literal path and `~`
    ///   2. Check paths that match and paths that do not match
    #[test]
    fn allow_patterns_match_star_globstar_literal_and_home() {
        let home = &verified_dir(Path::new("/home/me"));
        let allow = Allowlist::new(
            &[
                "~/Downloads/*".into(),
                "/data/**/*.png".into(),
                "/etc/hosts".into(),
            ],
            home,
        )
        .unwrap();

        assert!(allow.allows(&verified_dir(Path::new("/home/me/Downloads/a.pdf"))));
        assert!(!allow.allows(&verified_dir(Path::new("/home/me/Downloads/sub/a.pdf"))));
        assert!(allow.allows(&verified_dir(Path::new("/data/x/y/shot.png"))));
        assert!(!allow.allows(&verified_dir(Path::new("/data/x/y/shot.jpg"))));
        assert!(allow.allows(&verified_dir(Path::new("/etc/hosts"))));
        assert!(!allow.allows(&verified_dir(Path::new("/etc/hosts.bak"))));
        assert!(!allow.allows(&verified_dir(Path::new("/home/me/.ssh/id_ed25519"))));
    }

    /// Test that glob characters in the home path are literal text. A home
    /// directory with brackets must not change the meaning of a pattern.
    ///   1. Compile `~/*` with a home path that contains `[` and `(`
    ///   2. Check that a file in that home matches
    #[test]
    fn home_path_with_glob_characters_is_literal() {
        let allow =
            Allowlist::new(&["~/*".into()], &verified_dir(Path::new("/home/a[1](b)"))).unwrap();

        assert!(allow.allows(&verified_dir(Path::new("/home/a[1](b)/f.png"))));
        assert!(!allow.allows(&verified_dir(Path::new("/home/a1b/f.png"))));
    }

    /// Test that patterns that are not absolute or not valid globs stop the
    /// start with an error that names the pattern.
    ///   1. Compile a relative pattern, a `~user` pattern and a broken glob
    ///   2. Check each error message
    #[test]
    fn relative_or_broken_allow_pattern_is_refused() {
        let home = &verified_dir(Path::new("/home/me"));
        for pattern in ["Downloads/*", "~other/*", "/a/[b"] {
            let err = Allowlist::new(&[pattern.into()], home)
                .err()
                .unwrap_or_else(|| panic!("{pattern} was accepted"));
            assert!(format!("{err:#}").contains(pattern), "{err:#}");
        }
    }

    /// Test that a pattern for a symlinked directory matches files in the
    /// resolved directory. Dropped paths are resolved before the match (on
    /// macOS, for example, `/tmp` is `/private/tmp`).
    ///   1. Make a directory and a symlink to it
    ///   2. Compile a pattern for the symlink
    ///   3. Check that a resolved path in the real directory matches
    #[test]
    fn pattern_through_symlinked_directory_matches_resolved_path() {
        let dir = temp_dir();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        symlink(root.join("real"), root.join("link")).unwrap();

        let pattern = format!("{}/link/*", root.display());
        let allow = Allowlist::new(&[pattern], &verified_dir(Path::new("/home/me"))).unwrap();

        assert!(allow.allows(&verified_dir(&root.join("real/shot.png"))));
    }
}

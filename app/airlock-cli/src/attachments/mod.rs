//! File drops and file pastes in sandbox terminals.
//!
//! A terminal sends a dropped file, or a file that the user copied in a file
//! manager, as a bracketed paste of its host path. The sandbox cannot read
//! most host paths. This module copies such files into a read-only share of
//! the sandbox and changes the pasted paths to the paths of the copies.
//! Files that a mount already shows to the sandbox get their sandbox path
//! without a copy.
//!
//! Only files that match the allowlist of the user are copied. Masked
//! files, symlinks and (unless the user allows them) hidden paths are
//! refused. Limits apply to each file and to each sandbox run. The copies
//! are removed when the sandbox stops.

mod allowlist;
mod paste;
mod stdin;

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Component;
use std::sync::Arc;

use anyhow::{Context, bail};
use parking_lot::Mutex;
pub(crate) use stdin::wrap;

use self::allowlist::Allowlist;
use crate::cli;
use crate::messages::attachments as messages;
use crate::sandbox::Project;
use crate::settings::{FileDropSettings, Settings};
use crate::util::VerifiedPath;
use crate::vm::disk::CacheEntry;
use crate::vm::mount::{MountType, ResolvedMount, join_str};

/// Guest directory of the copies.
pub(crate) const GUEST_ROOT: &str = "/airlock/imports";

/// Store of the copies of one sandbox run. Clones share the store, so all
/// terminal sessions of the sandbox share the limits.
#[derive(Clone)]
pub(crate) struct Imports(Arc<Mutex<Store>>);

struct Store {
    /// Host directory of the store. `None` after the sandbox stops.
    root: Option<VerifiedPath>,
    /// Directory in `root` that the guest sees at [`GUEST_ROOT`].
    share: VerifiedPath,
    rules: Rules,
    policy: Policy,
    bytes: u64,
    files: usize,
}

/// Limits and filters from the user settings.
struct Policy {
    allow: Allowlist,
    allow_hidden: bool,
    max_file_size: u64,
    max_total_size: u64,
    max_files: usize,
}

impl Policy {
    fn new(settings: &FileDropSettings, home: &VerifiedPath) -> anyhow::Result<Self> {
        Ok(Self {
            allow: Allowlist::new(&settings.allow, home)?,
            allow_hidden: settings.allow_hidden,
            max_file_size: settings.max_file_size.0,
            max_total_size: settings.max_total_size.0,
            max_files: settings.max_files,
        })
    }
}

#[derive(Default)]
struct Rules {
    /// Host paths that the guest must not read.
    blocked: Vec<VerifiedPath>,
    /// Guest paths that masks hide.
    hidden: Vec<String>,
    /// Guest paths that cache overlays replace.
    shadowed: Vec<String>,
    mappings: Vec<Mapping>,
}

/// A host directory or file that a mount shows in the guest.
struct Mapping {
    source: VerifiedPath,
    target: String,
    dir: bool,
}

impl Mapping {
    fn guest_path(&self, host: &VerifiedPath) -> Option<String> {
        if host == &self.source {
            Some(self.target.clone())
        } else if self.dir {
            host.to_path()
                .ok()?
                .strip_prefix(self.source.to_path().ok()?)
                .ok()
                .map(|p| join_str(&self.target, &p.to_string_lossy()))
        } else {
            None
        }
    }
}

impl Imports {
    /// Make the store for one sandbox run and add its read-only share to
    /// `mounts`. The sandbox lock must be held, because the store of an
    /// earlier run is removed.
    /// Args:
    ///  - `project`: The project with its settings, masks and sandbox dir
    ///  - `mounts`: The resolved mounts. The function adds the share.
    ///  - `caches`: The cache directories on the sandbox disk
    ///
    /// Returns:
    ///   The store, or `None` if the allowlist is empty or if a writable
    ///   mount shows the store to the guest (the function then logs the
    ///   reason). Error if an allowlist pattern is not valid.
    pub(crate) fn prepare(
        project: &Project,
        mounts: &mut Vec<ResolvedMount>,
        caches: &[CacheEntry],
    ) -> anyhow::Result<Option<Self>> {
        let settings = &project.context.settings.terminal.file_drop;
        let policy = Policy::new(settings, &project.host_home)?;
        if policy.allow.is_empty() {
            return Ok(None);
        }
        let mut rules = Rules {
            blocked: [
                project.context.data.root.clone(),
                project.sandbox_dir.clone(),
            ]
            .into_iter()
            .chain(Settings::dir().ok())
            .collect(),
            hidden: Vec::new(),
            shadowed: caches
                .iter()
                .filter(|(_, enabled, _)| *enabled)
                .flat_map(|(_, _, paths)| paths.iter().cloned())
                .collect(),
            mappings: mounts
                .iter()
                .map(|m| Mapping {
                    source: m.source.clone(),
                    target: m.target.clone(),
                    dir: matches!(m.mount_type, MountType::Dir { .. }),
                })
                .collect(),
        };
        for mask in project.config.mask.values().filter(|m| m.enabled) {
            for path in &mask.paths {
                rules
                    .blocked
                    .push(project.host_cwd.join_follow(path, None)?);
            }
            rules
                .hidden
                .extend(mask.paths.iter().map(|p| join_str(&project.guest_cwd, p)));
        }

        let root = project.sandbox_dir.join("imports")?;
        let overlays: Vec<_> = rules
            .shadowed
            .iter()
            .chain(&rules.hidden)
            .cloned()
            .collect();
        if let Err(err) = validate_storage(&root, mounts, &overlays) {
            cli::log!("{}", messages::unavailable(&err));
            return Ok(None);
        }
        let imports = Self::create(&root, rules, policy)?;
        let share = imports.0.lock().share.clone();
        mounts.push(ResolvedMount {
            mount_type: MountType::Dir {
                key: "imports".into(),
            },
            name: "imports".into(),
            given: share.to_string(),
            source: share,
            target: GUEST_ROOT.into(),
            read_only: true,
        });
        Ok(Some(imports))
    }

    /// Make an empty store in `root`. A store of an earlier run is removed.
    fn create(root: &VerifiedPath, rules: Rules, policy: Policy) -> anyhow::Result<Self> {
        remove_store(root)?;
        let root = root.reverify()?;
        root.mkdirs()?;
        let root = root.reverify()?;
        root.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        let share = root.join("files")?;
        share.mkdir()?;
        // Guest users that are not root must go through the share.
        share.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        Ok(Self(Arc::new(Mutex::new(Store {
            root: Some(root),
            share,
            rules,
            policy,
            bytes: 0,
            files: 0,
        }))))
    }

    /// Change the paths in a paste to paths that the sandbox can read.
    /// Returns:
    ///   The new paste text, or the original text if it is not a list of
    ///   paths or if a file is refused. The reason goes to the log.
    async fn rewrite(&self, bytes: Vec<u8>) -> Vec<u8> {
        let Some(paths) = paste::paths(&bytes) else {
            return bytes;
        };
        let imports = self.clone();
        // An unquoted file manager path may also parse as a shell drop.
        // Never silently substitute a different file for an existing path.
        let literal = std::str::from_utf8(&bytes)
            .ok()
            .filter(|text| {
                text.starts_with('/')
                    && !text.chars().any(char::is_control)
                    && (paths.len() != 1 || paths[0] != *text)
            })
            .map(str::to_owned);
        match tokio::task::spawn_blocking(move || {
            if let Some(path) = literal {
                match VerifiedPath::new_follow(&path, None).and_then(|p| p.symlink_metadata()) {
                    Ok(_) => bail!(messages::AMBIGUOUS_PATH),
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            Some(libc::ENOENT | libc::ENOTDIR | libc::ENAMETOOLONG)
                        ) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            imports.import(&paths)
        })
        .await
        {
            Ok(Ok(rewritten)) => rewritten.into_bytes(),
            Ok(Err(err)) => {
                tracing::warn!("file drop not imported, the paste is sent unchanged: {err:#}");
                bytes
            }
            Err(err) => {
                tracing::warn!("file drop task failed, the paste is sent unchanged: {err}");
                bytes
            }
        }
    }

    /// Remove the copies when the sandbox stops. Clones in RPC tasks can
    /// still exist, so later imports fail.
    pub(crate) fn close(&self) {
        if let Some(root) = self.0.lock().root.take()
            && let Err(err) = remove_store(&root)
        {
            tracing::warn!("file drop cleanup failed (the next start tries again): {err}");
        }
    }

    /// Resolve and check the paths, copy the files that need a copy and
    /// publish the copies in the share.
    /// Returns:
    ///   The paths for the sandbox, separated by spaces, or error if one
    ///   file is refused. Then nothing is published.
    fn import(&self, paths: &[String]) -> anyhow::Result<String> {
        let (mut outputs, copies, staging, id) = {
            let mut store = self.0.lock();
            let (outputs, copies) = store.resolve(paths)?;
            if copies.is_empty() {
                return Ok(join(outputs));
            }
            let bytes = copies.iter().map(|c| c.metadata.len()).sum::<u64>();
            if store.files + copies.len() > store.policy.max_files {
                bail!(messages::COUNT_LIMIT);
            }
            if store.bytes + bytes > store.policy.max_total_size {
                bail!(messages::SIZE_LIMIT);
            }
            let root = store.root.as_ref().context(messages::CLOSED)?;
            let id = hex::encode(rand::random::<[u8; 16]>());
            // The copies stay outside the share until the batch is complete.
            let staging = root.join(format!("batch-{id}"))?;
            staging.mkdir()?;
            store.files += copies.len();
            store.bytes += bytes;
            (outputs, copies, staging, id)
        };
        // Copy without the lock, so other sessions and the shutdown do not wait.
        let count = copies.len();
        let bytes = copies.iter().map(|c| c.metadata.len()).sum::<u64>();
        let published = copy_batch(copies, &staging, &id, &mut outputs).and_then(|()| {
            let store = self.0.lock();
            store.root.as_ref().context(messages::CLOSED)?;
            staging.rename_to(&store.share.join(&id)?)?;
            Ok(())
        });
        if let Err(err) = published {
            let _ = staging.remove_dir_all();
            let mut store = self.0.lock();
            store.files -= count;
            store.bytes -= bytes;
            return Err(err);
        }
        Ok(join(outputs))
    }
}

/// Remove a store directory. A missing directory is not an error.
fn remove_store(root: &VerifiedPath) -> std::io::Result<()> {
    match root.remove_dir_all() {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// Make sure that the guest cannot change the store and that the share does
/// not conflict with other guest paths.
/// Args:
///  - `root`: Host directory of the store
///  - `mounts`: The resolved mounts
///  - `overlays`: Guest paths that masks and caches cover after the guest
///    mounts the shares
fn validate_storage(
    root: &VerifiedPath,
    mounts: &[ResolvedMount],
    overlays: &[String],
) -> anyhow::Result<()> {
    // The host writes the copies while the guest runs. A writable mount of a
    // directory that contains the store would let the guest redirect these
    // writes with symlinks.
    let ancestors = ancestor_ids(root);
    for mount in mounts {
        let directory = matches!(mount.mount_type, MountType::Dir { .. });
        if !mount.read_only && directory && is_below(&ancestors, &mount.source) {
            bail!(messages::writable_store(&mount.source));
        }
        if guest_starts_with(&mount.target, GUEST_ROOT)
            || (!directory && guest_starts_with(GUEST_ROOT, &mount.target))
        {
            bail!(messages::mount_conflict(&mount.target, GUEST_ROOT));
        }
    }
    for target in overlays {
        if guest_starts_with(GUEST_ROOT, target) || guest_starts_with(target, GUEST_ROOT) {
            bail!(messages::overlay_conflict(target, GUEST_ROOT));
        }
    }
    Ok(())
}

/// A file to copy, open before the copy starts.
struct Source {
    index: usize,
    file: File,
    metadata: std::fs::Metadata,
    name: String,
}

/// Join the sandbox paths of one paste.
fn join(outputs: Vec<Option<String>>) -> String {
    outputs.into_iter().flatten().collect::<Vec<_>>().join(" ")
}

/// Copy each source into `staging` and set its sandbox path in `outputs`.
fn copy_batch(
    copies: Vec<Source>,
    staging: &VerifiedPath,
    id: &str,
    outputs: &mut [Option<String>],
) -> anyhow::Result<()> {
    for Source {
        index,
        mut file,
        metadata: before,
        name,
    } in copies
    {
        let name = format!("{index}-{name}");
        let mut output = staging
            .join(&name)?
            .open_with(OpenOptions::new().write(true).create_new(true).mode(0o600))?;
        let copied = std::io::copy(&mut (&mut file).take(before.len() + 1), &mut output)?;
        let after = file.metadata()?;
        if copied != before.len()
            || after.len() != before.len()
            || after.modified()? != before.modified()?
        {
            bail!(messages::FILE_CHANGED);
        }
        output.flush()?;
        output.set_permissions(std::fs::Permissions::from_mode(0o444))?;
        outputs[index] = Some(format!("{GUEST_ROOT}/{id}/{name}"));
    }
    staging.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

impl Store {
    /// Check each pasted path and find its sandbox path or open it for a copy.
    /// Returns:
    ///   The sandbox paths of mapped files (`None` for files that need a
    ///   copy) and the files to copy, or error if one path is refused.
    fn resolve(&self, paths: &[String]) -> anyhow::Result<(Vec<Option<String>>, Vec<Source>)> {
        self.root.as_ref().context(messages::CLOSED)?;
        let mut copies = Vec::new();
        let mut outputs = Vec::new();
        for text in paths {
            if text.split('/').any(|c| c == "..") {
                bail!(messages::PARENT_PATH);
            }
            // Resolve symlinks of the platform (for example `/tmp` on macOS).
            // The open below follows no symlink, so a later swap only makes
            // it fail.
            let path = VerifiedPath::new_follow(text, None).context(messages::RESOLVE_PATH)?;
            let (file, ancestors) = path.open_with_ancestors().context(messages::OPEN_FILE)?;
            if self
                .rules
                .blocked
                .iter()
                .any(|b| path.starts_with(b) || is_below(&ancestors, b))
            {
                bail!(messages::MASKED);
            }
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                bail!(messages::REGULAR_FILE);
            }

            let rules = &self.rules;
            let candidates: Vec<_> = rules
                .mappings
                .iter()
                .filter_map(|m| m.guest_path(&path).map(|target| (m, target)))
                .collect();
            if candidates
                .iter()
                .any(|(_, target)| rules.hidden.iter().any(|h| guest_starts_with(target, h)))
            {
                bail!(messages::MAPPED_MASKED);
            }
            // A cache overlay or a nested mount shows other content at the
            // mapped guest path, so such files need a copy.
            let mapped = candidates.into_iter().find_map(|(mapping, target)| {
                let shadowed = rules.shadowed.iter().any(|p| guest_starts_with(&target, p));
                let nested = rules.mappings.iter().any(|other| {
                    !std::ptr::eq(other, mapping)
                        && guest_starts_with(&other.target, &mapping.target)
                        && guest_starts_with(&target, &other.target)
                });
                (!shadowed && !nested).then_some(target)
            });
            if let Some(mapped) = mapped {
                // Symlink resolution can introduce controls absent from the paste.
                if mapped.chars().any(char::is_control) {
                    bail!(messages::MAPPED_CONTROL);
                }
                outputs.push(Some(quote_path(&mapped)));
                continue;
            }
            let policy = &self.policy;
            if !policy.allow.allows(&path) {
                bail!(messages::NOT_ALLOWED);
            }
            // Hidden paths often contain secrets, for example `~/.ssh`.
            if !policy.allow_hidden
                && path
                    .to_path()?
                    .components()
                    .any(|c| matches!(c, Component::Normal(n) if n.as_bytes().starts_with(b".")))
            {
                bail!(messages::HIDDEN);
            }
            if metadata.len() > policy.max_file_size {
                bail!(messages::FILE_TOO_LARGE);
            }
            copies.push(Source {
                index: outputs.len(),
                file,
                metadata,
                name: safe_name(&path),
            });
            outputs.push(None);
        }
        Ok((outputs, copies))
    }
}

/// Make a file name that the guest shell and agents read without quotes.
fn safe_name(path: &VerifiedPath) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.len() <= 160 {
        clean
    } else {
        // Keep the extension. Agents use it to find the file type.
        clean[clean.len() - 160..].to_owned()
    }
}

/// Quote a path for a shell if it has characters other than safe ones.
fn quote_path(path: &str) -> String {
    if path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    {
        path.to_owned()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// Device and inode of a file.
type FileId = (u64, u64);

fn file_id(metadata: &std::fs::Metadata) -> FileId {
    (metadata.dev(), metadata.ino())
}

/// Identities of a directory and all its parents. Directories that do not
/// exist are not in the list.
fn ancestor_ids(path: &VerifiedPath) -> Vec<FileId> {
    std::iter::successors(Some(path.clone()), VerifiedPath::parent)
        .filter_map(|p| p.metadata().ok())
        .map(|m| file_id(&m))
        .collect()
}

/// Check if `dir` is one of `ancestors`. The check uses the file identity,
/// because a text compare misses other names for the same directory, for
/// example other letter case on a file system that ignores case.
fn is_below(ancestors: &[FileId], dir: &VerifiedPath) -> bool {
    dir.metadata()
        .is_ok_and(|m| ancestors.contains(&file_id(&m)))
}

/// Check guest path components, so `/work` does not contain `/workspace`.
fn guest_starts_with(path: &str, base: &str) -> bool {
    let mut parts = path.split('/').filter(|p| !p.is_empty() && *p != ".");
    base.split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .all(|p| parts.next() == Some(p))
}

#[cfg(test)]
mod tests;

//! Prepare OCI images from Docker, Podman, or a registry.
//!
//! Sandboxes and templates share cached images and layers. Each owner records
//! its own image reference and the digest used to find the cached image.

mod credentials;
mod docker;
mod gc;
mod layer;
mod migrate;
pub(crate) mod record;
mod registry;

use std::io::{self, Read};

use futures::stream::{self, StreamExt};
pub use gc::sweep as gc_sweep;
pub use migrate::migrate_image_files;
use oci_client::config::ConfigFile as OciConfig;
use oci_client::secrets::RegistryAuth;
pub use record::ImageOwner;

use crate::cli::prompt::PromptError;
use crate::cli::prompt::choose::{Choice, Choose};
use crate::config::config_values::{ImageRef, PullPolicy, Resolution};
use crate::data_dir::DataDir;
use crate::db::Db;
use crate::oci::credentials::ToRegistryAuth;
use crate::oci::record::ImageRecord;
use crate::sandbox::Project;
use crate::util::safe_fs::PinnedDir;
use crate::util::verified_path::{self, Refusal, VerifiedPath};
use crate::vault::Vault;
use crate::{cache, cli, messages};

/// Default container PATH when the image omits it.
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Limit host memory use when reading account and OS metadata from a layer.
const MAX_LAYER_RECORD_FILE: u64 = 1024 * 1024;

/// Ignore cached image metadata larger than this limit.
const MAX_IMAGE_FILE: u64 = 4 * 1024 * 1024;

/// Per-process sequence number for temporary image files.
static IMAGE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Image metadata before sandbox mounts, environment and command overrides.
///
/// The cache stores this metadata by digest. Each owner supplies its own name.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct OciImage {
    /// Platform manifest digest or local engine image ID used as the cache key.
    pub image_id: String,
    /// Full image reference, including any digest pin. Different references
    /// can share a cache entry, so the name is omitted from the cached JSON.
    #[serde(skip)]
    pub name: String,
    /// Versioned layer keys in overlay mount order, topmost first.
    /// Each key names both the host cache directory and the guest mount.
    pub image_layers: Vec<String>,
    /// Home directory from the image's passwd file. Use [`effective_container_home`]
    /// for guest paths that support a HOME override.
    pub container_home: String,
    /// Resolved user ID.
    pub uid: u32,
    /// Resolved group ID.
    pub gid: u32,
    /// Image entrypoint followed by its arguments, defaulting to `/bin/sh`.
    pub cmd: Vec<String>,
    /// Image environment with defaults for PATH, TERM and HOME.
    pub env: Vec<String>,
    /// Original image `USER` value, or an empty string if unset.
    pub user: String,
}

/// How [`prepare`] handles a different image digest on an existing disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnImageChange {
    /// Ask whether to recreate, keep the current image or abort.
    Ask,
    /// Recreate without prompting.
    Recreate,
    /// Return [`ImageChangeStop::NeedsTerminal`] instead of prompting.
    Refuse,
}

/// How image selection affects the sandbox disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageChange {
    /// The digest matches or there is no previous image or disk to replace.
    Unchanged,
    /// The old disk was removed. The caller must recreate the sandbox.
    Recreate,
    /// The user kept the previous image and its record.
    KeepOld,
    /// The previous image was incomplete, so preparation used the new image.
    OldImageGone,
}

/// Reasons [`prepare`] can stop during image selection or download.
#[derive(Debug, thiserror::Error)]
pub enum ImageChangeStop {
    /// The change requires confirmation and no terminal is available.
    #[error("{}", crate::messages::oci::IMAGE_CHANGED_NEEDS_TERMINAL)]
    NeedsTerminal,
    /// The user aborted the change.
    #[error("{}", crate::messages::oci::ABORTED_BY_USER)]
    Aborted,
    /// The user interrupted preparation.
    #[error("{}", crate::messages::cli::PROMPT_INTERRUPTED)]
    Interrupted,
}

/// Image selected for this run and the result of change detection.
pub struct PreparedImage {
    /// Image to boot.
    pub image: OciImage,
    /// Outcome of comparing the resolved image with the recorded one.
    pub change: ImageChange,
    /// Platform manifest digest for pinning a registry reference.
    /// Cache-only and local engine results have no pin.
    pub pin: Option<String>,
}

/// Select an image for this start and ensure its layers are cached.
///
/// Compare resolved digests before downloading. Keeping the current image
/// preserves its record so the next start can reconsider the requested change.
pub async fn prepare(
    db: &Db,
    data_dir: &DataDir,
    owner: &ImageOwner,
    sandbox_dir: &VerifiedPath,
    image_cfg: &ImageRef,
    vault: &Vault,
    on_change: OnImageChange,
) -> anyhow::Result<PreparedImage> {
    let image_name = &image_cfg.name;
    let unchanged = |image| PreparedImage {
        image,
        change: ImageChange::Unchanged,
        pin: None,
    };

    let stored = record::get(db, owner).await?;
    let cached = sandbox_image(data_dir, stored.as_ref(), image_cfg);

    // Recheck mutable tags under `if-changed`. A matching pin is immutable.
    if let Some(img) = cached.clone()
        && (image_cfg.pull_policy == PullPolicy::IfNotPresent
            || image_cfg.pinned_digest().is_some())
    {
        tracing::debug!("image cache hit for {image_name}");
        return use_cached_image(db, owner, sandbox_dir, img)
            .await
            .map(unchanged);
    }

    let registry_host: String = image_name
        .parse::<oci_client::Reference>()
        .map_or_else(|_| image_name.clone(), |r| r.resolve_registry().to_string());

    // Try the recorded digest without prompting. If the registry cannot
    // resolve it (for example, a local image ID), retry the configured tag.
    let resolved = match stored_pin(image_cfg, stored.as_ref()) {
        Some(pinned_cfg) => {
            match resolve_with_auth(vault, &pinned_cfg, &registry_host, false).await {
                Err(e) if !cli::is_interrupted() => {
                    tracing::debug!("stored digest not available, resolving the tag: {e:#}");
                    resolve_with_auth(vault, image_cfg, &registry_host, true).await
                }
                res => res,
            }
        }
        None => resolve_with_auth(vault, image_cfg, &registry_host, true).await,
    };
    let (mut image, auth) = match resolved {
        Ok(resolved) => resolved,
        Err(e) => {
            // Let the user keep a complete cached image when a refresh fails.
            let Some(img) = cached.filter(|_| !cli::is_interrupted()) else {
                return Err(e);
            };
            if !prompt_resolution_failed(&e)? {
                return Err(e);
            }
            return use_cached_image(db, owner, sandbox_dir, img)
                .await
                .map(unchanged);
        }
    };

    // A failed start can leave a record without a disk to preserve.
    let mut change = ImageChange::Unchanged;
    let mut sweep = false;
    if let Some(old) = &stored
        && old.digest != image.digest
        && crate::sandbox::has_disk(sandbox_dir)
    {
        change = match on_change {
            OnImageChange::Ask => ask_image_changed()?,
            OnImageChange::Recreate => ImageChange::Recreate,
            OnImageChange::Refuse => return Err(ImageChangeStop::NeedsTerminal.into()),
        };
        if change == ImageChange::KeepOld {
            // A sweep can leave metadata without layers. Only reuse a complete
            // image and leave its record unchanged. Never combine the old cache
            // key with the newly resolved source.
            if let Some(image) = cached_image(data_dir, &old.digest, &old.name) {
                prepare_cached_overlay(sandbox_dir, &image)?;
                return Ok(PreparedImage {
                    image,
                    change: ImageChange::KeepOld,
                    pin: None,
                });
            }
            change = ImageChange::OldImageGone;
            cli::log!(
                "  {} {}",
                cli::bullet(),
                messages::oci::OLD_IMAGE_UNAVAILABLE
            );
        } else {
            // Remove the old disk before publishing the new digest so a failed
            // download cannot pair the old disk with the new image.
            let pinned = sandbox_dir.to_path().and_then(PinnedDir::pin)?;
            crate::sandbox::reset_disk(&pinned)?;
            cli::log!(
                "  {} {}",
                cli::check(),
                messages::oci::OLD_ENVIRONMENT_ERASED
            );
            sweep = true;
        }
    }

    // Claim the digest before downloading so a concurrent sweep preserves it.
    record::set(
        db,
        owner,
        ImageRecord {
            digest: image.digest.clone(),
            name: image_name.clone(),
        },
    )
    .await?;
    if sweep {
        // Reclaim the previous image and layers if no other owner uses them.
        gc::sweep(db, data_dir).await;
    }

    // Local cache keys are engine IDs. Only registry manifests supply pins.
    let pin = match &image.source {
        ImageSource::Registry(_) => Some(image.digest.clone()),
        ImageSource::Local { .. } => None,
    };
    let oci_image = tokio::select! {
        res = ensure_image(data_dir, &mut image, image_name, &auth, image_cfg.insecure) => res?,
        () = cli::interrupted() => return Err(ImageChangeStop::Interrupted.into()),
    };
    sandbox_dir.join("overlay")?.mkdirs()?;

    Ok(PreparedImage {
        image: oci_image,
        change,
        pin,
    })
}

/// Record a cache hit under the requested name and prepare the overlay.
async fn use_cached_image(
    db: &Db,
    owner: &ImageOwner,
    sandbox_dir: &VerifiedPath,
    image: OciImage,
) -> anyhow::Result<OciImage> {
    let record = ImageRecord {
        digest: image.image_id.clone(),
        name: image.name.clone(),
    };
    record::set(db, owner, record).await?;
    prepare_cached_overlay(sandbox_dir, &image)?;
    Ok(image)
}

/// Prepare the overlay without changing the image record.
fn prepare_cached_overlay(sandbox_dir: &VerifiedPath, image: &OciImage) -> anyhow::Result<()> {
    cli::log!(
        "  {} {}",
        cli::check(),
        messages::oci::image_cached(cli::dim(&image.image_id[..19.min(image.image_id.len())]))
    );
    sandbox_dir.join("overlay")?.mkdirs()?;
    Ok(())
}

/// Check that `digest` has the form `sha256:<64 lowercase hex digits>`.
fn is_sha256_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Resolve the image and return the credentials to reuse for the pull.
/// Save newly entered credentials only after successful resolution.
async fn resolve_with_auth(
    vault: &Vault,
    image_cfg: &ImageRef,
    registry_host: &str,
    may_prompt: bool,
) -> anyhow::Result<(ResolvedImage, RegistryAuth)> {
    // On authentication failure, try saved credentials before prompting.
    let mut auth = RegistryAuth::Anonymous;
    let mut updated_creds = None;
    loop {
        match resolve_image(image_cfg, &auth).await {
            Ok(img) => {
                if let Some(creds) = updated_creds {
                    credentials::save(vault, registry_host, &creds)?;
                }
                return Ok((img, auth));
            }
            Err(e) if registry::is_auth_error(&e) => {
                if cli::is_interrupted() {
                    return Err(ImageChangeStop::Interrupted.into());
                }
                if auth == RegistryAuth::Anonymous
                    && let Some(creds) = credentials::load(vault, registry_host)?
                {
                    auth = creds.to_auth();
                    continue;
                }
                if !may_prompt {
                    return Err(e);
                }
                cli::error!("{}", messages::oci::AUTH_FAILED_RETRY);
                let creds = credentials::prompt(registry_host)?;
                updated_creds = Some(creds.clone());
                auth = creds.to_auth();
            }
            Err(e) => return Err(e),
        }
    }
}

/// Versioned cache entry. Bump the schema with [`crate::cache::LAYER_FORMAT`]
/// so images referencing obsolete layer keys become cache misses.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "schema")]
enum CachedImage {
    #[serde(rename = "v3")]
    V3(OciImage),
}

/// Read up to [`MAX_IMAGE_FILE`] bytes. Treat oversized files and read errors as cache misses.
fn read_image_json(path: &VerifiedPath) -> Option<String> {
    path.read_to_string_capped(MAX_IMAGE_FILE).ok()
}

/// For an unchanged `if-not-present` tag, try to recover a missing cache
/// entry by its recorded digest before following a potentially moved tag.
/// Only registry and automatic resolution support this retry.
fn stored_pin(image_cfg: &ImageRef, stored: Option<&ImageRecord>) -> Option<ImageRef> {
    let ImageRecord { digest, name } = stored?;
    let pin = *name == image_cfg.name
        && image_cfg.pull_policy == PullPolicy::IfNotPresent
        && image_cfg.pinned_digest().is_none()
        && matches!(
            image_cfg.resolution,
            Resolution::Auto | Resolution::Registry
        )
        && is_sha256_digest(digest);
    pin.then(|| ImageRef {
        name: format!("{}@{digest}", image_cfg.name),
        ..image_cfg.clone()
    })
}

/// Treat invalid JSON and unsupported cache schemas as cache misses.
fn read_cached_image(path: &VerifiedPath) -> Option<OciImage> {
    let data = read_image_json(path)?;
    let wrapped: CachedImage = serde_json::from_str(&data).ok()?;
    let CachedImage::V3(image) = wrapped;
    Some(image)
}

/// Require a nonempty layer list and a cache directory for every layer.
pub(crate) fn read_ready_image(data_dir: &DataDir, path: &VerifiedPath) -> Option<OciImage> {
    let image = read_cached_image(path)?;
    if image.image_layers.is_empty() {
        return None;
    }
    image
        .image_layers
        .iter()
        .all(|k| cache::layer_dir(data_dir, k).is_ok_and(|p| p.is_dir()))
        .then_some(image)
}

/// Resume the recorded image for `exec` or `acp`. The user may have kept an
/// older image, so only `start` compares it with the requested reference.
pub(crate) async fn load_sandbox_image(
    db: &Db,
    data_dir: &DataDir,
    owner: &ImageOwner,
) -> anyhow::Result<Option<OciImage>> {
    Ok(record::get(db, owner)
        .await?
        .and_then(|stored| cached_image(data_dir, &stored.digest, &stored.name)))
}

/// Find a complete cached image matching the reference requested by `start`.
fn sandbox_image(
    data_dir: &DataDir,
    stored: Option<&ImageRecord>,
    image_cfg: &ImageRef,
) -> Option<OciImage> {
    let digest = match (image_cfg.pinned_digest(), stored) {
        // A new sandbox can reuse a cached manifest by its digest alone.
        (Some(pinned), None) => pinned,
        // An index pin matches the full reference. A direct manifest pin
        // can also match the cache key under a different name.
        (pinned, Some(stored))
            if stored.name == image_cfg.name || pinned == Some(stored.digest.as_str()) =>
        {
            &stored.digest
        }
        _ => return None,
    };
    cached_image(data_dir, digest, &image_cfg.name)
}

/// Verify the cache key and restore the caller's reference.
fn cached_image(data_dir: &DataDir, digest: &str, name: &str) -> Option<OciImage> {
    let mut image = read_ready_image(data_dir, &cache::image_path(data_dir, digest).ok()?)?;
    if image.image_id != digest {
        return None;
    }
    name.clone_into(&mut image.name);
    Some(image)
}

/// Publish image metadata atomically by digest.
fn write_cached_image(data_dir: &DataDir, digest: &str, image: &OciImage) -> anyhow::Result<()> {
    let path = cache::image_path(data_dir, digest)?;
    // Give each writer a private file until rename. A sweep cleans up
    // temporary files left by interrupted writes.
    let tmp = cache::images_root(data_dir)?.join(format!(
        "{}.{}.{}.tmp",
        cache::digest_name(digest),
        std::process::id(),
        IMAGE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))?;
    let bytes = serde_json::to_vec_pretty(&CachedImage::V3(image.clone()))?;
    let written = tmp
        .create_new()
        .and_then(|mut file| io::Write::write_all(&mut file, &bytes))
        .and_then(|()| tmp.rename_to(&path));
    if written.is_err() {
        let _ = tmp.remove_file();
    }
    Ok(written?)
}

/// Build the container defaults from the image config and topmost-first layers.
/// Require at least one layer and a resolvable user, group and home directory.
fn build_oci_image(
    data_dir: &DataDir,
    image_id: String,
    name: String,
    ordered_layers: Vec<String>,
    image_config: &OciConfig,
) -> anyhow::Result<OciImage> {
    if ordered_layers.is_empty() {
        anyhow::bail!(messages::oci::image_has_no_layers(image_id));
    }

    let cfg = image_config.config.as_ref();
    let user = cfg.and_then(|c| c.user.as_deref()).unwrap_or("");
    let (uid, gid) = resolve_user(data_dir, &ordered_layers, user)?;
    let container_home = lookup_home_dir(data_dir, &ordered_layers, uid)?;

    let cmd: Vec<String> = {
        let mut a = Vec::new();
        if let Some(ep) = cfg.and_then(|c| c.entrypoint.as_ref()) {
            a.extend(ep.iter().cloned());
        }
        if let Some(cmd) = cfg.and_then(|c| c.cmd.as_ref()) {
            a.extend(cmd.iter().cloned());
        }
        if a.is_empty() {
            a.push("/bin/sh".to_string());
        }
        a
    };

    // Image variables override the defaults. Sandbox overrides apply later.
    let host_term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string());
    let mut env: Vec<String> = vec![
        format!("PATH={DEFAULT_PATH}"),
        format!("TERM={host_term}"),
        format!("HOME={container_home}"),
    ];
    if let Some(image_env) = cfg.and_then(|c| c.env.as_ref()) {
        for e in image_env {
            let key = e.split('=').next().unwrap_or("");
            env.retain(|existing| !existing.starts_with(&format!("{key}=")));
            env.push(e.clone());
        }
    }

    Ok(OciImage {
        image_id,
        name,
        image_layers: ordered_layers,
        container_home,
        uid,
        gid,
        user: user.to_string(),
        cmd,
        env,
    })
}

/// Return the home directory for guest `~` expansion, honoring a HOME override.
pub fn effective_container_home(project: &Project, image: &OciImage) -> String {
    project
        .env
        .guest_value("HOME")
        .map_or_else(|| image.container_home.clone(), str::to_string)
}

/// Run a lone shell with `-l`. For other commands, pass arguments to a Bash
/// login shell as positional parameters so Bash preserves argument boundaries.
pub(crate) fn apply_login_shell(cmd: Vec<String>) -> Vec<String> {
    let is_lone_shell = cmd.len() == 1 && {
        // Match the basename of the guest executable.
        let name = cmd[0]
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("");
        matches!(name, "sh" | "bash" | "zsh" | "fish" | "dash" | "ksh") || name.ends_with("sh")
    };
    if is_lone_shell {
        let mut result = cmd;
        result.push("-l".to_string());
        result
    } else {
        let mut result = vec![
            "bash".to_string(),
            "-l".to_string(),
            "-c".to_string(),
            r#"exec "$0" "$@""#.to_string(),
        ];
        result.extend(cmd);
        result
    }
}

/// Resolve the image's `USER` into numeric user and group IDs.
///
/// An empty user selects root. Without an explicit group, use the primary
/// group from passwd or GID 0 when unavailable. Unknown names are errors
/// because silently falling back to root could grant unintended privileges.
fn resolve_user(
    data_dir: &DataDir,
    layer_keys: &[String],
    user: &str,
) -> anyhow::Result<(u32, u32)> {
    let (user_part, group_part) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };

    // Passwd fields begin with name, password, UID and primary GID.
    let passwd_record = |matches: &dyn Fn(&[&str]) -> bool| {
        lookup_layer_record(data_dir, layer_keys, "etc/passwd", |f| {
            if f.len() >= 4 && matches(f) {
                Some((f[2].parse::<u32>().ok()?, f[3].parse::<u32>().ok()?))
            } else {
                None
            }
        })
    };

    let (uid, primary_gid) = if user_part.is_empty() {
        (0, None)
    } else if let Ok(uid) = user_part.parse::<u32>() {
        let record = passwd_record(&|f| f[2].parse::<u32>().ok() == Some(uid))?;
        (uid, record.value.map(|(_, gid)| gid))
    } else {
        let (uid, gid) = passwd_record(&|f| f[0] == user_part)?
            .ok_or_else(|| messages::oci::user_not_found(user_part))?;
        (uid, Some(gid))
    };

    let gid = match group_part {
        None | Some("") => primary_gid.unwrap_or(0),
        Some(g) => resolve_group(data_dir, layer_keys, g)?,
    };
    // The kernel reserves `u32::MAX` in user and group ID mappings.
    anyhow::ensure!(
        uid != u32::MAX && gid != u32::MAX,
        messages::oci::invalid_user_id(user)
    );

    Ok((uid, gid))
}

/// Accept a numeric GID or look up a group name in the image.
fn resolve_group(data_dir: &DataDir, layer_keys: &[String], group: &str) -> anyhow::Result<u32> {
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(gid);
    }
    lookup_layer_record(data_dir, layer_keys, "etc/group", |f| {
        if f.len() >= 3 && f[0] == group {
            f[2].parse::<u32>().ok()
        } else {
            None
        }
    })?
    .ok_or_else(|| messages::oci::group_not_found(group))
}

/// Ask whether to recreate the sandbox, keep its image or abort.
fn ask_image_changed() -> anyhow::Result<ImageChange> {
    let question = Choose {
        title: messages::oci::IMAGE_CHANGED_TITLE,
        notes: &[],
        choices: &[
            Choice {
                label: messages::start::RECREATE_SANDBOX,
            },
            Choice {
                label: messages::start::KEEP_SANDBOX,
            },
            Choice {
                label: messages::cli::ABORT_CHOICE,
            },
        ],
        default: 0,
        report: true,
    };
    let choice = question.ask().map_err(|e| match e {
        PromptError::NotInteractive => anyhow::Error::from(ImageChangeStop::NeedsTerminal),
        PromptError::Interrupted => ImageChangeStop::Interrupted.into(),
        PromptError::Io(e) => e.into(),
    })?;
    match choice {
        Some(0) => Ok(ImageChange::Recreate),
        Some(1) => Ok(ImageChange::KeepOld),
        _ => Err(ImageChangeStop::Aborted.into()),
    }
}

/// Use the cached image only with explicit consent after a failed refresh.
fn prompt_resolution_failed(err: &anyhow::Error) -> anyhow::Result<bool> {
    if !cli::is_interactive() {
        return Ok(false);
    }
    let title = messages::oci::resolution_failed_title(err);
    let question = Choose {
        title: &title,
        notes: &[],
        choices: &[
            Choice {
                label: messages::cli::ABORT_CHOICE,
            },
            Choice {
                label: messages::oci::CONTINUE_WITH_CACHED_IMAGE,
            },
        ],
        default: 0,
        report: false,
    };
    match question.ask() {
        Ok(choice) => Ok(choice == Some(1)),
        Err(PromptError::NotInteractive) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Try the configured sources in order. Automatic resolution checks Docker,
/// then Podman, then the registry.
async fn resolve_image(
    image_cfg: &crate::config::config_values::ImageRef,
    auth: &RegistryAuth,
) -> anyhow::Result<ResolvedImage> {
    let image_ref = image_cfg.name.as_str();
    let pinned = image_cfg.pinned_digest();

    let engines: &[&str] = match image_cfg.resolution {
        Resolution::Auto => &["docker", "podman"],
        Resolution::Docker => &["docker"],
        Resolution::Podman => &["podman"],
        Resolution::Registry => &[],
    };
    let local_only = matches!(
        image_cfg.resolution,
        Resolution::Docker | Resolution::Podman
    );
    for engine in engines {
        match resolve_local(engine, image_ref, pinned) {
            Ok(Some(resolved)) => return Ok(resolved),
            // With no fallback source, report why the local image was unusable.
            Err(reason) if local_only => anyhow::bail!(reason),
            Err(reason) => cli::log!(
                "  {} {}",
                cli::bullet(),
                messages::oci::local_image_unusable_trying_next(reason)
            ),
            Ok(None) => {}
        }
    }
    if local_only {
        anyhow::bail!(messages::oci::image_not_found_in_engine(
            image_ref, engines[0]
        ));
    }

    let reg = registry::resolve(image_ref, auth, image_cfg.insecure).await?;
    // Accept either the index digest or the selected platform manifest digest.
    if let Some(want) = pinned
        && reg.digest != want
        && reg.list_digest.as_deref() != Some(want)
    {
        anyhow::bail!(messages::oci::registry_digest_mismatch(
            image_ref,
            &reg.digest,
            want
        ));
    }
    cli::log!(
        "  {} {}",
        cli::check(),
        messages::oci::image_resolved(cli::dim(&format!(
            "{}@{}",
            reg.reference,
            &reg.digest[..19]
        )))
    );
    Ok(ResolvedImage {
        digest: reg.digest.clone(),
        config: reg.image_config.clone(),
        source: ImageSource::Registry(Box::new(reg)),
    })
}

/// Return `Ok(None)` if the engine or image is unavailable. An unusable
/// local image returns a reason so the caller can decide whether to fall back.
fn resolve_local(
    engine: &'static str,
    image_ref: &str,
    pinned: Option<&str>,
) -> Result<Option<ResolvedImage>, String> {
    // Look up the local tag without the pin, then verify the pin separately.
    let query_ref = match pinned {
        Some(_) => image_ref
            .rsplit_once('@')
            .map_or(image_ref, |(name, _)| name),
        None => image_ref,
    };
    let Some(image_id) = docker::image_exists(engine, query_ref) else {
        return Ok(None);
    };

    // A local tag can differ from the registry tag. Check the engine's
    // recorded repository digests before accepting a pinned image.
    if let Some(want) = pinned
        && !docker::repo_digests(engine, &image_id)
            .iter()
            .any(|d| d == want)
    {
        return Err(messages::oci::local_image_pin_mismatch(
            engine, query_ref, want,
        ));
    }

    let host_arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let image_arch = docker::image_arch(engine, &image_id).unwrap_or_default();
    if !image_arch.is_empty() && image_arch != host_arch {
        return Err(messages::oci::local_image_arch_mismatch(
            engine, image_arch, host_arch,
        ));
    }

    cli::log!(
        "  {} {}",
        cli::check(),
        messages::oci::image_resolved_via(engine, cli::dim(&image_id[..19.min(image_id.len())]))
    );
    Ok(Some(ResolvedImage {
        digest: image_id,
        config: OciConfig::default(),
        source: ImageSource::Local {
            engine,
            image_ref: query_ref.to_string(),
        },
    }))
}

/// Keep the digest and source from the same resolution together.
/// Mixing them would cache one image under another image's digest.
struct ResolvedImage {
    digest: String,
    config: OciConfig,
    source: ImageSource,
}

/// Source of the image layers.
enum ImageSource {
    Local {
        engine: &'static str,
        image_ref: String,
    },
    Registry(Box<registry::RegistryImage>),
}

/// Reuse a complete cache entry or fetch the layers and save the metadata.
/// The guest mounts these layers directly. Local exports also supply the config.
async fn ensure_image(
    data_dir: &DataDir,
    resolved: &mut ResolvedImage,
    image_name: &str,
    auth: &RegistryAuth,
    insecure: bool,
) -> anyhow::Result<OciImage> {
    let image_path = cache::image_path(data_dir, &resolved.digest)?;

    if let Some(mut cached) = read_ready_image(data_dir, &image_path) {
        cached.name = image_name.to_string();
        return Ok(cached);
    }

    let ordered_layers = match &resolved.source {
        ImageSource::Local { engine, image_ref } => {
            let image_ref = image_ref.clone();
            let (cfg, layers) = ensure_local_image(data_dir, engine, &image_ref).await?;
            resolved.config = cfg;
            layers
        }
        ImageSource::Registry(reg) => ensure_registry_image(data_dir, reg, auth, insecure).await?,
    };
    let image = build_oci_image(
        data_dir,
        resolved.digest.clone(),
        image_name.to_string(),
        ordered_layers,
        &resolved.config,
    )?;
    write_cached_image(data_dir, &resolved.digest, &image)?;
    Ok(image)
}

/// Export a local image and return its config and topmost-first layer keys.
async fn ensure_local_image(
    data_dir: &DataDir,
    engine: &'static str,
    image_ref: &str,
) -> anyhow::Result<(OciConfig, Vec<String>)> {
    let sp = cli::spinner(&messages::oci::exporting_from(engine));

    let image_ref = image_ref.to_string();
    let pipeline = async {
        let save = docker::save_layer_tarballs(data_dir, engine, &image_ref).await?;
        for digest in &save.layer_digests {
            let digest = digest.clone();
            let data_dir = data_dir.clone();
            tokio::task::spawn_blocking(move || {
                layer::ensure_layer_cached(
                    &data_dir,
                    &digest,
                    |_tmp| anyhow::bail!(messages::oci::save_stream_missing_layer(engine, &digest)),
                    None,
                )
            })
            .await??;
        }
        Ok::<_, anyhow::Error>(save)
    };

    // Cancellation stops scheduling layers. A blocking extraction already
    // in progress can finish after the export future is dropped.
    let save = tokio::select! {
        res = pipeline => res?,
        () = cli::interrupted() => {
            sp.finish_and_clear();
            return Err(ImageChangeStop::Interrupted.into());
        }
    };

    sp.finish_and_clear();
    cli::log!(
        "  {} {}",
        cli::check(),
        messages::oci::exported_from(engine)
    );

    // Reverse the export order for the overlay mount.
    let mut ordered: Vec<String> = save
        .layer_digests
        .iter()
        .map(|d| cache::layer_key(d))
        .collect();
    ordered.reverse();
    Ok((save.image_config, ordered))
}

/// Fetch missing registry layers and return all keys in overlay mount order.
async fn ensure_registry_image(
    data_dir: &DataDir,
    reg: &registry::RegistryImage,
    auth: &RegistryAuth,
    insecure: bool,
) -> anyhow::Result<Vec<String>> {
    let layers = &reg.manifest.layers;

    let cached_count = layers
        .iter()
        .filter(|l| {
            cache::layer_dir(data_dir, &cache::layer_key(&l.digest)).is_ok_and(|p| p.is_dir())
        })
        .count();
    if cached_count > 0 {
        cli::log!(
            "  {} {}",
            cli::check(),
            messages::oci::layers_found_from_cache(cached_count, layers.len())
        );
    }

    let to_fetch: Vec<usize> = layers
        .iter()
        .enumerate()
        .filter(|(_, l)| {
            !cache::layer_dir(data_dir, &cache::layer_key(&l.digest)).is_ok_and(|p| p.is_dir())
        })
        .map(|(i, _)| i)
        .collect();

    if !to_fetch.is_empty() {
        let mp = cli::multi_progress();
        let reference = &reg.reference;

        // Count cached layers toward the full image size.
        let fetch_set: std::collections::HashSet<usize> = to_fetch.iter().copied().collect();
        let bars: Vec<indicatif::ProgressBar> = layers
            .iter()
            .enumerate()
            .map(|(i, layer_desc)| {
                let pb = cli::layer_progress_bar(&mp, layer_desc.size as u64);
                if !fetch_set.contains(&i) {
                    pb.set_position(layer_desc.size as u64);
                    pb.set_message(messages::oci::PROGRESS_CACHED);
                }
                pb
            })
            .collect();
        let _spacer = cli::progress_spacer(&mp);
        let bars_ref = &bars;

        // Limit concurrent layer downloads and extractions.
        let fetch = async {
            let mut stream = stream::iter(to_fetch.iter().copied())
                .map(|i| async move {
                    let layer_desc = &layers[i];
                    let per_layer = &bars_ref[i];
                    fetch_and_extract_layer(
                        data_dir, reference, layer_desc, per_layer, auth, insecure,
                    )
                    .await
                })
                .buffer_unordered(3);

            while let Some(res) = stream.next().await {
                res?;
            }
            Ok::<(), anyhow::Error>(())
        };

        tokio::select! {
            res = fetch => { res?; }
            () = cli::interrupted() => {
                let _ = mp.clear();
                return Err(ImageChangeStop::Interrupted.into());
            }
        }
        let _ = mp.clear();

        let downloaded_bytes: u64 = to_fetch.iter().map(|i| layers[*i].size as u64).sum();
        cli::log!(
            "  {} {}",
            cli::check(),
            messages::oci::downloaded(cli::dim(&messages::oci::downloaded_layers(
                to_fetch.len(),
                format_size(downloaded_bytes as i64)
            )))
        );
    }

    // Reverse the manifest order for the overlay mount.
    let mut ordered: Vec<String> = layers.iter().map(|l| cache::layer_key(&l.digest)).collect();
    ordered.reverse();
    Ok(ordered)
}

/// Download a registry layer if needed and extract it into the shared cache.
async fn fetch_and_extract_layer(
    data_dir: &DataDir,
    reference: &oci_client::Reference,
    layer_desc: &oci_client::manifest::OciDescriptor,
    per_layer: &indicatif::ProgressBar,
    auth: &RegistryAuth,
    insecure: bool,
) -> anyhow::Result<()> {
    let digest = layer_desc.digest.clone();
    let reference = reference.clone();
    let layer_desc = layer_desc.clone();
    let per_layer = per_layer.clone();
    let auth = auth.clone();
    let blocking_data_dir = data_dir.clone();

    // Download asynchronously, then run blocking tar extraction off the runtime.
    let layers_root = cache::layers_root(data_dir)?;
    let key = cache::layer_key(&digest);
    let download = layers_root.join(format!("{key}.download"))?;

    // Another pull may have finished since the caller checked the cache.
    if cache::layer_dir(data_dir, &key)?.is_dir() {
        return Ok(());
    }

    if download.symlink_metadata().is_err() {
        let download_tmp = layer::download_tmp_path(&layers_root, &key)?;
        let pulled = registry::pull_layer(
            &reference,
            &layer_desc,
            &download_tmp,
            Some(&per_layer),
            None,
            &auth,
            insecure,
        )
        .await
        .and_then(|()| Ok(download_tmp.rename_to(&download)?));
        if pulled.is_err() {
            // Remove only this pull's temporary file.
            let _ = download_tmp.remove_file();
        }
        pulled?;
    }

    tokio::task::spawn_blocking(move || {
        layer::ensure_layer_cached(
            &blocking_data_dir,
            &digest,
            |_tmp| {
                // Extraction expects the completed download to be present.
                anyhow::bail!(messages::oci::LAYER_TARBALL_MISSING_AFTER_PULL)
            },
            Some(&per_layer),
        )
    })
    .await??;
    Ok(())
}

/// Format a byte count in B, KB or MB.
fn format_size(bytes: i64) -> String {
    if bytes < 1024 {
        messages::oci::size_bytes(bytes)
    } else if bytes < 1024 * 1024 {
        messages::oci::size_kb(bytes as f64 / 1024.0)
    } else {
        messages::oci::size_mb(bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Search colon-separated records from the top layer down.
///
/// The host reads separate layer trees. An empty file, a whiteout or a
/// file without a match lets the search continue, so it can find a record
/// that the merged guest filesystem hides.
fn lookup_layer_record<T>(
    data_dir: &DataDir,
    layer_keys: &[String],
    rel_path: &str,
    pick: impl Fn(&[&str]) -> Option<T>,
) -> anyhow::Result<Lookup<T>> {
    let mut ignored = Vec::new();
    for key in layer_keys {
        let content = match read_layer_file(&cache::layer_dir(data_dir, key)?, rel_path) {
            Ok(Some(content)) => content,
            Ok(None) => continue,
            Err(Refused { why, suspicious }) => {
                if suspicious {
                    tracing::warn!("{rel_path} in layer {key}: {why}, ignoring");
                } else {
                    tracing::debug!("{rel_path} in layer {key}: {why}, ignoring");
                }
                ignored.push(messages::oci::layer_file_refused(rel_path, key, &why));
                continue;
            }
        };
        for line in content.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if let Some(value) = pick(&fields) {
                return Ok(Lookup {
                    value: Some(value),
                    ignored,
                });
            }
        }
    }
    Ok(Lookup {
        value: None,
        ignored,
    })
}

/// First match and any read refusals encountered before it.
struct Lookup<T> {
    value: Option<T>,
    ignored: Vec<String>,
}

impl<T> Lookup<T> {
    /// Include refused reads in the error when no record matched.
    fn ok_or_else(self, not_found: impl FnOnce() -> String) -> anyhow::Result<T> {
        if let Some(value) = self.value {
            return Ok(value);
        }
        let msg = if self.ignored.is_empty() {
            not_found()
        } else {
            messages::oci::not_found_with_refused(not_found(), self.ignored.join("; "))
        };
        Err(anyhow::anyhow!(msg))
    }
}

/// Read a bounded regular file within one layer. Return `Ok(None)` when a
/// path component cannot be inspected and report refused reads separately.
fn read_layer_file(layer_dir: &VerifiedPath, rel_path: &str) -> Result<Option<String>, Refused> {
    // Check each component so an intermediate symlink cannot redirect a
    // guest path such as `etc/passwd` into the host filesystem.
    let mut path = layer_dir.clone();
    for component in rel_path.split('/') {
        let next = path
            .join(component)
            .map_err(|e| Refused::suspicious(e.to_string()))?;
        let Ok(meta) = next.symlink_metadata() else {
            return Ok(None);
        };
        path = if meta.file_type().is_symlink() {
            resolve_layer_link(layer_dir, &path, component)?
        } else {
            next
        };
    }

    let meta = path
        .symlink_metadata()
        .map_err(|e| Refused::suspicious(e.to_string()))?;
    if !meta.is_file() {
        return Err(Refused::suspicious(
            messages::oci::NOT_REGULAR_FILE.to_string(),
        ));
    }
    if meta.len() > MAX_LAYER_RECORD_FILE {
        return Err(Refused::suspicious(messages::oci::layer_file_too_large(
            meta.len(),
            MAX_LAYER_RECORD_FILE,
        )));
    }
    let mut content = String::new();
    path.open()
        .map_err(|e| Refused::suspicious(e.to_string()))?
        .take(MAX_LAYER_RECORD_FILE)
        .read_to_string(&mut content)
        .map_err(|e| Refused::suspicious(e.to_string()))?;
    Ok(Some(content))
}

/// Resolve a guest symlink within its layer. Absolute targets start at the
/// layer root. Reject escapes and targets that cannot be resolved here.
fn resolve_layer_link(
    layer_dir: &VerifiedPath,
    parent: &VerifiedPath,
    name: &str,
) -> Result<VerifiedPath, Refused> {
    let unresolved =
        |e: io::Error| Refused::unresolved(messages::oci::symlink_target_unresolved(e));
    let link = parent.join(name).map_err(unresolved)?;
    let link_target = link.read_link().map_err(unresolved)?;
    // Rebase the initial absolute target. Keep subsequent links inside the layer.
    let followed = match link_target.strip_prefix("/") {
        Ok(rel) => layer_dir.join_follow(rel, Some(layer_dir)),
        Err(_) => parent.join_follow(name, Some(layer_dir)),
    };
    let target = followed.map_err(|e| match verified_path::refusal(&e) {
        Some(Refusal::Outside) => Refused::suspicious(messages::oci::symlink_outside_layer(e)),
        _ => unresolved(e),
    })?;
    // A dangling link can resolve to the link itself.
    match target.symlink_metadata() {
        Ok(meta) if !meta.file_type().is_symlink() => Ok(target),
        Ok(_) => Err(Refused::unresolved(
            messages::oci::symlink_target_unresolved(io::Error::from(io::ErrorKind::NotFound)),
        )),
        Err(e) => Err(Refused::unresolved(
            messages::oci::symlink_target_unresolved(e),
        )),
    }
}

/// Account lookups warn about unsafe reads. Unresolved links may point into
/// another layer, so they only produce debug messages.
struct Refused {
    why: String,
    suspicious: bool,
}

impl Refused {
    /// Report an unsafe or otherwise unexpected read failure.
    fn suspicious(why: String) -> Self {
        Self {
            why,
            suspicious: true,
        }
    }

    /// Record a link that could not be resolved within this layer.
    fn unresolved(why: String) -> Self {
        Self {
            why,
            suspicious: false,
        }
    }
}

/// Return the first readable, nonempty copy of a file, topmost layer first.
/// Skip empty files, whiteouts and reads refused by [`read_layer_file`].
pub fn read_image_file(
    data_dir: &DataDir,
    layer_keys: &[String],
    rel_path: &str,
) -> Option<String> {
    let dirs: Vec<_> = layer_keys
        .iter()
        .filter_map(|key| cache::layer_dir(data_dir, key).ok())
        .collect();
    read_file_in_layers(&dirs, rel_path)
}

/// Search explicit layer directories in the supplied order.
fn read_file_in_layers(layer_dirs: &[VerifiedPath], rel_path: &str) -> Option<String> {
    for dir in layer_dirs {
        match read_layer_file(dir, rel_path) {
            Ok(Some(content)) if !content.is_empty() => return Some(content),
            Ok(_) => {}
            Err(Refused { why, .. }) => {
                tracing::debug!("{rel_path} in {dir}: {why}, ignoring");
            }
        }
    }
    None
}

/// Distribution metadata from the image's `os-release` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsRelease {
    /// Lowercase distribution ID, such as `alpine`.
    pub id: String,
    /// Lowercase distribution IDs from `ID_LIKE`, in file order.
    pub id_like: Vec<String>,
}

/// Parse the first readable, nonempty `os-release` file, preferring `etc`
/// over `usr/lib`. A missing or empty `ID` yields `None`.
pub fn os_release(data_dir: &DataDir, image: &OciImage) -> Option<OsRelease> {
    ["etc/os-release", "usr/lib/os-release"]
        .iter()
        .find_map(|rel| read_image_file(data_dir, &image.image_layers, rel))
        .and_then(|content| parse_os_release(&content))
}

/// Read `ID` and `ID_LIKE` with optional single or double quotes.
fn parse_os_release(content: &str) -> Option<OsRelease> {
    let mut id = None;
    let mut id_like = Vec::new();
    for line in content.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
        match key.trim() {
            "ID" => id = Some(value.to_ascii_lowercase()),
            "ID_LIKE" => {
                id_like = value
                    .split_whitespace()
                    .map(str::to_ascii_lowercase)
                    .collect();
            }
            _ => {}
        }
    }
    id.filter(|id| !id.is_empty())
        .map(|id| OsRelease { id, id_like })
}

/// Find the home directory for a UID in the image's passwd file.
fn lookup_home_dir(data_dir: &DataDir, layer_keys: &[String], uid: u32) -> anyhow::Result<String> {
    lookup_layer_record(data_dir, layer_keys, "etc/passwd", |f| {
        (f.len() >= 6 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[5].to_string())
    })?
    .ok_or_else(|| messages::oci::home_dir_not_found(uid))
}

#[cfg(test)]
mod tests;

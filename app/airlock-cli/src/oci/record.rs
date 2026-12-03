//! Image records of sandboxes and templates.
//!
//! Keeps the image of each sandbox and each template in the airlock
//! database: the image digest and the configured image name. Each owner has
//! its own record, also when owners share one cached image. The cache
//! cleanup keeps the images that the records name, and removes the records
//! of owners that are gone.

use std::collections::HashSet;

use heed::Database;
use heed::types::{Bytes, Str};

use crate::data_dir::DataDir;
use crate::db::Db;
use crate::sandbox::is_valid_id;
use crate::util::verified_path::VerifiedPath;

/// Name of the image record database.
pub(super) const DATABASE: &str = "images";

/// Record table: owner key → record JSON.
pub(super) type Table = Database<Str, Bytes>;

/// The image of a sandbox or a template.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImageRecord {
    /// Image digest.
    pub digest: String,
    /// Configured image name. `None` if it is not known: the record comes
    /// from a sandbox that an older version imported.
    pub name: Option<String>,
}

/// The owner of an image record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageOwner {
    /// A sandbox in the data directory, by registry id.
    Sandbox(String),
    /// A stored template, by name.
    Template(String),
    /// The build sandbox of a template, by template name.
    TemplateBuild(String),
}

impl ImageOwner {
    /// Get the owner of the sandbox directory `sandbox_dir` in the data
    /// directory.
    /// Returns:
    ///   The owner, or error if the directory has no name.
    pub fn sandbox(sandbox_dir: &VerifiedPath) -> anyhow::Result<Self> {
        // The directory name is the registry id.
        let id = sandbox_dir
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                anyhow::anyhow!(crate::messages::sandbox::not_sandbox_id(sandbox_dir))
            })?;
        Ok(Self::Sandbox(id.to_string()))
    }

    /// The database key of the owner.
    pub(super) fn key(&self) -> String {
        match self {
            Self::Sandbox(id) => format!("sandbox/{id}"),
            Self::Template(name) => format!("template/{name}"),
            Self::TemplateBuild(name) => format!("template-build/{name}"),
        }
    }

    /// Get the owner of the database key `key`.
    /// Returns:
    ///   The owner, or `None` if the key is not valid.
    fn parse(key: &str) -> Option<Self> {
        let (kind, name) = key.split_once('/')?;
        match kind {
            "sandbox" if is_valid_id(name) => Some(Self::Sandbox(name.to_string())),
            "template" if crate::templates::is_valid_name(name) => {
                Some(Self::Template(name.to_string()))
            }
            "template-build" if crate::templates::is_valid_name(name) => {
                Some(Self::TemplateBuild(name.to_string()))
            }
            _ => None,
        }
    }

    /// Get the directory of the owner in `data_dir`.
    fn dir(&self, data_dir: &DataDir) -> anyhow::Result<VerifiedPath> {
        Ok(match self {
            Self::Sandbox(id) => data_dir.sandboxes.join(id)?,
            Self::Template(name) => data_dir.templates.join(name)?,
            Self::TemplateBuild(name) => {
                crate::templates::create::build_sandbox_dir(data_dir, name)?
            }
        })
    }
}

/// Get the image record of `owner`.
/// Returns:
///   The record, or `None` if there is none.
pub(crate) async fn get(db: &Db, owner: &ImageOwner) -> anyhow::Result<Option<ImageRecord>> {
    let key = owner.key();
    let record = db
        .read_existing(DATABASE, move |txn, table: Table| {
            Ok(table.get(txn, &key)?.and_then(parse))
        })
        .await?;
    Ok(record.flatten())
}

/// Write the image record `record` of `owner`.
pub(crate) async fn set(db: &Db, owner: &ImageOwner, record: ImageRecord) -> anyhow::Result<()> {
    let table: Table = db.database(DATABASE).await?;
    let key = owner.key();
    let bytes = serde_json::to_vec(&record)?;
    db.write(move |txn| Ok(table.put(txn, &key, &bytes)?)).await
}

/// Remove the image record of `owner`, if it has one.
pub(crate) async fn remove(db: &Db, owner: &ImageOwner) -> anyhow::Result<()> {
    let table: Table = db.database(DATABASE).await?;
    let key = owner.key();
    db.write(move |txn| Ok(table.delete(txn, &key).map(drop)?))
        .await
}

/// Give `to` the image record of `from`. If `from` has no record, `to` has
/// none after the call.
pub(crate) async fn copy(db: &Db, from: &ImageOwner, to: &ImageOwner) -> anyhow::Result<()> {
    let table: Table = db.database(DATABASE).await?;
    let (from, to) = (from.key(), to.key());
    db.write(move |txn| {
        if let Some(bytes) = table.get(txn, &from)?.map(<[u8]>::to_vec) {
            table.put(txn, &to, &bytes)?;
        } else {
            table.delete(txn, &to)?;
        }
        Ok(())
    })
    .await
}

/// Give the image record of `from` to `to`. Does nothing if `from` has no
/// record.
pub(crate) async fn rename(db: &Db, from: &ImageOwner, to: &ImageOwner) -> anyhow::Result<()> {
    let table: Table = db.database(DATABASE).await?;
    let (from, to) = (from.key(), to.key());
    db.write(move |txn| {
        if let Some(bytes) = table.get(txn, &from)?.map(<[u8]>::to_vec) {
            table.put(txn, &to, &bytes)?;
            table.delete(txn, &from)?;
        }
        Ok(())
    })
    .await
}

/// Get the image digests that sandboxes and templates use. Removes the
/// records of owners whose directory is gone.
/// Returns:
///   The digests, or error if the records cannot be read. Then nothing is
///   known to be unused.
pub(crate) async fn live_digests(db: &Db, data_dir: &DataDir) -> anyhow::Result<HashSet<String>> {
    let table: Table = db.database(DATABASE).await?;
    let data_dir = data_dir.clone();
    db.write(move |txn| {
        let mut live = HashSet::new();
        let mut gone = Vec::new();
        for item in table.iter(txn)? {
            let (key, bytes) = item?;
            let owner = ImageOwner::parse(key);
            if owner.as_ref().is_none_or(|owner| is_gone(owner, &data_dir)) {
                gone.push(key.to_string());
                continue;
            }
            // A record that does not parse keeps nothing. The next start
            // of its owner writes it again.
            if let Some(record) = parse(bytes) {
                live.insert(record.digest);
            }
        }
        for key in gone {
            table.delete(txn, &key)?;
        }
        Ok(live)
    })
    .await
}

/// Check that the directory of `owner` does not exist. An error other than
/// a missing entry keeps the record.
fn is_gone(owner: &ImageOwner, data_dir: &DataDir) -> bool {
    owner.dir(data_dir).is_ok_and(|dir| {
        dir.symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Parse the record JSON `bytes`.
/// Returns:
///   The record, or `None` if the JSON is not valid.
fn parse(bytes: &[u8]) -> Option<ImageRecord> {
    serde_json::from_slice(bytes)
        .inspect_err(|e| tracing::warn!("image record: {e}"))
        .ok()
}

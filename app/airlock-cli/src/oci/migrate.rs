//! Move of the image files of older versions into image records.
//!
//! Older versions kept the image of each sandbox and template in files in
//! its directory. The move runs one time for each data directory, at the
//! start of the first command of a new version. It writes a record for each
//! such file that has a valid digest, and then removes the files. After the
//! move, the records are the only source of the images in use.

use super::record::{self, ImageOwner, ImageRecord};
use crate::data_dir::DataDir;
use crate::db::Db;
use crate::sandbox::is_valid_id;
use crate::util::verified_path::VerifiedPath;

/// Name of the database with the done keys of one-time moves.
const DATABASE: &str = "migrations";

/// Done key of the image file move.
const DONE_KEY: &str = "image-files";

/// Image file of a sandbox or a template of an older version. It was a hard
/// link to the cache entry, and the link count kept the image.
const IMAGE_FILE: &str = "image";

/// File with the image digest of a sandbox that an older version imported.
/// Empty if the digest is not known.
const IMPORT_MARKER: &str = "image.imported";

/// Largest image file that is read. Real files are a few KB.
const MAX_IMAGE_FILE: u64 = 4 * 1024 * 1024;

/// Largest import marker that is read. A digest is about 71 bytes.
const MAX_IMPORT_MARKER: u64 = 256;

/// Move the image files of older versions into image records, if this
/// was not done before. A record that a start already wrote stays.
/// Args:
///  - `db`: The airlock database
///  - `data_dir`: Airlock data directory
///
/// Returns:
///   Error if the records cannot be written. Then the next command tries
///   again.
pub async fn migrate_image_files(db: &Db, data_dir: &DataDir) -> anyhow::Result<()> {
    if is_done(db).await? {
        return Ok(());
    }
    let found: Vec<_> = owner_dirs(&data_dir.sandboxes, is_valid_id, ImageOwner::Sandbox)
        .into_iter()
        .chain(owner_dirs(
            &data_dir.templates,
            crate::templates::is_valid_name,
            ImageOwner::Template,
        ))
        .collect();
    let mut records = Vec::new();
    for (owner, dir) in &found {
        if let Some(record) = read_files(dir) {
            records.push((owner.key(), serde_json::to_vec(&record)?));
        }
    }
    let done: record::Table = db.database(DATABASE).await?;
    let images: record::Table = db.database(record::DATABASE).await?;
    // Another process can run the move at the same time. Only the first
    // commit writes, and the done key makes the other one stop here.
    let moved = db
        .write(move |txn| {
            if done.get(txn, DONE_KEY)?.is_some() {
                return Ok(false);
            }
            for (key, bytes) in records {
                if images.get(txn, &key)?.is_none() {
                    images.put(txn, &key, &bytes)?;
                }
            }
            done.put(txn, DONE_KEY, &[])?;
            Ok(true)
        })
        .await?;
    // Remove the files only after the commit. If the remove fails, the
    // files stay, but nothing reads them again.
    if moved {
        for (_, dir) in &found {
            for file in [IMAGE_FILE, IMPORT_MARKER] {
                if let Ok(path) = dir.join(file) {
                    let _ = path.remove_file();
                }
            }
        }
    }
    Ok(())
}

/// Check that the image files of older versions are in the records.
async fn is_done(db: &Db) -> anyhow::Result<bool> {
    let done = db
        .read_existing(DATABASE, |txn, table: record::Table| {
            Ok(table.get(txn, DONE_KEY)?.is_some())
        })
        .await?;
    Ok(done.unwrap_or(false))
}

/// Get the owners in the directory `root` that have an image file of an
/// older version.
/// Args:
///  - `root`: Sandboxes or templates directory
///  - `is_valid`: Name check of the owner kind
///  - `owner`: Makes the owner of a name
fn owner_dirs(
    root: &VerifiedPath,
    is_valid: fn(&str) -> bool,
    owner: fn(String) -> ImageOwner,
) -> Vec<(ImageOwner, VerifiedPath)> {
    let Ok(entries) = root.read_dir() else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if !is_valid(&name) {
                return None;
            }
            let dir = root.join(&name).ok()?;
            let has_file = [IMAGE_FILE, IMPORT_MARKER]
                .iter()
                .any(|file| dir.join(file).is_ok_and(|p| p.symlink_metadata().is_ok()));
            has_file.then(|| (owner(name), dir))
        })
        .collect()
}

/// Read the image of an older version in the directory `dir`: the image
/// file, else the import marker.
/// Returns:
///   The record, or `None` if there is no file with a valid digest.
fn read_files(dir: &VerifiedPath) -> Option<ImageRecord> {
    let image = dir
        .join(IMAGE_FILE)
        .ok()
        .and_then(|path| path.read_to_string_capped(MAX_IMAGE_FILE).ok())
        .and_then(|json| image_file_record(json.as_bytes()));
    if image.is_some() {
        return image;
    }
    // An imported sandbox has only the digest.
    let digest = dir
        .join(IMPORT_MARKER)
        .ok()?
        .read_to_string_capped(MAX_IMPORT_MARKER)
        .ok()?;
    let digest = digest.trim();
    super::is_sha256_digest(digest).then(|| ImageRecord {
        digest: digest.to_string(),
        name: None,
    })
}

/// Get the image digest and name from an image file. The file is a copy of
/// a cache entry of the current or an older schema.
/// Returns:
///   The record, or `None` if the file is not valid or has no valid digest.
fn image_file_record(json: &[u8]) -> Option<ImageRecord> {
    let json: serde_json::Value = serde_json::from_slice(json).ok()?;
    // Both have the same place in all known schemas.
    if !matches!(json["schema"].as_str(), Some("v2" | "v3")) {
        return None;
    }
    let digest = json["image_id"].as_str()?.trim();
    super::is_sha256_digest(digest).then(|| ImageRecord {
        digest: digest.to_string(),
        name: json["name"].as_str().map(String::from),
    })
}

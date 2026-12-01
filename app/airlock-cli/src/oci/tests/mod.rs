//! Tests for the OCI image cache: layer extraction, local image import,
//! image users, `os-release`, the garbage collector and the move of the
//! image files of older versions.

mod test_docker_save;
mod test_image_cache;
mod test_image_user;
#[cfg(target_os = "linux")]
mod test_layer_cache;
mod test_migrate_image_files;
mod test_os_release;

use std::path::PathBuf;

use super::*;
use crate::test_cfg::oci::{LayerTar, data_dir_at};

/// The real path of `path`, for fixture setup and checks.
fn real(path: &VerifiedPath) -> PathBuf {
    path.to_path().unwrap().to_path_buf()
}

/// Extract `tar` into the layer cache as the layer `digest`, the way a
/// registry pull does, and return its layer key.
fn cache_layer(data_dir: &DataDir, digest: &str, tar: &[u8]) -> String {
    layer::ensure_layer_cached(
        data_dir,
        digest,
        |dest| Ok(std::fs::write(dest.to_path()?, tar)?),
        None,
    )
    .unwrap();
    cache::layer_key(digest)
}

/// Cache a layer whose `/etc/passwd` and `/etc/group` declare root and one
/// normal user (`node`, uid 1000), as images such as `node` have.
/// Returns:
///   The layer key.
fn passwd_layer(data_dir: &DataDir, digest: &str) -> String {
    cache_layer(
        data_dir,
        digest,
        &LayerTar::default()
            .file(
                "etc/passwd",
                "root:x:0:0:root:/root:/bin/sh\nnode:x:1000:1000:Node:/home/node:/bin/sh\n",
            )
            .file("etc/group", "root:x:0:\nnode:x:1000:\n")
            .gz(),
    )
}

/// Parse `json` as an image config, in the form that a registry or
/// `docker save` gives.
fn image_config(json: serde_json::Value) -> OciConfig {
    serde_json::from_value(json).unwrap()
}

/// A cached image entry over `layers` (topmost first).
fn image(digest: &str, layers: Vec<String>) -> OciImage {
    OciImage {
        image_id: digest.to_string(),
        name: "alpine:3.19".to_string(),
        image_layers: layers,
        container_home: "/root".to_string(),
        uid: 0,
        gid: 0,
        cmd: vec!["/bin/sh".to_string()],
        env: vec![],
        user: String::new(),
    }
}

/// A valid sandbox id for the tests.
const BOX_ID: &str = "abcd2345";

/// Open the database of `data_dir`.
fn open_db(data_dir: &DataDir) -> Db {
    Db::open(&data_dir.db).unwrap()
}

/// Make the directory of the sandbox `id` in `data_dir`.
fn sandbox_dir(data_dir: &DataDir, id: &str) -> VerifiedPath {
    let dir = data_dir.sandboxes.join(id).unwrap();
    std::fs::create_dir_all(real(&dir)).unwrap();
    dir
}

/// The image record of an image `digest` with the configured `name`.
fn named(name: &str, digest: &str) -> ImageRecord {
    ImageRecord {
        digest: digest.to_string(),
        name: Some(name.to_string()),
    }
}

/// Cache a small layer as `digest` and return its layer key.
fn small_layer(data_dir: &DataDir, digest: &str) -> String {
    cache_layer(
        data_dir,
        digest,
        &LayerTar::default().file("marker", "x").gz(),
    )
}

//! Tests for the move of the image files of older versions into image
//! records.

use airlock_test_utils::temp_dir;

use super::*;
use crate::oci::record;
use crate::test_cfg::vault::{MemoryStorage, vault_with};

/// The image file that an older version wrote for `img` with the configured
/// image `name`.
fn image_file(img: &OciImage, name: &str) -> String {
    let mut json = serde_json::to_value(CachedImage::V3(img.clone())).unwrap();
    json["name"] = name.into();
    json.to_string()
}

/// Test that the image files of an older version become image records, so
/// that a sweep keeps the images of sandboxes and templates that did not
/// start since the update.
///   1. Cache two images. Give a sandbox and a template the image file of
///      an older version for them. Give a sandbox an import marker with a
///      digest, a sandbox an empty marker, and a sandbox an image file and
///      a record
///   2. Run the move and check the records, and that the old files are gone
///   3. Sweep and check that both images stay
///   4. Start the first sandbox with no registry and check that it uses the
///      cached image
#[tokio::test]
async fn image_files_of_older_version_become_records_and_keep_images() {
    let home = temp_dir();
    let data_dir = &data_dir_at(home.path());
    let db = open_db(data_dir);
    let layer = small_layer(data_dir, "sha256:L1");
    let started_digest = format!("sha256:{}", "a".repeat(64));
    let template_digest = format!("sha256:{}", "b".repeat(64));
    let marker_digest = format!("sha256:{}", "c".repeat(64));
    let mut started = image(&started_digest, vec![layer.clone()]);
    let template_image = image(&template_digest, vec![layer]);
    for img in [&started, &template_image] {
        write_cached_image(data_dir, &img.image_id, img).unwrap();
    }
    let sandbox = sandbox_dir(data_dir, BOX_ID);
    std::fs::write(
        real(&sandbox).join("image"),
        image_file(&started, "127.0.0.1:1/alpine:3"),
    )
    .unwrap();
    let template = data_dir.templates.join("base").unwrap();
    std::fs::create_dir_all(real(&template)).unwrap();
    std::fs::write(
        real(&template).join("image"),
        image_file(&template_image, "alpine:edge"),
    )
    .unwrap();
    let imported = sandbox_dir(data_dir, "efgh2345");
    std::fs::write(real(&imported).join("image.imported"), &marker_digest).unwrap();
    let unknown = sandbox_dir(data_dir, "ijkm2345");
    std::fs::write(real(&unknown).join("image.imported"), "").unwrap();
    let restarted = sandbox_dir(data_dir, "npqr2345");
    std::fs::write(
        real(&restarted).join("image"),
        image_file(&started, "alpine:3"),
    )
    .unwrap();
    let restarted_owner = ImageOwner::Sandbox("npqr2345".into());
    let newer = named("alpine:3.21", &template_digest);
    record::set(&db, &restarted_owner, newer.clone())
        .await
        .unwrap();

    migrate_image_files(&db, data_dir).await.unwrap();

    let owner = ImageOwner::Sandbox(BOX_ID.to_string());
    let expected = [
        (
            owner.clone(),
            Some(named("127.0.0.1:1/alpine:3", &started_digest)),
        ),
        (
            ImageOwner::Template("base".into()),
            Some(named("alpine:edge", &template_digest)),
        ),
        (
            ImageOwner::Sandbox("efgh2345".into()),
            Some(ImageRecord {
                digest: marker_digest,
                name: None,
            }),
        ),
        (ImageOwner::Sandbox("ijkm2345".into()), None),
        (restarted_owner, Some(newer)),
    ];
    for (owner, record) in expected {
        assert_eq!(record::get(&db, &owner).await.unwrap(), record, "{owner:?}");
    }
    for dir in [&sandbox, &template, &imported, &unknown, &restarted] {
        for file in ["image", "image.imported"] {
            assert!(!real(dir).join(file).exists(), "{dir}/{file}");
        }
    }

    gc_sweep(&db, data_dir).await;
    for img in [&started, &template_image] {
        assert!(real(&cache::image_path(data_dir, &img.image_id).unwrap()).exists());
    }

    let vault = vault_with(MemoryStorage::default(), &[]);
    let cfg = ImageRef {
        resolution: Resolution::Registry,
        insecure: true,
        ..ImageRef::auto("127.0.0.1:1/alpine:3")
    };
    let prepared = prepare(
        &db,
        data_dir,
        &owner,
        &sandbox,
        &cfg,
        &vault,
        OnImageChange::Refuse,
    )
    .await
    .unwrap();
    started.name.clone_from(&cfg.name);
    assert_eq!(prepared.change, ImageChange::Unchanged);
    assert_eq!(prepared.image.image_id, started.image_id);
    assert_eq!(prepared.image.name, started.name);
}

/// Test that the move runs only one time. After the move, the records are
/// the only source of the images, and an image file that an older version
/// writes later is not read.
///   1. Run the move in an empty data directory
///   2. Give a sandbox an image file of an older version
///   3. Run the move again and check that the sandbox has no record and
///      the file stays
#[tokio::test]
async fn image_file_move_runs_only_once() {
    let home = temp_dir();
    let data_dir = &data_dir_at(home.path());
    let db = open_db(data_dir);
    migrate_image_files(&db, data_dir).await.unwrap();

    let sandbox = sandbox_dir(data_dir, BOX_ID);
    let digest = format!("sha256:{}", "a".repeat(64));
    let file = real(&sandbox).join("image");
    std::fs::write(&file, image_file(&image(&digest, vec![]), "alpine:3")).unwrap();
    migrate_image_files(&db, data_dir).await.unwrap();

    let owner = ImageOwner::Sandbox(BOX_ID.to_string());
    assert_eq!(record::get(&db, &owner).await.unwrap(), None);
    assert!(file.exists());
}

/// Test that the move does not follow a symlink at the image file of an
/// older version. A followed link lets airlock read a host file as the
/// record.
///   1. Write a host file with image JSON, and put a symlink to it at the
///      sandbox `image`
///   2. Run the move and check that there is no record and the host file
///      did not change
#[tokio::test]
async fn planted_image_file_symlink_is_not_followed() {
    let home = temp_dir();
    let data_dir = &data_dir_at(home.path());
    let db = open_db(data_dir);
    let victim = home.path().join("victim.json");
    let digest = format!("sha256:{}", "a".repeat(64));
    let json = image_file(&image(&digest, vec![]), "alpine:3");
    std::fs::write(&victim, &json).unwrap();
    let sandbox = sandbox_dir(data_dir, BOX_ID);
    std::os::unix::fs::symlink(&victim, real(&sandbox).join("image")).unwrap();

    migrate_image_files(&db, data_dir).await.unwrap();

    let owner = ImageOwner::Sandbox(BOX_ID.to_string());
    assert_eq!(record::get(&db, &owner).await.unwrap(), None);
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), json);
}

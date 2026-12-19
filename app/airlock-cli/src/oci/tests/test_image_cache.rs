//! Tests for the cached image entries, the image records and the garbage
//! collector of the OCI cache.

use airlock_test_utils::temp_dir;

use super::*;
use crate::oci::record;
use crate::test_cfg::vault::{MemoryStorage, vault_with};

/// Whether the layer `key` exists in the layer cache.
fn layer_exists(data_dir: &DataDir, key: &str) -> bool {
    real(&cache::layer_dir(data_dir, key).unwrap()).exists()
}

/// Test that a cached image is ready only while all its layers exist, so
/// that a sweep that removed a layer makes airlock resolve the image again.
///   1. Write a cached image with one layer and check that it is ready
///   2. Remove the layer and check that the entry reads but is not ready
///   3. Cache the layer again and check that the image is ready
///   4. Check that an image with no layers is never ready
#[test]
fn cached_image_is_ready_only_while_all_its_layers_exist() {
    let tmp = temp_dir();
    let data_dir = &data_dir_at(tmp.path());
    let key = small_layer(data_dir, "sha256:L1");
    let path = cache::image_path(data_dir, "sha256:swept").unwrap();
    write_cached_image(
        data_dir,
        "sha256:swept",
        &image("sha256:swept", vec![key.clone()]),
    )
    .unwrap();
    assert!(read_ready_image(data_dir, &path).is_some());

    std::fs::remove_dir_all(real(&cache::layer_dir(data_dir, &key).unwrap())).unwrap();
    assert!(read_cached_image(&path).is_some());
    assert!(read_ready_image(data_dir, &path).is_none());

    small_layer(data_dir, "sha256:L1");
    assert!(read_ready_image(data_dir, &path).is_some());

    let empty = cache::image_path(data_dir, "sha256:empty").unwrap();
    write_cached_image(data_dir, "sha256:empty", &image("sha256:empty", vec![])).unwrap();
    assert!(read_ready_image(data_dir, &empty).is_none());
}

/// Test that the GC sweep keeps only the images that an image record names
/// and their layers, removes all staging leftovers, and removes the record
/// of a sandbox that is gone.
///   1. Cache a live image (named by a sandbox record) and an orphan image
///      that share one layer
///   2. Add staging leftovers to the layer cache
///   3. Sweep and check that only the live image and its layers stay
///   4. Remove the sandbox directory, sweep again and check that all is gone,
///      also the record
#[tokio::test]
async fn gc_sweep_keeps_only_images_named_by_records_and_their_layers() {
    let home = temp_dir();
    let data_dir = &data_dir_at(home.path());
    let db = open_db(data_dir);
    let shared = small_layer(data_dir, "sha256:shared");
    let own = small_layer(data_dir, "sha256:own");
    let orphaned = small_layer(data_dir, "sha256:orphaned");
    let live = image("sha256:live", vec![own.clone(), shared.clone()]);
    let orphan = image("sha256:orphan", vec![orphaned.clone(), shared.clone()]);
    let live_path = real(&cache::image_path(data_dir, &live.image_id).unwrap());
    let orphan_path = real(&cache::image_path(data_dir, &orphan.image_id).unwrap());
    write_cached_image(data_dir, &live.image_id, &live).unwrap();
    write_cached_image(data_dir, &orphan.image_id, &orphan).unwrap();
    let sandbox = sandbox_dir(data_dir, BOX_ID);
    let owner = ImageOwner::Sandbox(BOX_ID.to_string());
    record::set(&db, &owner, named("alpine:3.19", &live.image_id))
        .await
        .unwrap();
    let layers = real(&cache::layers_root(data_dir).unwrap());
    std::fs::write(layers.join("abc.download.tmp"), b"").unwrap();
    std::fs::write(layers.join("def.download"), b"").unwrap();
    std::fs::create_dir_all(layers.join("ghi.tmp")).unwrap();

    gc_sweep(&db, data_dir).await;

    assert!(live_path.exists());
    assert!(!orphan_path.exists());
    assert!(layer_exists(data_dir, &own) && layer_exists(data_dir, &shared));
    assert!(!layer_exists(data_dir, &orphaned));
    let mut left: Vec<_> = std::fs::read_dir(&layers)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    let mut expected = vec![own.clone(), shared.clone()];
    expected.sort();
    assert_eq!(left, expected);

    std::fs::remove_dir_all(real(&sandbox)).unwrap();
    gc_sweep(&db, data_dir).await;

    assert!(!live_path.exists());
    assert!(!layer_exists(data_dir, &own) && !layer_exists(data_dir, &shared));
    assert_eq!(record::get(&db, &owner).await.unwrap(), None);
}

/// Test that the sweep does not follow a symlink or open a FIFO in the
/// images dir. A followed link reads a file that can keep layers live, and
/// an open of a FIFO blocks the sweep.
///   1. Write a host file that lists a layer, and link to it from the
///      images dir
///   2. Make a FIFO in the images dir
///   3. Sweep and check that the layer is gone and both entries stay
#[tokio::test]
async fn gc_sweep_skips_symlink_and_fifo_in_images_dir() {
    let home = temp_dir();
    let data_dir = &data_dir_at(home.path());
    let layer = small_layer(data_dir, "sha256:L1");
    let host = home.path().join("host.json");
    let json = serde_json::to_vec(&CachedImage::V3(image("sha256:x", vec![layer.clone()])));
    std::fs::write(&host, json.unwrap()).unwrap();
    let images = real(&cache::images_root(data_dir).unwrap());
    std::os::unix::fs::symlink(&host, images.join("link")).unwrap();
    let fifo =
        std::ffi::CString::new(images.join("fifo").into_os_string().into_encoded_bytes()).unwrap();
    // SAFETY: `fifo` is a valid C string.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    gc_sweep(&open_db(data_dir), data_dir).await;

    assert!(!layer_exists(data_dir, &layer));
    assert!(std::fs::symlink_metadata(images.join("link")).is_ok());
    assert!(std::fs::symlink_metadata(images.join("fifo")).is_ok());
    assert!(host.exists());
}

/// Test that only an `if-not-present` tag with a registry source pins the
/// stored digest.
///   1. Check that an `if-not-present` tag gets the pin
///   2. Check that `if-changed`, a pinned name, local-only resolution and a
///      missing or bad digest give no pin
#[test]
fn stored_digest_is_pinned_only_for_if_not_present_tag_with_registry_source() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let tag = ImageRef::auto("alpine:3");
    assert_eq!(
        stored_pin(&tag, Some(&named("alpine:3", &digest))).map(|r| r.name),
        Some(format!("alpine:3@{digest}"))
    );

    let if_changed = ImageRef {
        pull_policy: PullPolicy::IfChanged,
        ..tag.clone()
    };
    let pinned = ImageRef::auto(format!("alpine:3@sha256:{}", "b".repeat(64)));
    let docker = ImageRef {
        resolution: Resolution::Docker,
        ..tag.clone()
    };
    for cfg in [&if_changed, &pinned, &docker] {
        let stored = named(&cfg.name, &digest);
        assert!(stored_pin(cfg, Some(&stored)).is_none(), "{cfg:?}");
    }
    assert!(stored_pin(&tag, None).is_none());
    assert!(stored_pin(&tag, Some(&named("alpine:3", "sha256:short"))).is_none());
}

/// Test that a changed tag does not pin the stored digest. The registry
/// resolves a pin by its digest only, and the old digest is in the same
/// repository, so a pin gives the old image.
///   1. Check that an image stored with another tag gives no pin
#[test]
fn stored_digest_of_another_tag_is_not_pinned() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let tag = ImageRef::auto("debian:trixie-slim");
    let other = named("debian:bookworm-slim", &digest);
    assert!(stored_pin(&tag, Some(&other)).is_none());
}

/// Test that a new sandbox takes an image with a pinned digest from the
/// cache without a network request, and that a different stored digest
/// still goes to the resolve. Offline starts and test setups need this.
///   1. Cache an image with one layer under its digest
///   2. Prepare a new sandbox with `<name>@<digest>` of an unknown host and
///      check that its record names the cached image
///   3. Give a second sandbox a record of an other image, prepare it with the
///      same pinned reference, and check that the resolve fails on the host
#[tokio::test]
async fn pinned_digest_in_cache_is_used_without_resolve() {
    let tmp = temp_dir();
    let data_dir = &data_dir_at(tmp.path());
    let db = open_db(data_dir);
    let digest = format!("sha256:{}", "b".repeat(64));
    let cached = image(&digest, vec![small_layer(data_dir, "sha256:L1")]);
    write_cached_image(data_dir, &digest, &cached).unwrap();
    let image_cfg = ImageRef {
        resolution: Resolution::Registry,
        ..ImageRef::auto(format!("airlock-test.invalid/none@{digest}"))
    };
    let vault = Vault::for_storage_type(crate::vault::VaultStorageType::Disabled);
    let prepare_box = |owner, dir| {
        prepare(
            &db,
            data_dir,
            owner,
            dir,
            &image_cfg,
            &vault,
            OnImageChange::Refuse,
        )
    };

    let new = ImageOwner::Sandbox(BOX_ID.into());
    let new_dir = sandbox_dir(data_dir, BOX_ID);
    let prepared = prepare_box(&new, &new_dir).await.unwrap();
    assert_eq!(prepared.image.image_id, digest);
    assert_eq!(prepared.change, ImageChange::Unchanged);
    let stored = record::get(&db, &new).await.unwrap().unwrap();
    assert_eq!(stored.digest, digest);

    let changed = ImageOwner::Sandbox("efgh2345".into());
    let other = format!("sha256:{}", "c".repeat(64));
    record::set(&db, &changed, named(&image_cfg.name, &other))
        .await
        .unwrap();
    let changed_dir = sandbox_dir(data_dir, "efgh2345");
    assert!(prepare_box(&changed, &changed_dir).await.is_err());
}

/// Test that a sandbox keeps its cached image when the pinned digest is not
/// the digest in its record. A pin of a multi-platform index gives a record
/// with the digest of the platform manifest. Without this, `airlock exec`
/// finds no image and each start resolves the image again.
///
/// A local engine also stores a different digest, its local image ID.
///   1. Cache an image under its platform digest, and give a sandbox a
///      record with that digest and a name that pins an other digest
///   2. Check that the sandbox has the image for the pinned name
///   3. Start the sandbox with an unknown host, and check that it uses the
///      cached image and keeps the record
///   4. Check that an other pin of the same repository finds no image
#[tokio::test]
async fn pinned_index_digest_uses_image_of_stored_platform_digest() {
    let tmp = temp_dir();
    let data_dir = &data_dir_at(tmp.path());
    let db = open_db(data_dir);
    let index = format!("sha256:{}", "b".repeat(64));
    let platform = format!("sha256:{}", "c".repeat(64));
    let cached = image(&platform, vec![small_layer(data_dir, "sha256:L1")]);
    write_cached_image(data_dir, &platform, &cached).unwrap();
    let image_cfg = ImageRef {
        resolution: Resolution::Registry,
        ..ImageRef::auto(format!("airlock-test.invalid/none:1@{index}"))
    };
    let owner = ImageOwner::Sandbox(BOX_ID.into());
    let stored = named(&image_cfg.name, &platform);
    record::set(&db, &owner, stored.clone()).await.unwrap();

    let loaded = load_sandbox_image(&db, data_dir, &owner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.image_id, platform);
    assert_eq!(loaded.name, image_cfg.name);

    let vault = Vault::for_storage_type(crate::vault::VaultStorageType::Disabled);
    let prepared = prepare(
        &db,
        data_dir,
        &owner,
        &sandbox_dir(data_dir, BOX_ID),
        &image_cfg,
        &vault,
        OnImageChange::Refuse,
    )
    .await
    .unwrap();
    assert_eq!(prepared.image.image_id, platform);
    assert_eq!(prepared.change, ImageChange::Unchanged);
    assert_eq!(
        record::get(&db, &owner).await.unwrap(),
        Some(stored.clone())
    );

    let other_pin = ImageRef {
        name: format!("airlock-test.invalid/none:1@sha256:{}", "d".repeat(64)),
        ..image_cfg.clone()
    };
    assert!(sandbox_image(data_dir, Some(&stored), &other_pin).is_none());

    // Switching from the index to its platform manifest only changes the name.
    let direct = ImageRef {
        name: format!("airlock-test.invalid/none:1@{platform}"),
        ..image_cfg
    };
    let prepared = prepare(
        &db,
        data_dir,
        &owner,
        &sandbox_dir(data_dir, BOX_ID),
        &direct,
        &vault,
        OnImageChange::Refuse,
    )
    .await
    .unwrap();
    assert_eq!(prepared.change, ImageChange::Unchanged);
    assert_eq!(
        record::get(&db, &owner).await.unwrap(),
        Some(named(&direct.name, &platform))
    );
}

/// A declined change leaves the old record in place. Exec resumes that
/// image while start must resolve the new reference, pinned or tagged.
#[tokio::test]
async fn resume_uses_only_the_recorded_image() {
    let tmp = temp_dir();
    let data_dir = &data_dir_at(tmp.path());
    let db = open_db(data_dir);
    let owner = ImageOwner::Sandbox(BOX_ID.into());
    let platform = format!("sha256:{}", "c".repeat(64));
    let old = named(
        &format!("ubuntu:22.04@sha256:{}", "a".repeat(64)),
        &platform,
    );
    let cached = image(&platform, vec![small_layer(data_dir, "sha256:L1")]);
    let resume = || load_sandbox_image(&db, data_dir, &owner);
    write_cached_image(data_dir, &platform, &cached).unwrap();
    assert!(resume().await.unwrap().is_none());
    record::set(&db, &owner, old.clone()).await.unwrap();

    let next = ImageRef::auto(format!("ubuntu:24.04@sha256:{}", "b".repeat(64)));
    let tag = ImageRef::auto("ubuntu:24.04");
    for cfg in [&next, &tag] {
        assert!(sandbox_image(data_dir, Some(&old), cfg).is_none());
    }
    let resumed = resume().await.unwrap().unwrap();
    assert_eq!(resumed.image_id, platform);
    assert_eq!(resumed.name, old.name);
    assert_eq!(record::get(&db, &owner).await.unwrap(), Some(old));

    let wrong = image("sha256:wrong", cached.image_layers.clone());
    write_cached_image(data_dir, &platform, &wrong).unwrap();
    assert!(resume().await.unwrap().is_none());
}

/// Test that two sandboxes with different names for one digest each keep
/// their own name. The cached image is shared, but each sandbox has its own
/// record. Each start and exec must use the owner's reference.
///   1. Cache one image, and give two sandboxes records with different names
///      for it
///   2. Start each sandbox two times. No registry is available, so a start
///      works only with the cached image
///   3. Check that each sandbox has the image for its own name only
#[tokio::test]
async fn sandboxes_with_different_names_for_one_image_keep_own_names() {
    let home = temp_dir();
    let data_dir = &data_dir_at(home.path());
    let db = open_db(data_dir);
    let vault = vault_with(MemoryStorage::default(), &[]);
    let bookworm = ImageRef {
        resolution: Resolution::Registry,
        insecure: true,
        ..ImageRef::auto("127.0.0.1:1/debian:bookworm")
    };
    let twelve = ImageRef {
        name: "127.0.0.1:1/debian:12".to_string(),
        ..bookworm.clone()
    };
    let shared = image("sha256:shared", vec![small_layer(data_dir, "sha256:L1")]);
    write_cached_image(data_dir, &shared.image_id, &shared).unwrap();
    let boxes = [(BOX_ID, &bookworm), ("efgh2345", &twelve)].map(|(id, cfg)| {
        (
            ImageOwner::Sandbox(id.to_string()),
            sandbox_dir(data_dir, id),
            cfg,
        )
    });
    for (owner, _, cfg) in &boxes {
        record::set(&db, owner, named(&cfg.name, &shared.image_id))
            .await
            .unwrap();
    }

    for _ in 0..2 {
        for (owner, dir, cfg) in &boxes {
            let prepared = prepare(
                &db,
                data_dir,
                owner,
                dir,
                cfg,
                &vault,
                OnImageChange::Refuse,
            )
            .await
            .unwrap();
            assert_eq!(prepared.change, ImageChange::Unchanged);
            assert_eq!(prepared.image.name, cfg.name);
        }
    }
    for (owner, _, cfg) in &boxes {
        let loaded = load_sandbox_image(&db, data_dir, owner)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.name, cfg.name);
        let stored = record::get(&db, owner).await.unwrap();
        let other = if cfg.name == bookworm.name {
            &twelve
        } else {
            &bookworm
        };
        assert!(sandbox_image(data_dir, stored.as_ref(), other).is_none());
    }
}

//! Tests of a template whose image is a local engine image. Its config does
//! not pin the image digest, so a rebuild of the tag can change the image.

use crate::config::LayeredConfig;
use crate::config::generated::{GeneratedConfig, NewEntry, Target};
use crate::oci::ImageOwner;
use crate::oci::record::{self, ImageRecord};
use crate::packs::install::state::PackStatus;
use crate::templates::{self, CONFIG_FILE};
use crate::test_cfg::block_on_local;
use crate::test_cfg::packs::test_packs;
use crate::test_cfg::start::{StartProject, fake_host};

/// Test that a new sandbox from a template gets the template image record.
/// Without it, a new sandbox from an unpinned template does not see that
/// the tag now names another image, and the template disk runs on the new
/// image.
///   1. Build a template with the pack alpha, and remove the digest pin
///      from its config, as for a local engine image
///   2. Give the template record another digest: the tag was rebuilt after
///      the template
///   3. Start a new sandbox from the template with the extra pack beta
///   4. Check that the sandbox gets a new disk, so alpha and beta install,
///      and that its record names the new image
#[test]
fn sandbox_from_unpinned_template_gets_new_disk_after_tag_rebuild() {
    let project = StartProject::new(test_packs());
    let context = project.context();
    let base = GeneratedConfig {
        target: Target::Local,
        project: crate::test_cfg::oci::verified_dir(&project.project_dir()),
        toml: "[packs]\nalpha = { version = 1 }\n".to_string(),
        template: None,
    };
    let config = LayeredConfig::from_values(vec![], None, vec![])
        .unwrap()
        .with_generated_project(base)
        .unwrap();
    project.build_template("base", &config, false).unwrap();
    fake_host(|host| host.ran.clear());

    let template = templates::find(&context.data, "base").unwrap();
    let pinned = template.config.image.clone().expect("a pinned image");
    let (name, _) = pinned.split_once('@').unwrap();
    let config_file = template.dir.to_path().unwrap().join(CONFIG_FILE);
    let text = std::fs::read_to_string(&config_file).unwrap();
    std::fs::write(&config_file, text.replace(&pinned, name)).unwrap();
    let template = templates::find(&context.data, "base").unwrap();
    assert_eq!(template.config.image.as_deref(), Some(name));
    let old_build = ImageRecord {
        digest: format!("sha256:{}", "e".repeat(64)),
        name: Some(name.to_string()),
    };
    let template_owner = ImageOwner::Template("base".into());
    block_on_local(record::set(&context.db, &template_owner, old_build)).unwrap();

    let beta = NewEntry {
        name: "beta",
        version: Some("1"),
        args: vec![],
    };
    let generated = GeneratedConfig::new(
        &crate::test_cfg::oci::verified_dir(&project.project_dir()),
        Target::Local,
        &[beta],
        None,
        None,
        Some(&template),
    );
    let config = LayeredConfig::from_values(vec![], None, vec![])
        .unwrap()
        .with_generated_project(generated)
        .unwrap();
    project.start_config(&config, false, false).unwrap();

    let mut ran = fake_host(|host| std::mem::take(&mut host.ran));
    ran.sort();
    assert_eq!(ran, ["alpha", "beta"]);
    let state = project.state();
    for pack in ["alpha", "beta"] {
        assert_eq!(state.packs[pack].status, PackStatus::Installed, "{pack}");
    }
    let id = project.sandbox_dir();
    let id = id.file_name().unwrap().to_str().unwrap();
    let stored = block_on_local(record::get(&context.db, &ImageOwner::Sandbox(id.into())));
    let new_image = crate::test_cfg::start::fake_image(name);
    assert_eq!(stored.unwrap().unwrap().digest, new_image.image_id);
}

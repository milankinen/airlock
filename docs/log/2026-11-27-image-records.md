# Image records in the database

## Reason

The `image` file of a sandbox or a template was a hard link to the cache
entry `images/<digest>`. A link count above 1 told the cache cleanup that
the image was in use. This design is from the time when sandboxes were in
the project directories and airlock had no list of them. Now all sandboxes
are in the data directory and in the registry.

The cache entry of a digest also had one `name` for all sandboxes of that
digest. See `2026-11-24-changed-image-tag.md` for the problems that this
caused.

## Design

The database `images` has one record for each owner. The key is
`sandbox/<id>`, `template/<name>` or `template-build/<name>`. The value is
JSON with `digest` and `name`. The digest is always set. A sandbox that an
older version imported has no `name`. No `name` counts as an other name:
no fast path, no digest pin, and the normal digest compare.

* `prepare` reads the record for the fast path, the digest pin and the
  image change check. It writes the record after the image change decision
  and before the download. Thus a sweep of another process keeps the image
  while it downloads. The answer "Continue with current sandbox" writes the
  old digest with the configured name.
* The fast path needs a record with the configured name. A configured name
  with a pinned digest needs a record with that digest, or no record.
* After the template seed, the new sandbox gets a copy of the template
  record, and a template build gets a copy of the base template record. The
  copied disk belongs to the template image. Thus a template of a local
  image, which has no pinned digest, gives an image change when the tag
  names another image now.
* The cache entry has no `name`. An older entry with a `name` still parses.
* `airlock exec` reads the record of the sandbox.
* The sweep keeps the digests that the records name. It removes the records
  of owners whose directory is gone. If the records cannot be read, the
  sweep removes no image.
* `airlock rm`, `airlock sandboxes rm` and a failed first start remove the
  record of the sandbox. A template build removes the build record of an
  earlier build that stopped, and writes its own. A successful build gives
  it to the template. A failed build removes it.

## Migration

The first command of the new version moves the files of older versions of
all sandboxes and templates into records, one time. The `image` file gives
the digest and the name, else the `image.imported` marker gives the digest.
Only a valid digest gives a record, so an empty marker gives none. A record
that a start already wrote stays. The done key `image-files` in the
database `migrations` stops later runs, and the files go after the commit.
After the move, the records are the only source of the images in use.

If the move fails, the next command tries again. A sweep before that can
remove an image that only an old file keeps. The next start then downloads
it again.

## Known limits

* A sandbox that an older version imported has no name. Its first start
  resolves the image, also when the image is in the cache.
* An image file that an older version writes after the move is not read.
* An older airlock version reads a cache entry without `name` as a cache
  miss and pulls the image again. Its sweep removes the images that only
  records keep.
* If the download fails after the answer "Re-create sandbox", the next
  start sees no image change and keeps the disk. The old hard link design
  did the same, because it removed the link before the download.

## Tests

* `test_image_cache::gc_sweep_keeps_only_images_named_by_records_and_their_layers`
* `test_image_cache::pinned_digest_in_cache_is_used_without_resolve`
* `test_image_cache::sandboxes_with_different_names_for_one_image_keep_own_names`
* `test_migrate_image_files::image_files_of_older_version_become_records_and_keep_images`
* `test_migrate_image_files::image_file_move_runs_only_once`
* `test_migrate_image_files::planted_image_file_symlink_is_not_followed`
* `test_template_local_image::sandbox_from_unpinned_template_gets_new_disk_after_tag_rebuild`
* `test_template_sandbox::sandbox_from_template_installs_only_extra_packs`
  checks the template record.

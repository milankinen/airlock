# Image record simplification

## Reason

The image records (see `2026-11-27-image-records.md`) had special cases
for sandboxes that an older version imported from `.airlock/sandbox`.
Commit `03f13b1d` removed that import. The only remains were the
`image.imported` markers of imported sandboxes that did not start since
the import. These special cases cost more code than they were worth.

## Changes

* The record `name` is always set. The migration reads only the old
  `image` files, and a file gives a record only with a valid digest and a
  name. The migration does not read or remove `image.imported` markers.
* A template build copies its record to the template on success. At the
  end, the build removes its own record, also after a failure. Thus the
  rename operation of the records is gone. If the copy fails after the
  template is saved, the build only logs a warning.
* The fast path, the resolution-failure fallback and "Continue with
  current sandbox" write the record from the cached image. The image has
  the configured name already.

## Known limits

* A sandbox that an older version imported, and that did not start since,
  has no record after the migration. Its next start sees no image change
  and keeps the disk. Its `image.imported` marker stays and nothing reads
  it.
* A record with no name (from a build of `main` between the image records
  merge and this change) does not parse. The sandbox acts as a sandbox
  with no record.

## Tests

* `test_migrate_image_files::image_files_of_older_version_become_records_and_keep_images`
  also checks that an image file without a name gives no record.
* `test_template_sandbox::sandbox_from_template_installs_only_extra_packs`
  checks that the build record is gone after the build.

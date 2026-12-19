# Pack shares

## Reason

All sandboxes used the same pack directory under `share/all/`. Thus all
sandboxes had the same agent sign-in, and a logout in one sandbox signed
out all of them. A user with a personal account and a work account could
not keep them apart. A `[mounts.claude-dir]` override worked, but the
mount names are internal to the packs.

`2026-10-10-pack-share-dir.md` kept `all/` as one sibling of more shares.

## Changes

* A `[packs]` entry can set `share = "<name>"`. The pack directory is
  then `<data>/share/<name>/packs/<pack>/`. The default share is `all`,
  so the existing directories do not move.
* The highest config file that sets `share` wins, the same as
  `enabled`. Thus `airlock.local.toml` can set it for one user.
* A share name has 1 to 64 lowercase ASCII letters, digits, `-` or `_`,
  and starts with a letter or a digit. Lowercase only, because a file
  system that ignores case would make `Work` and `work` one directory.
  The pack directory function checks the name again, because the name
  becomes a part of a host path.
* The share is not a part of the install fingerprint. A change of the
  share changes only the mount sources, not the sandbox disk.
* The grants stay in the one token store. A sign-in replaces the grant of
  the same account, client and scopes, also from another share. Thus one
  account must sign in in one share only. The manual tells this.

## Known limits

* There is no "this project only" value. A share name that is unique to
  the project gives the same result.
* A change of the share is a configuration change. `airlock start -y`
  refuses it without `--allow-configuration-changes`.

## Tests

* `test_pack_share::pack_share_in_local_file_moves_only_that_pack_directory`
  checks the merge across files and the default share.
* `test_pack_share::pack_share_with_invalid_name_is_refused` checks the
  name rule.

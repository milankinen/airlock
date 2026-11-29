# MCP server scripts

`[mcp.<name>]` gets a `script` key beside `command`. Use case: ad-hoc
project tooling as `uv` shebang scripts in the project repo.

## Problem

`command` runs a program by name. The config check protects the config
text, but not the content of a program. A script in the project dir is
writable by the guest. Thus code in the sandbox could change a script
that runs on the host with the rights of the user, and nobody approves
the change.

## Design

- `command` becomes optional. Validation needs exactly one of `command`
  and `script`.
- The config check already compares resolved host paths (`HostPaths` in
  `run.json`). `HostPath` gets an optional `sha256`. `host_paths` adds a
  `mcp.<name>.script` entry with the content hash for each enabled
  script server. `path_diff` shows a changed hash as
  `~ mcp.x.script = "./x.py": /abs/x.py (content changed)`. Thus
  `airlock start` asks, and `exec`/`acp` show the config-changed notice,
  with no new mechanism. Old `run.json` files without `sha256` stay
  valid: only new script entries have it.
- Time of check vs time of use: the guest can change the script after
  the check. `mcp::script::prepare` runs at session boot
  (`mcp::for_project`). It reads each script once, compares path and
  hash with the approved entry in `run.json` (`last_run_paths`), and
  writes the checked bytes to `<sandbox>/mcp-scripts/<name>/<file>`
  (mode 0700, the dir is cleared at each boot). The server sessions run
  the copy. A mismatch, a missing approval or a read error refuses only
  that server: `McpHostImpl` keeps the guest route and `open` returns
  the reason. A first version failed the whole boot. Then a user who
  edits their own script could not use "continue with old
  configuration", `airlock exec` or `airlock acp` until the next
  `airlock start`.
- `run.json` is the right approval source in all flows: "accept" saves
  the new paths before boot, "continue with old configuration" keeps
  the old ones (a changed script then refuses its server), and
  `exec`/`acp` boot with the last-run config.

## Rejected

- Hash in the config values: the stored config files resolve again on
  each check, so the "last" hash would always be the current file.
- Check at each session spawn and exec the original path: a race
  between hash and exec stays, because the guest can write the file in
  place.

## Limits

The copy is in another dir. A script that reads files next to itself
(also a `uv lock --script` lock file) does not find them. Size cap
4 MiB.

---
name: release-notes
description: Use to generate release notes for the next airlock release. Writes a single-file markdown summary aimed at end users.
---

# Release notes

Writes release notes for the next airlock release to
`.tmp/release-notes.md`.

## Fetching the change set

Always scope to "commits since the last tagged release":

```bash
git log --reverse --format='%h %an <%ae> %s' "$(git describe --tags --abbrev=0)..HEAD"
```

Use that list to decide the commits' user-facing impact. Inspect
individual commits (`git show --stat <sha>`, `git log -p <sha>`) only
when the one-line subject is ambiguous.

The author of each commit is in the list. Compare it with the release
owner (`git config user.email`). Also look at `Co-authored-by:` lines
in the commit message. You need this for the thanks note (see
[Credits](#credits)).

Record the previous tag name for the full changelog link:

```bash
git describe --tags --abbrev=0
```

## Abstraction level

The audience is **end users**, not contributors. Write at the level
someone who runs `airlock start` would understand. That means:

- No symbol names, struct names, file paths, crate names, or function
  signatures. Never reference source modules.
- No signal names (`SIGSEGV`, `SIGABRT`), environment variables, or
  feature-flag names.
- No CLI flag names **unless** the flag itself changed. Existing flag
  names should be spelled out only when they help the user remember
  which feature you're talking about.
- No implementation detail words like "refactor", "wrap", "struct",
  "callback", "trait", "RPC", "mpsc", "atomic".

Use concrete, observable outcomes. "Log survives restarts" — not
"append-mode file handle with rotation". "Pressing `q` closes the
details pane" — not "hierarchical Esc handler". Binding-level
keyboard shortcuts (`q`, `F2`) and in-UI labels (monitor tab, sandbox
view) **are** part of the user's world; keep those.

## Reference releases

Before you write, read the latest 3 GitHub releases. Use them as the
reference for the style, the section titles and the level of detail.
If they differ from this file, follow the releases:

```bash
gh release list --limit 3
gh release view <tag>
```

If `gh` is not available, use the GitHub API:

```bash
curl -s 'https://api.github.com/repos/milankinen/airlock/releases?per_page=3'
```

## Style

Write like the user manual (`docs/manual/src/`): simple ASD-STE100
language (`/asd-ste100` skill, STE-flavored mode). Short sentences,
active voice, simple tenses, no semicolons, no phrasal verbs, no
marketing words.

- Do not add a top-level `#` heading or an intro line. The file starts
  with the first `##` section.
- One section per change or per feature area: a `##` heading, then
  one paragraph.
- **Keep titles short and generic.** 2 to 5 words. Name the feature
  or the area, not the full effect. Good: `Private network pack`,
  `ACP improvements`, `libkrun updates`, `Sandbox mount hardening`,
  `Memory reclaim on Linux`, `` `--sandbox-cwd` deprecated ``. Bad:
  `Project disk gives deleted blocks back to the host every 10
  minutes`. The paragraph tells the details.
- The paragraph has 1 to 5 short sentences. Say what changed and what
  the user sees or does now. For a fix, say what happened before:
  "Before, ...". Give a concrete example or a real error text when it
  helps the user to identify the problem. Do not restate the heading.
  Do not add "you can now..." filler.
- When many changes touch one area (a backend, a command, a pack),
  merge them into one section: one intro sentence, then a bullet list
  with one change per bullet. An optional closing paragraph can give a
  caveat or a migration step.
- If you write "in other words", "this means", or a parenthetical
  that says the same thing again, cut it.
- **Each paragraph and each bullet is one unbroken line** in markdown
  source. No hard line breaks inside them.
- A short code block after the paragraph is allowed when a new command
  or config key needs an example. Keep it to a few lines.
- Link to the user manual when a section names a feature that has a
  manual page. Use the published URL,
  `https://milankinen.github.io/airlock/<page>.html#<anchor>`. Find the
  page in `docs/manual/src/` (`foo/bar.md` becomes `foo/bar.html`).
- Link to the pull request when the change came from one:
  `[#31](https://github.com/milankinen/airlock/pull/31)`. Find the
  number in the merge commit or in the commit subject.
- Order the sections by user impact: new features first, then changes
  in behavior, then fixes.
- Keep the total under ~8 sections. If the commit list is longer,
  merge related commits into one section or drop pure-internal ones.
- Put small changes and fixes into one last section, `## Other changes
  and fixes`. A change is small when 1 or 2 sentences tell all of it
  and the user does not need an example or a migration step. In this
  section only, use a bullet list: one line per bullet. Start a bug
  fix bullet with `BUG FIX:`. Put the bug fixes first. Include
  dependency bumps that can affect users, for example `Bump rustls
  from 0.23.42 to 0.23.46`. Omit the section when there are no small
  changes.
- Omit commits that have no user-visible effect: internal refactors,
  lint fixes, doc-only changes, test-only changes, dev-container
  tweaks. When in doubt, leave it out.
- End the file with the full changelog link to the previous tag.

After you write the file, lint it:

```bash
mise x -- python .claude/skills/asd-ste100/scripts/ste-lint.py .tmp/release-notes.md
```

Fix hard violations. Passive-voice and tense findings are advisory.

## Credits

When a person other than the release owner wrote the change, end the
note with `Thanks @<github-handle>!`. If more than one person wrote
the change, name all of them: `Thanks @<handle1> and @<handle2>!`. Do
not thank the release owner or bots (for example dependabot).

- Get the handle from the pull request author, or from a
  `<handle>@users.noreply.github.com` commit email. If you cannot find
  the handle, use the commit author name and tell the release owner.
- In a `##` section, put the thanks as the last sentence of the
  paragraph, after the pull request link.
- In `Other changes and fixes`, put the thanks at the end of the
  bullet.

## Output location

Write to `.tmp/release-notes.md`.

## Template

```markdown
## <Short generic title>

<One paragraph of 1 to 5 short plain-language sentences on a single line, with [manual links](https://milankinen.github.io/airlock/<page>.html).>

## <Short generic title>

<One paragraph on a single line.> [#<pr>](https://github.com/milankinen/airlock/pull/<pr>) Thanks @<handle>!

## <Area> improvements

<One intro sentence.>

- <One change on a single line.>
- <One change on a single line.>

## Other changes and fixes

- BUG FIX: <What works now.> Before, <what happened>.
- BUG FIX: <What works now.> [#<pr>](https://github.com/milankinen/airlock/pull/<pr>) Thanks @<handle>!
- <Small change on a single line.>

**Full Changelog**: https://github.com/milankinen/airlock/compare/<previous tag>...<new tag>
```

## Worked examples

Good (short generic title, manual link, example config):

> ## Private network pack
>
> The new [`private-network` pack](https://milankinen.github.io/airlock/packs/private-network.html) controls access from the sandbox to the private addresses, for example the local network, a VPN and cloud metadata. Without the pack, the private addresses follow the same network rules as the public addresses. [#31](https://github.com/milankinen/airlock/pull/31) Thanks @dmonteroh!
>
> ```toml
> [packs]
> private-network = { version = "1", args = { mode = "deny" } }
> ```

Good (migration step is new information):

> ## Migration of old sandboxes discontinued
>
> Airlock no longer imports sandboxes from older versions in `.airlock/sandbox`. `airlock start` asks to re-create such a sandbox, which removes the `.airlock` directory of the project. Copy a local config from `.airlock` before the next start, because airlock no longer reads it.

Good (many changes in one area):

> ## libkrun updates
>
> The libkrun backend has a new libkrun version with these changes:
>
> - Files that the sandbox makes in the project dir or in a mount keep their modes on the host. Before, these files were `-rw-------` on the host, so scripts from the sandbox did not run on the host.
> - Sandboxes use huge pages for their memory. For example, a clean `cargo check` in the sandbox takes 1.4 seconds. Before, it took 4 seconds (MBP M1).

Good (small changes in one section):

> ## Other changes and fixes
>
> - BUG FIX: With the docker pack, Docker starts after a sandbox restart. Before, it sometimes failed with exit code 1.
> - BUG FIX: With the git pack, sandbox commits use the Git identity of the project. [#30](https://github.com/milankinen/airlock/pull/30) Thanks @niklas-e!
> - Bump rustls from 0.23.42 to 0.23.46

Bad (title is too long and tells the full effect):

> ## Project disk gives deleted blocks back to the host every 10 minutes

Bad (long sentences, the second half restates the first):

> ## More robust macOS VM backend
>
> Closes off the two most-likely paths for the rare "sandbox disappeared with a broken terminal" failure: any framework error is now caught cleanly instead of aborting the process, and a late-arriving VM callback can no longer touch freed memory.

Bad (implementation detail, names internals):

> ## Hardened AppleVmBackend
>
> Replaced `usize` VM pointer with `Arc<AtomicPtr<VZVirtualMachine>>` and wrapped VZ calls in `objc2::exception::catch` so `NSException` becomes `Err(String)` instead of triggering `abort()`.

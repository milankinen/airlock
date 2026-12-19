# Reload injected secrets

## Reason

airlock resolves `[env]` once, when the sandbox starts. A masked secret
that a network rule injects keeps its start value for the whole run. A
host program that renews a token (for example a ChatGPT access token
every few days) had to restart each running sandbox. The restart ends
the agent session, the terminals and any running build in the VM.

## Changes

* `airlock secrets reload` gives the current host values of the injected
  secrets to the running sandbox of the project. The next request uses
  the new value, also on an open keep-alive connection.
* The sandbox process gives the value templates of its injected secrets
  over the CLI socket (`injectedSecrets`). The client resolves them with
  its own vault and host env, then sends the values (`updateSecrets`).
  The client can show the vault passphrase prompt. The detached sandbox
  process cannot. The templates are those of the last start, so the
  client needs no config resolution.
* The proxy keeps one live slot for each injected variable, shared by
  all rules and kept across rule edits. Each request reads the current
  values once, so one request never mixes an old and a new value.
* The guest keeps its surrogate. A new value can have a different
  length: the header rewrite allows it, and the body masking already
  drops `Content-Length` when the lengths differ.
* The server checks all values first (length and header bytes, as at
  the start). On error, no value changes.
* An optional entry with no value at the reload keeps its old value. The
  command shows a warning.
* `reload` runs also with the `disabled` vault, because templates can
  read only host variables.

## Testing

* `sandbox/process/tests/test_secret_reload.rs`: real CLI socket, real
  vault substitution and a real upstream behind the sandbox network.
  It covers a new value on an open connection with a different length,
  a refused value that changes nothing, and an undefined optional value.

## Known limits

* An optional entry that had no value at the start is not in the guest
  env, so a reload cannot add it. It needs a restart.
* Unmasked entries and masked entries that no rule injects change only
  at the next start.

//! Tests for the built-in packs: their metadata, the config they make with
//! all arg values, and the effects of some packs.

use std::collections::{BTreeMap, HashSet};

use crate::config::config_values;
use crate::network::rules::RuleSet;
use crate::network::target::SecretSlot;
use crate::packs::approval::Approved;
use crate::sandbox::resolve_env;
use crate::test_cfg::network::network_from_toml;
use crate::test_cfg::{
    configured_variants, host_env_vault, project_toml_error, resolve_project_toml,
};

/// Return the config values of each built-in pack for all combinations of
/// its arg values, as `(pack name, label, value)`.
fn builtin_values() -> Vec<(String, String, serde_json::Value)> {
    let mut values = Vec::new();
    let tmp = crate::test_cfg::temp_dir();
    let data = crate::test_cfg::oci::data_dir_at(tmp.path());
    for pack in crate::packs::init_builtin().unwrap().offered() {
        for configured in configured_variants(&pack) {
            let label = format!(
                "{}@{} {:?}",
                pack.metadata().id,
                pack.metadata().version.as_deref().unwrap_or_default(),
                configured.args()
            );
            values.push((
                pack.metadata().id.to_string(),
                label,
                configured
                    .config_values(&data, &Approved::for_test(configured.pack()))
                    .unwrap()
                    .0,
            ));
        }
    }
    values
}

/// Add the leaf paths of a document (`/a/b/c`) and their values to `out`.
/// An array is a leaf.
fn leaves(prefix: &str, value: &serde_json::Value, out: &mut BTreeMap<String, serde_json::Value>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                leaves(&format!("{prefix}/{k}"), v, out);
            }
        }
        other => {
            out.insert(prefix.to_string(), other.clone());
        }
    }
}

/// Test that each built-in pack has a unique name, a label, a version of 1
/// or higher, and valid arg keys. Config files use these names and keys.
///   1. Check each pack name is new and its label is not empty
///   2. Check its version is a whole number of 1 or higher
///   3. Check each arg key is lowercase kebab case and not a reserved key
#[test]
fn builtin_packs_have_unique_names_versions_and_valid_arg_keys() {
    let mut seen = HashSet::new();
    for pack in crate::packs::init_builtin().unwrap().offered() {
        let metadata = pack.metadata();
        assert!(
            seen.insert(metadata.id.to_string()),
            "duplicate {}",
            metadata.id
        );
        assert!(!metadata.label.is_empty());
        assert!(
            metadata
                .version
                .as_deref()
                .unwrap_or_default()
                .parse::<u64>()
                .is_ok_and(|v| v >= 1),
            "{}@{}",
            metadata.id,
            metadata.version.as_deref().unwrap_or_default()
        );
        for arg in pack.args() {
            let key = &arg.key;
            let mut chars = key.chars();
            assert!(
                chars.next().is_some_and(|c| c.is_ascii_lowercase())
                    && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "{}.{key}",
                metadata.id
            );
            assert!(key != "enabled" && key != "version" && key != "args");
        }
    }
}

/// Test that each built-in pack makes valid config with all arg values.
///   1. Make the config of each pack for each combination of arg values
///   2. Parse each config and check that it passes
#[test]
fn every_builtin_pack_variant_is_valid_config() {
    for (_, label, value) in builtin_values() {
        config_values::parse(value).unwrap_or_else(|e| panic!("pack `{label}` fails: {e}"));
    }
}

/// Test that the configs of two different built-in packs do not overlap, so
/// the merge result does not depend on pack order. Two distro packs can
/// overlap, because only one can be in a config.
///   1. Get the leaf paths of each pack config for all arg values
///   2. For each pair of different packs, check that a path set by both has
///      the same value and is not an array
///   3. Check that no pack sets a path inside a leaf of the other pack
#[test]
fn builtin_pack_documents_merge_same_in_any_order() {
    let distros: Vec<String> = crate::packs::init_builtin()
        .unwrap()
        .offered()
        .iter()
        .filter(|p| p.metadata().kind == crate::packs::PackKind::Distro)
        .map(|p| p.metadata().id.to_string())
        .collect();
    let documents: Vec<(String, String, BTreeMap<String, serde_json::Value>)> = builtin_values()
        .into_iter()
        .map(|(pack, label, value)| {
            let mut paths = BTreeMap::new();
            leaves("", &value, &mut paths);
            (pack, label, paths)
        })
        .collect();
    for (i, (a_pack, a, a_paths)) in documents.iter().enumerate() {
        for (b_pack, b, b_paths) in &documents[i + 1..] {
            if a_pack == b_pack || (distros.contains(a_pack) && distros.contains(b_pack)) {
                continue;
            }
            for (path, a_value) in a_paths {
                // Arrays concatenate in the merge, so their order changes the
                // result.
                if let Some(b_value) = b_paths.get(path) {
                    assert!(
                        !a_value.is_array() && a_value == b_value,
                        "{a} and {b} both set {path}"
                    );
                }
                let inside = format!("{path}/");
                assert!(
                    !b_paths.keys().any(|p| p.starts_with(&inside)),
                    "{b} sets a path inside {a}'s {path}"
                );
            }
            for path in b_paths.keys() {
                let inside = format!("{path}/");
                assert!(
                    !a_paths.keys().any(|p| p.starts_with(&inside)),
                    "{a} sets a path inside {b}'s {path}"
                );
            }
        }
    }
}

/// Test that the docker preset starts dockerd without hardening and allows
/// the registry hosts. Docker needs both to pull images.
///   1. Resolve a config with the docker preset
///   2. Check the dockerd daemon settings
///   3. Check that the registry rule allows each registry host
#[test]
fn docker_preset_runs_unhardened_daemon_and_allows_registries() {
    let config = resolve_project_toml("presets = [\"docker\"]\n")
        .unwrap()
        .values;
    let daemon = &config.daemons["dockerd"];
    assert!(!daemon.harden);
    assert_eq!(daemon.timeout, 10);
    assert!(daemon.command.last().unwrap().ends_with("exec dockerd"));
    let allow = &config.network.rules["docker-registries"].allow;
    for host in [
        "registry-1.docker.io",
        "auth.docker.io",
        "production.cloudfront.docker.com",
        "production.cloudflare.docker.com",
        "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com",
        "ghcr.io",
        "pkg-containers.githubusercontent.com",
    ] {
        assert!(allow.contains(&host.to_string()), "missing {host}");
    }
}

/// Test that the docker pack always starts dockerd without hardening, and
/// that its `allow-pulls` arg controls the registry rule.
///   1. Resolve the docker pack with `allow-pulls = true`
///   2. Check the dockerd daemon settings and the registry rule
///   3. Resolve the docker pack with `allow-pulls = false`
///   4. Check that the daemon is there and the registry rule is not
#[test]
fn docker_pack_allow_pulls_arg_controls_registry_rule() {
    let config = |allow: bool| {
        resolve_project_toml(&format!(
            "[packs]\ndocker = {{ version = 1, args = {{ allow-pulls = {allow} }} }}\n"
        ))
        .unwrap()
        .values
    };
    let with_pulls = config(true);
    let daemon = &with_pulls.daemons["dockerd"];
    assert!(!daemon.harden);
    assert_eq!(daemon.timeout, 10);
    assert!(daemon.command.last().unwrap().ends_with("exec dockerd"));
    let allow = &with_pulls.network.rules["docker-registries"].allow;
    assert!(allow.contains(&"registry-1.docker.io".to_string()));
    assert!(allow.contains(&"ghcr.io".to_string()));

    let without_pulls = config(false);
    assert!(without_pulls.daemons.contains_key("dockerd"));
    assert!(
        !without_pulls
            .network
            .rules
            .contains_key("docker-registries")
    );
}

/// Test that the `acp` arg of the claude and codex packs sets the env
/// variable that tells the ACP adapter where the agent binary is.
///   1. Resolve each pack with `acp = true` and check the binary path
///   2. Resolve each pack with `acp = false` and check that the variable
///      is not set
#[test]
fn acp_arg_points_adapter_at_agent_binary() {
    let env = |pack: &str, acp: bool| {
        resolve_project_toml(&format!(
            "[packs]\n{pack} = {{ version = 1, args = {{ acp = {acp} }} }}\n"
        ))
        .unwrap()
        .values
        .env
    };
    assert_eq!(
        env("claude", true)["CLAUDE_CODE_EXECUTABLE"].value,
        "/usr/local/bin/claude"
    );
    assert!(!env("claude", false).contains_key("CLAUDE_CODE_EXECUTABLE"));
    assert_eq!(
        env("codex", true)["CODEX_PATH"].value,
        "/usr/local/bin/codex"
    );
    assert!(!env("codex", false).contains_key("CODEX_PATH"));
}

/// Test that the claude and codex packs enable their sign-in service and
/// allow their hosts, and that the project can disable the service.
///   1. Resolve the claude pack and check the service, the rule and the
///      passthrough check
///   2. Resolve the codex pack and check the same
///   3. Resolve the claude pack with the service set to false and check that
///      no service is enabled
#[test]
fn agent_packs_enable_their_service_unless_project_turns_it_off() {
    let claude = resolve_project_toml("[packs]\nclaude = { version = 1 }\n").unwrap();
    let net = &claude.values.network;
    assert_eq!(net.services.get("anthropic"), Some(&true));
    assert_eq!(
        net.rules["claude-code"].allow,
        ["claude.ai:443", "downloads.claude.ai:443"]
    );
    crate::network::check_passthrough(net).unwrap();

    let codex = resolve_project_toml("[packs]\ncodex = { version = 1 }\n").unwrap();
    let net = &codex.values.network;
    assert_eq!(net.services.get("openai"), Some(&true));
    assert_eq!(net.rules["codex"].allow, ["api.openai.com:443"]);
    crate::network::check_passthrough(net).unwrap();

    let off = resolve_project_toml(
        "[packs]\nclaude = { version = 1 }\n[network.services]\nanthropic = false\n",
    )
    .unwrap();
    assert!(crate::services::enabled(&off.values.network.services).is_empty());
}

/// Test that the agent packs pass the API tokens of the host as masked
/// secrets and inject them into the API requests. A token that the host
/// does not have is left out, and the start does not stop.
///   1. Resolve each pack with the tokens in the host env
///   2. Check that the guest sees surrogates and that each API host gets
///      the real values
///   3. Resolve each pack without tokens and check that the start passes
///      with no token in the guest and no injection
#[test]
fn agent_packs_inject_host_tokens_that_exist() {
    let cases = [
        (
            "claude",
            vec!["api.anthropic.com"],
            vec![
                ("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-real-oauth-token"),
                ("ANTHROPIC_API_KEY", "sk-ant-api03-real-api-key"),
            ],
        ),
        (
            "codex",
            vec!["api.openai.com"],
            vec![("OPENAI_API_KEY", "sk-proj-real-api-key")],
        ),
        (
            "copilot",
            vec!["*.githubcopilot.com", "api.github.com", "github.com"],
            vec![("COPILOT_GITHUB_TOKEN", "github_pat_real-token")],
        ),
    ];
    for (pack, api_hosts, tokens) in cases {
        let resolve = |host_env: &[(&str, &str)]| {
            let values = resolve_project_toml(&format!("[packs]\n{pack} = {{ version = 1 }}\n"))
                .unwrap()
                .values;
            let env = resolve_env(&values, &host_env_vault(host_env)).unwrap();
            let inject = RuleSet::new(&values.network, &env).unwrap().inject;
            (env, inject)
        };

        let (env, inject) = resolve(&tokens);
        let mut hosts: Vec<String> = inject.iter().map(|t| t.host.to_string()).collect();
        hosts.sort_unstable();
        assert_eq!(hosts, api_hosts, "{pack}");
        let mut expected = tokens.clone();
        expected.sort_unstable();
        for target in &inject {
            assert_eq!(target.port, Some(443), "{pack}");
            let current: Vec<_> = target.secrets.iter().map(SecretSlot::current).collect();
            let mut injected: Vec<(&str, &str)> = current
                .iter()
                .map(|s| (s.name.as_str(), s.real.as_str()))
                .collect();
            injected.sort_unstable();
            assert_eq!(injected, expected, "{pack}");
        }
        for (name, real) in &tokens {
            let surrogate = env.guest_value(name).unwrap();
            assert_eq!(surrogate, env.masked(name).unwrap().surrogate);
            assert_ne!(surrogate, *real);
        }

        let (env, inject) = resolve(&[]);
        assert!(inject.is_empty(), "{pack}");
        for (name, _) in &tokens {
            assert_eq!(env.guest_value(name), None);
        }
    }
}

/// Test that the copilot pack keeps the GitHub token prefix in the
/// surrogate, because the Copilot CLI asks for a login when the prefix
/// does not show a supported token type.
///   1. Resolve the pack with a fine-grained PAT and an OAuth token
///   2. Check that each surrogate keeps the prefix and hides the rest
#[test]
fn copilot_pack_surrogate_keeps_github_token_prefix() {
    let values = resolve_project_toml("[packs]\ncopilot = { version = 1 }\n")
        .unwrap()
        .values;
    for (prefix, real) in [
        ("github_pat_", "github_pat_11ABCDEFG0123456789_secret"),
        ("gho_", "gho_0123456789abcdefghij"),
    ] {
        let env = resolve_env(&values, &host_env_vault(&[("COPILOT_GITHUB_TOKEN", real)])).unwrap();
        let surrogate = env.guest_value("COPILOT_GITHUB_TOKEN").unwrap();
        assert!(surrogate.starts_with(prefix), "{surrogate}");
        assert_eq!(surrogate.len(), real.len());
        assert_ne!(surrogate, real);
    }
}

/// Test that the git pack gives the guest the commit identity of the host.
/// The host env wins over the git config, and a role key wins over the
/// `user` key, as in git. An empty env var counts as not set. Names with
/// `$` and `\` stay as they are.
///   1. Load the git pack with fakes for the host env and `git config`
///   2. Resolve the pack and its env
///   3. Check each identity var, and that a var without a value is not set
#[test]
fn git_pack_sets_host_commit_identity() {
    // The fakes replace the host reads of the script. The host of the test
    // has its own git config, thus the real reads would give other values.
    let fakes = r#"
        local fake_env = { GIT_COMMITTER_NAME = "Env Committer", GIT_AUTHOR_EMAIL = "" }
        local fake_config = {
            ["user.name"] = "User Name",
            ["author.name"] = "Jo $HOME \\o/",
            ["author.email"] = "author@example.com",
        }
        os.getenv = function(name) return fake_env[name] end
        io.popen = function(cmd)
            local key = cmd:match("%-%-get (%S+)")
            return {
                read = function() return fake_config[key] end,
                close = function() end,
            }
        end
    "#;
    let source = format!(
        "{fakes}\n{}",
        include_str!("../../../../../packs/git@1/config.lua")
    );
    let packs = crate::test_cfg::packs::load_packs(vec![
        (
            "git@1/pack.toml",
            "label = \"git\"\ndescription = \"Git\"\nkind = \"tool\"\n".to_string(),
        ),
        ("git@1/config.lua", source),
    ]);
    let values = crate::test_cfg::packs::resolve_with(&packs, "[packs]\ngit = { version = 1 }\n")
        .unwrap()
        .values;
    let env = resolve_env(&values, &host_env_vault(&[("HOME", "/home/host")])).unwrap();
    assert_eq!(env.guest_value("GIT_AUTHOR_NAME"), Some("Jo $HOME \\o/"));
    assert_eq!(
        env.guest_value("GIT_AUTHOR_EMAIL"),
        Some("author@example.com")
    );
    assert_eq!(env.guest_value("GIT_COMMITTER_NAME"), Some("Env Committer"));
    assert_eq!(env.guest_value("GIT_COMMITTER_EMAIL"), None);
}

/// Test that the private network pack denies the private addresses, also in
/// other address forms and behind names, and lets the `except` addresses
/// through. In `allow` mode, the same addresses get the opposite.
///   1. Build the network of the pack in `deny` mode with two exceptions
///   2. Check addresses in and out of the exceptions, and the addresses
///      that a name can connect to
///   3. Build it in `allow` mode under deny-by-default and check addresses
///   4. Check that an exception that is not an address stops the config
#[test]
fn private_network_pack_denies_private_addresses_except_listed() {
    let network = |policy: &str, mode: &str| {
        network_from_toml(&format!(
            "[network]\npolicy = \"{policy}\"\n[packs]\nprivate-network = {{ version = 1, \
             args = {{ mode = \"{mode}\", except = \"192.168.1.10, 10.8.0.0/16\" }} }}\n"
        ))
        .unwrap()
        .network
    };
    let deny = network("allow-by-default", "deny");
    for (host, allowed) in [
        ("192.168.1.1", false),
        ("[::ffff:a9fe:a9fe]", false),
        ("127.0.0.1", false),
        ("fd00::1", false),
        ("192.168.1.10", true),
        ("10.8.3.4", true),
        ("8.8.8.8", true),
    ] {
        assert_eq!(deny.resolve_target(host, 80).allowed, allowed, "{host}");
    }
    let name = deny.resolve_target("git.example.com", 443);
    for (ip, allowed) in [
        ("10.8.0.5", true),
        ("10.9.0.1", false),
        ("169.254.169.254", false),
        ("8.8.8.8", true),
    ] {
        assert_eq!(name.allows_address(ip.parse().unwrap()), allowed, "{ip}");
    }

    let allow = network("deny-by-default", "allow");
    for (host, allowed) in [
        ("192.168.1.1", true),
        ("192.168.1.10", false),
        ("10.8.3.4", false),
        ("8.8.8.8", false),
    ] {
        assert_eq!(allow.resolve_target(host, 80).allowed, allowed, "{host}");
    }

    let err = project_toml_error(
        "[packs]\nprivate-network = { version = 1, args = { except = \"nas.lan\" } }\n",
    );
    assert!(
        err.contains("pack private-network: `nas.lan` is not an IP address or an IP range"),
        "{err}"
    );
}

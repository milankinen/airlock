//! Tests for the config sections (`vm`, `clipboard`, `daemons`, `mcp`,
//! `network`):
//! defaults, parsed values and the config errors for bad values.

use smart_config::ByteSize;

use crate::config::config_values::{PullPolicy, Resolution, RestartPolicy, RuleEnabled, Signal};
use crate::test_cfg::{ConfigDirs, project_toml_error, resolve_project_toml};

/// Test that the defaults give no clipboard access, no KVM, no services, no
/// daemons and no MCP servers. A sandbox gets these only when the config
/// asks for them.
///   1. Resolve an empty config and a config with an empty `[clipboard]`
///   2. Check that each access is off and the copy limit is 1 MiB
#[test]
fn config_without_sections_grants_no_clipboard_kvm_services_daemons_or_mcp() {
    for toml in ["", "[clipboard]\n"] {
        let config = resolve_project_toml(toml).unwrap().values;
        assert!(!config.clipboard.copy, "{toml}");
        assert!(!config.clipboard.paste, "{toml}");
        assert_eq!(config.clipboard.copy_limit, ByteSize(1024 * 1024));
        assert!(!config.vm.kvm);
        assert!(config.network.services.is_empty());
        assert!(config.daemons.is_empty());
        assert!(config.mcp.is_empty());
    }
}

/// Test that the values in each config section resolve correctly.
///   1. Resolve a project file that sets the VM, image, clipboard, daemon and
///      network sections
///   2. Check the VM, image and clipboard values
///   3. Check the default and the explicit daemon values
///   4. Check the rules, ports and sockets
#[test]
fn project_file_sections_resolve_to_their_values() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let config = resolve_project_toml(&format!(
        r#"
        [vm]
        kvm = true

        [vm.image]
        name = "alpine:3.20@{digest}"
        resolution = "podman"
        pull_policy = "if-changed"

        [clipboard]
        copy = true
        copy_limit = "2 MB"

        [daemons.tick]
        command = ["sh", "-c", "echo tick"]

        [daemons.docker]
        enabled = false
        command = ["dockerd"]
        cwd = "/var/lib/docker"
        signal = "SIGINT"
        timeout = 30
        restart = "on-failure"
        max_restarts = 0
        harden = false

        [daemons.docker.env]
        DOCKER_HOST = "unix:///var/run/docker.sock"
        FROM_HOST = "${{HOST_VAR}}"

        [network.rules.api]
        allow = ["api.example.com", "api.example.com:443", "api.example.com:*", "*:80", "*"]
        deny = ["internal.example.com:*", "[::1]:8080"]

        [network.middleware.mw]
        target = ["api.example.com:*"]
        script = ""

        [network.ports.app]
        host = [8080, "9000:8081"]

        [network.sockets.docker]
        host = "~/.docker/run/docker.sock:/var/run/docker.sock"

        [network.sockets.same]
        host = "/run/agent.sock"
        "#
    ))
    .unwrap()
    .values;

    assert!(config.vm.kvm);
    let image = &config.vm.image;
    assert!(matches!(image.resolution, Resolution::Podman));
    assert_eq!(image.pull_policy, PullPolicy::IfChanged);
    assert_eq!(image.pinned_digest(), Some(digest.as_str()));

    assert!(config.clipboard.copy);
    assert!(!config.clipboard.paste);
    assert_eq!(config.clipboard.copy_limit, ByteSize(2 * 1024 * 1024));

    let tick = &config.daemons["tick"];
    assert!(tick.enabled);
    assert_eq!(tick.cwd, "/");
    assert_eq!(tick.signal, Signal::Term);
    assert_eq!(tick.timeout, 10);
    assert_eq!(tick.restart, RestartPolicy::Always);
    assert_eq!(tick.max_restarts, 10);
    assert!(tick.harden);
    assert!(tick.env.is_empty());
    let docker = &config.daemons["docker"];
    assert!(!docker.enabled);
    assert_eq!(docker.command, ["dockerd"]);
    assert_eq!(docker.cwd, "/var/lib/docker");
    assert_eq!(docker.signal, Signal::Int);
    assert_eq!(docker.timeout, 30);
    assert_eq!(docker.restart, RestartPolicy::OnFailure);
    assert_eq!(docker.max_restarts, 0);
    assert!(!docker.harden);
    assert_eq!(docker.env["DOCKER_HOST"], "unix:///var/run/docker.sock");
    assert_eq!(docker.env["FROM_HOST"], "${HOST_VAR}");

    assert_eq!(config.network.rules["api"].allow.len(), 5);
    let ports: Vec<_> = config.network.ports["app"]
        .host
        .iter()
        .map(|p| (p.host, p.guest))
        .collect();
    assert_eq!(ports, [(8080, 8080), (9000, 8081)]);
    let socket = &config.network.sockets["docker"].host;
    assert_eq!(socket.source, "~/.docker/run/docker.sock");
    assert_eq!(socket.target, "/var/run/docker.sock");
    // A socket without a target uses the same path in the guest.
    let same = &config.network.sockets["same"].host;
    assert_eq!(
        (same.source.as_str(), same.target.as_str()),
        ("/run/agent.sock", "/run/agent.sock")
    );
}

/// Test that each form of image reference resolves the pull policy and the
/// resolution.
///   1. Resolve a plain image string and check the defaults
///   2. Resolve an image table with a kebab-case pull policy
///   3. Resolve an image table with a registry resolution
#[test]
fn image_reference_forms_resolve_pull_policy_and_resolution() {
    let image = |toml: &str| resolve_project_toml(toml).unwrap().values.vm.image;

    let plain = image("[vm]\nimage = \"alpine:latest\"\n");
    assert_eq!(plain.name, "alpine:latest");
    assert_eq!(plain.pull_policy, PullPolicy::IfNotPresent);
    assert!(matches!(plain.resolution, Resolution::Auto));
    assert_eq!(plain.pinned_digest(), None);

    let kebab = image("[vm.image]\nname = \"alpine:latest\"\npull-policy = \"if-changed\"\n");
    assert_eq!(kebab.pull_policy, PullPolicy::IfChanged);

    let registry = image("[vm.image]\nname = \"alpine:latest\"\nresolution = \"registry\"\n");
    assert_eq!(registry.pull_policy, PullPolicy::IfNotPresent);
    assert!(matches!(registry.resolution, Resolution::Registry));
}

/// Test that a bad value in a section is a config error that names the bad
/// key or value.
///   1. Resolve configs that each have one bad value
///   2. Check that each error is a config error and names the path
#[test]
fn invalid_section_values_are_config_errors_naming_their_path() {
    for (toml, path) in [
        (
            "[clipboard]\ncopy_limit = \"banana\"\n",
            "clipboard.copy_limit",
        ),
        ("[clipboard]\ncopy = \"yes\"\n", "clipboard.copy"),
        (
            "[daemons.x]\ncommand = [\"true\"]\nsignal = \"SIGBOGUS\"\n",
            "unknown signal 'SIGBOGUS'",
        ),
        (
            "[daemons.x]\ncommand = [\"true\"]\nrestart = \"sometimes\"\n",
            "restart",
        ),
        (
            "[vm.image]\nname = \"alpine:latest\"\npull-policy = \"always\"\n",
            "vm.image",
        ),
        (
            "[network.services]\nanthropic = \"yes\"\n",
            "network.services",
        ),
        ("[network.rules.r]\nenabled = \"maybe\"\n", "network.rules"),
    ] {
        let err = project_toml_error(toml);
        assert!(err.contains("invalid configuration"), "{toml}: {err}");
        assert!(err.contains(path), "{toml}: {err}");
    }
}

/// Test that all bad network targets and unknown services show in one error,
/// in file order. The user can then correct all of them at one time.
///   1. Resolve a config with an unknown service and bad targets in a rule,
///      a disabled rule and a middleware
///   2. Check each error line and the line count
#[test]
fn malformed_network_targets_and_unknown_services_are_reported_together() {
    let err = project_toml_error(
        r#"
        [network.services]
        anthropic = true
        gemini = true

        [network.rules.api]
        allow = ["*:8O80", "b.example.com:y"]
        deny = ["internal.example.com:https"]

        [network.rules.off]
        enabled = false
        allow = ["*:8O80"]

        [network.middleware.mw]
        target = ["api.example.com:443 "]
        script = ""
        "#,
    );
    // The disabled rule `off` is not checked, so it adds no line.
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines[0], "invalid configuration");
    assert_eq!(
        lines[1],
        "* `network.services.gemini` unknown service (known: anthropic, openai)"
    );
    assert!(
        lines[2].starts_with("* `network.rules.api.allow` "),
        "{err}"
    );
    assert!(lines[2].contains("`*:8O80`"), "{err}");
    assert!(lines[2].contains("port `8O80`"), "{err}");
    assert!(
        lines[3].starts_with("* `network.rules.api.allow` "),
        "{err}"
    );
    assert!(lines[3].contains("`b.example.com:y`"), "{err}");
    assert!(lines[4].starts_with("* `network.rules.api.deny` "), "{err}");
    assert!(lines[4].contains("`internal.example.com:https`"), "{err}");
    assert!(
        lines[5].starts_with("* `network.middleware.mw.target` "),
        "{err}"
    );
    assert!(lines[5].contains("`api.example.com:443 `"), "{err}");
    assert_eq!(lines.len(), 6, "{err}");
}

/// Test that a passthrough rule for the host of an enabled service is an
/// error. The service must see the traffic, so it cannot pass through.
///   1. Resolve a passthrough rule for the anthropic hosts with the service on
///   2. Check that the passthrough check fails and names the conflict
///   3. Check that it passes with the service off
#[test]
fn passthrough_rule_on_enabled_service_host_is_error() {
    let network = |on: bool| {
        resolve_project_toml(&format!(
            "[network.services]\nanthropic = {on}\n\
             [network.rules.raw]\nallow = [\"*.anthropic.com\"]\npassthrough = true\n"
        ))
        .unwrap()
        .values
        .network
    };
    let err = format!(
        "{:#}",
        crate::network::check_passthrough(&network(true)).unwrap_err()
    );
    assert!(
        err.contains(
            "rule `raw` allow=`*.anthropic.com` (passthrough) conflicts with service \
             `anthropic` host `api.anthropic.com:443`"
        ),
        "{err}"
    );
    crate::network::check_passthrough(&network(false)).unwrap();
}

/// Test that `[mcp.<name>]` entries get their defaults, and that `args`
/// from a user file and a project file concatenate, as other lists do.
///   1. Write a user file and a project file that both set `[mcp.mise]`,
///      and a project file entry with only `command`
///   2. Check the defaults of the short entry
///   3. Check the concatenated `args`, the merged `env`, `enabled` and the
///      session limits
#[test]
fn mcp_servers_get_defaults_and_layered_args_concatenate() {
    let dirs = ConfigDirs::new();
    dirs.user_file(
        ".airlock.toml",
        "[mcp.mise]\ncommand = \"mise\"\nargs = [\"--quiet\"]\nenv.A = \"user\"\n",
    )
    .project_file(
        "airlock.toml",
        r#"
        [mcp.mise]
        enabled = false
        args = ["mcp"]
        env.B = "${HOST_VAR:}"
        timeout = 0
        max_sessions = 1

        [mcp.short_name-1]
        command = "tool"
        "#,
    );
    let config = dirs.values();

    let short = &config.mcp["short_name-1"];
    assert!(short.enabled);
    assert_eq!(short.command.as_deref(), Some("tool"));
    assert!(short.args.is_empty());
    assert_eq!(short.timeout, 600);
    assert_eq!(short.max_sessions, 50);
    assert!(short.env.is_empty());

    let mise = &config.mcp["mise"];
    assert!(!mise.enabled);
    assert_eq!(mise.command.as_deref(), Some("mise"));
    assert_eq!(mise.args, ["--quiet", "mcp"]);
    assert_eq!(mise.env["A"], "user");
    assert_eq!(mise.env["B"], "${HOST_VAR:}");
    assert_eq!(mise.timeout, 0);
    assert_eq!(mise.max_sessions, 1);
}

/// Test that bad `[mcp]` entries are config errors. The name is one path
/// segment of the guest URL, thus only safe characters are allowed. A
/// server without sessions has no use.
///   1. Resolve a config with a bad name, an empty command and a zero
///      session limit, and check that one error shows all problems
///   2. Resolve a config with no program, with both `command` and
///      `script`, and with an empty script, and check the errors
#[test]
fn invalid_mcp_name_command_and_session_limit_are_config_errors() {
    let err = project_toml_error(
        r#"
        [mcp."bad/name"]
        command = "tool"

        [mcp.empty]
        command = " "
        max_sessions = 0
        "#,
    );
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(
        lines,
        [
            "invalid configuration",
            "* `mcp.bad/name` name must contain only letters, digits, `_` and `-`",
            "* `mcp.empty.command` must not be empty",
            "* `mcp.empty.max_sessions` must be 1 or more",
        ],
        "{err}"
    );

    let err = project_toml_error(
        "[mcp.none]\nargs = [\"a\"]\n\
         [mcp.both]\ncommand = \"tool\"\nscript = \"./tool.py\"\n\
         [mcp.blank]\nscript = \"\"\n",
    );
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(
        lines,
        [
            "invalid configuration",
            "* `mcp.blank.script` must not be empty",
            "* `mcp.both` must have one of `command` and `script`",
            "* `mcp.none` must have one of `command` and `script`",
        ],
        "{err}"
    );
}

/// Test that a network rule can be on demand, with a description, and that
/// the value stays the same when the config is written out again. An
/// on-demand rule with a bad pattern is an error, because an approved
/// command can use it.
///   1. Resolve rules with `enabled` true, false and "on-demand"
///   2. Check the states and the description
///   3. Write the config as TOML and check the on-demand line
///   4. Resolve an on-demand rule with a bad pattern and check the error
#[test]
fn on_demand_rule_with_description_resolves_and_serializes() {
    let config = resolve_project_toml(
        r#"
        [network.rules.on]
        allow = ["a.example.com"]

        [network.rules.off]
        enabled = false

        [network.rules.npm]
        enabled = "on-demand"
        description = "npm packages"
        allow = ["registry.npmjs.org"]
        "#,
    )
    .unwrap()
    .values;
    let rules = &config.network.rules;
    assert_eq!(rules["on"].enabled, RuleEnabled::On);
    assert_eq!(rules["off"].enabled, RuleEnabled::Off);
    assert_eq!(rules["npm"].enabled, RuleEnabled::OnDemand);
    assert_eq!(rules["npm"].description, "npm packages");
    let text = toml::to_string(&config.network.rules).unwrap();
    assert!(text.contains("enabled = \"on-demand\""), "{text}");

    let err =
        project_toml_error("[network.rules.npm]\nenabled = \"on-demand\"\nallow = [\"*:8O80\"]\n");
    assert!(err.contains("network.rules.npm.allow"), "{err}");
}

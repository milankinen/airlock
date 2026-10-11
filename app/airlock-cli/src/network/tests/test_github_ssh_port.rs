//! The SSH port of the GitHub host: the normal rules decide about it while
//! the service runs, and it stays denied when the service cannot run.

use std::rc::Rc;
use std::sync::Arc;

use crate::network::interceptor::Interceptor;
use crate::network::target::NetworkTarget;
use crate::services::ServiceId;
use crate::services::github::{Endpoints, Github};
use crate::test_cfg::network::{TestNetworkConfig, build_network};
use crate::test_cfg::{test_store, tls_trusting};

/// The SSH target of the GitHub host.
fn ssh() -> NetworkTarget {
    NetworkTarget {
        host: "github.com".into(),
        port: Some(22),
    }
}

/// Test that the SSH port of the GitHub host goes to the normal rules, but
/// that the service still denies the other ports of its hosts. Git over SSH
/// needs a passthrough rule, and another port must not reach the real
/// service around the swap.
///   1. Allow all hosts and check that github.com:22 is allowed, but
///      github.com:80 and api.github.com:22 are denied
///   2. With no allow rule, check that github.com:22 is denied
///   3. Add a passthrough rule for github.com:22 and check the passthrough
///   4. Check that the config check accepts this rule with the service on
#[test]
fn github_ssh_port_goes_to_rules_and_other_ports_stay_denied() {
    let (_home, store) = test_store();
    let service: Rc<dyn Interceptor> = Rc::new(Github::new(
        Endpoints::production(),
        store,
        Arc::new(tls_trusting("")),
    ));
    let cfg = |allowed: &[&str]| TestNetworkConfig {
        allowed_hosts: allowed.iter().map(ToString::to_string).collect(),
        interceptors: vec![service.clone()],
        ..Default::default()
    };
    let (_log, _ca, network) = build_network(cfg(&["*"]));
    let t = network.resolve_target("github.com", 22);
    assert!(t.allowed && t.interceptor.is_none());
    assert!(!network.resolve_target("github.com", 80).allowed);
    assert!(!network.resolve_target("api.github.com", 22).allowed);
    assert!(
        network
            .resolve_target("github.com", 443)
            .interceptor
            .is_some()
    );

    let (_log, _ca, mut network) = build_network(cfg(&[]));
    assert!(!network.resolve_target("github.com", 22).allowed);
    network.allow_targets = vec![ssh()];
    network.passthrough_targets = vec![ssh()];
    let t = network.resolve_target("GitHub.com.", 22);
    assert!(t.allowed && t.is_passthrough());

    let config = crate::test_cfg::resolve_project_toml(
        "[network.services]\ngithub = true\n\
         [network.rules.ssh]\nallow = [\"github.com:22\"]\npassthrough = true\n",
    )
    .unwrap();
    crate::network::check_passthrough(&config.values.network).unwrap();
}

/// Test that the SSH port stays denied when the service cannot run. Then
/// the network denies all ports of the service hosts, so that the agents
/// never use GitHub without airlock.
///   1. Mark the GitHub hosts as unavailable
///   2. Allow and pass through github.com:22
///   3. Check that github.com:22 is denied
#[test]
fn github_ssh_port_is_denied_when_service_cannot_run() {
    let cfg = TestNetworkConfig {
        allowed_hosts: vec![],
        unavailable_targets: ServiceId::Github.targets(),
        ..Default::default()
    };
    let (_log, _ca, mut network) = build_network(cfg);
    network.allow_targets = vec![ssh()];
    network.passthrough_targets = vec![ssh()];
    assert!(!network.resolve_target("github.com", 22).allowed);
}

//! Tests for the HTTP proxy of the test backend.

use axum::Router;
use axum::routing::get;

use crate::test_cfg::block_on_local;
use crate::test_cfg::test_vm::{TestVm, TestVmProject, output};

/// Run `curl` in the sandbox through the proxy of the process env.
/// Args:
///  - `vm`: Booted sandbox
///  - `args`: More `curl` arguments, the URL last
///
/// Returns:
///   The stdout of `curl`.
async fn curl(vm: &TestVm, args: &str) -> String {
    // An empty `--noproxy` makes curl use the proxy also for 127.0.0.1.
    let script = format!("curl --noproxy '' -s -x \"$HTTP_PROXY\" {args}");
    let (process, _stdin) = vm.spawn(&["sh", "-c", &script], None).await;
    output(&process).await.stdout
}

/// Test that a sandbox program that uses the proxy env gets the network
/// rules of the project for plain HTTP. Without the proxy, the processes
/// of the test backend have no policed network.
///   1. Start a local upstream and allow only it in the project rules
///   2. Get a page from the upstream and check the body
///   3. Get a page from a host that no rule allows and check HTTP 403
///   4. Open a tunnel to the upstream and check HTTP 501
#[test]
fn http_proxy_applies_network_rules_and_refuses_tunnels() {
    if std::process::Command::new("curl")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skip: no curl on PATH");
        return;
    }
    // The project must be made out of a runtime. Thus bind the upstream
    // first, and serve it in the runtime.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let project = TestVmProject::new(&format!(
        r#"
        [network]
        policy = "deny-by-default"

        [network.rules.upstream]
        allow = ["127.0.0.1:{port}"]
        "#
    ));
    block_on_local(async {
        let app = Router::new().route("/hello", get(|| async { "hello from upstream" }));
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let vm = project.boot().await;

        let url = format!("http://127.0.0.1:{port}/hello");
        assert_eq!(curl(&vm, &url).await, "hello from upstream");

        let code = curl(&vm, "-o /dev/null -w '%{http_code}' http://denied.test/").await;
        assert_eq!(code, "403");

        let code = curl(
            &vm,
            &format!("-p -o /dev/null -w '%{{http_connect}}' {url}"),
        )
        .await;
        assert_eq!(code, "501");

        vm.shutdown().await;
    });
}

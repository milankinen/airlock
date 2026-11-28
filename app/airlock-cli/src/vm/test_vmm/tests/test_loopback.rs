//! Tests for the loopback forwards of the test backend.

use std::cell::RefCell;
use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::sandbox::process::forward::host_connector;
use crate::test_cfg::test_vm::TestVmProject;
use crate::test_cfg::{block_on_local, free_port, serve_echo};

/// Send `data` to `127.0.0.1:port` and read the same number of bytes back.
async fn roundtrip(port: u16, data: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(data).await.unwrap();
    let mut buf = vec![0u8; data.len()];
    stream.read_exact(&mut buf).await.unwrap();
    buf
}

/// Test that a published sandbox port and a sandbox listener of the test
/// backend reach a host loopback server. The guest loopback of the test
/// backend is the host loopback, and the forward flows of the host must
/// work on it.
///   1. Start an echo server on a host port
///   2. Boot a sandbox that publishes the echo port on another host port
///   3. Send data to the published port and check the echo
///   4. Listen on a sandbox port with a connector to the echo port
///   5. Send data to the sandbox port and check the echo
#[test]
fn published_port_and_sandbox_listener_reach_host_loopback_server() {
    let echo_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    echo_listener.set_nonblocking(true).unwrap();
    let echo = echo_listener.local_addr().unwrap().port();
    let published = free_port();
    let listened = free_port();
    let project = TestVmProject::new(&format!(
        "[network.ports.web]\nguest = [\"{published}:{echo}\"]\n"
    ));
    block_on_local(async {
        serve_echo(tokio::net::TcpListener::from_std(echo_listener).unwrap());
        let vm = project.boot().await;

        assert_eq!(roundtrip(published, b"published").await, b"published");

        let connections = Rc::new(RefCell::new(JoinSet::new()));
        let connector = host_connector(echo, connections);
        let _handle = vm
            .vm
            .supervisor()
            .bind_host_port(listened, connector)
            .await
            .unwrap();
        assert_eq!(roundtrip(listened, b"listened").await, b"listened");

        vm.shutdown().await;
    });
}

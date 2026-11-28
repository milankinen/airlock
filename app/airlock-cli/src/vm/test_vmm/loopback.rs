//! Guest loopback calls of the fake guest.
//!
//! The guest loopback is the host loopback: a connection to a guest port
//! goes to the same host port, and a guest listener listens on the host.
//! The fake guest of the test backend and the fake guests of the tests use
//! these calls.

use std::cell::RefCell;
use std::rc::Rc;

use airlock_common::supervisor_capnp::{listen_handle, local_connector, supervisor};
use bytes::Bytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::network::io::{ChannelSink, RelayError, RpcTransport, rpc_pipe};
use crate::network::reverse_forward::relay_stream;

/// Serve `Supervisor.connectToGuestPort`: connect to the host loopback
/// port and relay the bytes.
pub(crate) async fn connect_to_guest_port(
    params: supervisor::ConnectToGuestPortParams,
    mut results: supervisor::ConnectToGuestPortResults,
) -> Result<(), capnp::Error> {
    let params = params.get()?;
    let stream = TcpStream::connect(("127.0.0.1", params.get_port()))
        .await
        .map_err(|e| capnp::Error::failed(e.to_string()))?;
    let (host, sink) = rpc_pipe(params.get_client()?);
    tokio::task::spawn_local(relay_stream(stream, host));
    results.get().set_server(sink);
    Ok(())
}

/// Serve `Supervisor.bindHostPort`: listen on the host loopback port and
/// send each accepted connection to the host connector.
pub(crate) async fn bind_host_port(
    params: supervisor::BindHostPortParams,
    mut results: supervisor::BindHostPortResults,
) -> Result<(), capnp::Error> {
    let params = params.get()?;
    let port = params.get_port();
    let connector = params.get_connector()?;
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| capnp::Error::failed(format!("bind 127.0.0.1:{port}: {e}")))?;
    let task = tokio::task::spawn_local(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::task::spawn_local(guest_connection(stream, connector.clone()));
        }
    });
    results
        .get()
        .set_handle(capnp_rpc::new_client(GuestListener(task.abort_handle())));
    Ok(())
}

/// Send one accepted guest connection to the host connector. A refused
/// connect closes the stream.
async fn guest_connection(stream: TcpStream, connector: local_connector::Client) {
    let (tx, rx) = mpsc::channel::<Bytes>(1);
    let error: RelayError = Rc::new(RefCell::new(None));
    let mut req = connector.connect_request();
    req.get()
        .set_client(capnp_rpc::new_client(ChannelSink::new(tx, error)));
    let Ok(response) = req.send().promise.await else {
        return;
    };
    let Ok(sink) = response
        .get()
        .and_then(local_connector::connect_results::Reader::get_server)
    else {
        return;
    };
    relay_stream(stream, RpcTransport::new(Bytes::new(), rx, sink)).await;
}

/// Lifetime token of a guest listener. Its drop stops the listener.
struct GuestListener(AbortHandle);

impl listen_handle::Server for GuestListener {}

impl Drop for GuestListener {
    fn drop(&mut self) {
        self.0.abort();
    }
}

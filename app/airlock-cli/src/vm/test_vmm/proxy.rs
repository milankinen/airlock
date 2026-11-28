//! HTTP proxy of the fake guest.
//!
//! The host processes of the test backend have no guest network. This
//! proxy gives them the network of the host with its rules: a program that
//! uses the proxy env sends its plain HTTP requests here, and the proxy
//! sends each request through the host network. The host network applies
//! the rules and the middleware as for a real guest.
//!
//! Limits: one request per client connection, plain HTTP only. Tunnels
//! (HTTPS) are refused. Programs that do not use the proxy env go out
//! directly, with no rules.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use airlock_common::network_capnp::{connect_result, network_proxy};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

use crate::network::io::{ChannelSink, RelayError, RpcTransport};
use crate::network::reverse_forward::relay_stream;

/// Size limit of a request head.
const MAX_HEAD: usize = 64 * 1024;

/// Time limit for a client to send the request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);

/// Headers that the proxy does not send to the host network. The proxy
/// sets its own `Connection` header.
const DROPPED_HEADERS: [&str; 3] = ["connection", "proxy-connection", "proxy-authorization"];

/// A running HTTP proxy on the host loopback. Its drop stops the proxy.
pub(super) struct Proxy {
    port: u16,
    task: AbortHandle,
}

impl Proxy {
    /// Start the proxy on a free port of `127.0.0.1`.
    /// Args:
    ///  - `network`: Host network that gets the requests
    ///
    /// Returns:
    ///   The running proxy, or error if the bind fails.
    pub(super) async fn start(network: network_proxy::Client) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let task = tokio::task::spawn_local(async move {
            // The abort of this task drops the set, and that aborts the
            // client tasks too.
            let mut clients = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                while clients.try_join_next().is_some() {}
                clients.spawn_local(serve_client(stream, network.clone()));
            }
        });
        Ok(Self {
            port,
            task: task.abort_handle(),
        })
    }

    /// The port of the proxy on `127.0.0.1`.
    pub(super) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serve one client connection: read the request head, send the request
/// through the host network and relay the bytes.
async fn serve_client(mut stream: TcpStream, network: network_proxy::Client) {
    let head = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream)).await;
    let Ok(Some((head, rest))) = head else {
        // The client closed, was too slow or sent a head that is too large.
        reply(&mut stream, "400 Bad Request").await;
        return;
    };
    let request = match parse_head(&head) {
        Ok(request) => request,
        Err(status) => {
            reply(&mut stream, status).await;
            return;
        }
    };
    let Some(remote) = connect(&network, &request.host, request.port).await else {
        reply(&mut stream, "403 Forbidden").await;
        return;
    };
    let mut remote = match remote {
        Ok(remote) => remote,
        Err(e) => {
            tracing::debug!("test vm proxy: connect {}: {e}", request.host);
            reply(&mut stream, "502 Bad Gateway").await;
            return;
        }
    };
    let mut out = request.head.into_bytes();
    out.extend_from_slice(&rest);
    if remote.write_all(&out).await.is_err() {
        return;
    }
    relay_stream(stream, remote).await;
}

/// Read the request head from `stream`.
/// Returns:
///   The head with its final empty line, and the bytes after the head.
///   `None` if the stream ends before the end of the head, or if the head
///   is larger than the limit.
async fn read_head(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        // Start the search 3 bytes back, because the end mark can span two
        // reads.
        let from = buf.len().saturating_sub(3);
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = from + i + 4;
            if end > MAX_HEAD {
                return None;
            }
            let rest = buf.split_off(end);
            return Some((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
    }
}

/// A request that the proxy can send.
#[derive(Debug, PartialEq)]
struct Request {
    /// Target host, an IPv6 address without brackets.
    host: String,
    /// Target port.
    port: u16,
    /// Head to send to the host network, with its final empty line.
    head: String,
}

/// Parse the request head `head` and make the head to send.
/// Returns:
///   The request, or the HTTP status to reply with.
fn parse_head(head: &[u8]) -> Result<Request, &'static str> {
    const BAD: &str = "400 Bad Request";
    let text = std::str::from_utf8(head).map_err(|_| BAD)?;
    let mut lines = text.strip_suffix("\r\n\r\n").ok_or(BAD)?.split("\r\n");
    let request_line = lines.next().ok_or(BAD)?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BAD);
    };
    if method == "CONNECT" {
        return Err("501 Not Implemented");
    }
    if method.is_empty() || !version.starts_with("HTTP/1.") {
        return Err(BAD);
    }
    let (host, port) = parse_target(target).ok_or(BAD)?;

    let mut out = format!("{request_line}\r\n");
    for line in lines {
        let (name, _) = line.split_once(':').ok_or(BAD)?;
        if name.is_empty() || name.contains([' ', '\t']) {
            return Err(BAD);
        }
        if !DROPPED_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok(Request {
        host,
        port,
        head: out,
    })
}

/// Read the host and the port of an absolute-form target
/// `http://host[:port]/...`.
/// Returns:
///   The host and the port (80 if not given), or `None` if the target is
///   not a valid absolute-form `http` target.
fn parse_target(target: &str) -> Option<(String, u16)> {
    let scheme = target.get(..7)?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target[7..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    // The proxy does not send user info. Refuse it, so that it does not
    // hide the real host.
    if authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        match after {
            "" => (host, None),
            _ => (host, Some(after.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        Some(port) => port.parse().ok().filter(|p| *p != 0)?,
        None => 80,
    };
    Some((host.to_string(), port))
}

/// Connect to `host:port` through the host network.
/// Returns:
///   `None` if the network denies the target. Else the stream to the
///   target, or error if the call fails.
async fn connect(
    network: &network_proxy::Client,
    host: &str,
    port: u16,
) -> Option<Result<RpcTransport, capnp::Error>> {
    let (tx, rx) = mpsc::channel::<Bytes>(1);
    let error: RelayError = Rc::new(RefCell::new(None));
    let mut req = network.connect_request();
    {
        let mut params = req.get();
        let mut tcp = params.reborrow().init_target().init_tcp();
        tcp.set_host(host);
        tcp.set_port(port);
        params.set_client(capnp_rpc::new_client(ChannelSink::new(tx, error)));
    }
    let result = async {
        let response = req.send().promise.await?;
        match response.get()?.get_result()?.which()? {
            connect_result::Server(sink) => Ok(Some(sink?)),
            connect_result::Denied(_) => Ok(None),
        }
    }
    .await;
    match result {
        Ok(Some(sink)) => Some(Ok(RpcTransport::new(Bytes::new(), rx, sink))),
        Ok(None) => None,
        Err(e) => Some(Err(e)),
    }
}

/// Send a response with the status `status` and no body, then close.
async fn reply(stream: &mut TcpStream, status: &str) {
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::parse_head;

    /// Test that the head parser reads the target, drops the proxy headers
    /// and refuses heads that the proxy cannot send. A wrong target must
    /// not go to the host network.
    ///   1. Parse an absolute-form request with proxy headers and an IPv6
    ///      host
    ///   2. Check the host, the default port and the head to send
    ///   3. Check the status for tunnels and for bad heads
    #[test]
    fn head_parser_reads_target_drops_proxy_headers_and_refuses_bad_heads() {
        let head = b"GET http://[::1]/a?b HTTP/1.1\r\nHost: [::1]\r\n\
            Proxy-Connection: keep-alive\r\nproxy-authorization: x\r\n\
            Connection: keep-alive\r\nAccept: */*\r\n\r\n";
        let request = parse_head(head).unwrap();
        assert_eq!((request.host.as_str(), request.port), ("::1", 80));
        assert_eq!(
            request.head,
            "GET http://[::1]/a?b HTTP/1.1\r\nHost: [::1]\r\nAccept: */*\r\n\
             Connection: close\r\n\r\n"
        );
        let request = parse_head(b"GET HTTP://h.test:8080 HTTP/1.0\r\n\r\n").unwrap();
        assert_eq!((request.host.as_str(), request.port), ("h.test", 8080));

        for (head, status) in [
            (
                &b"CONNECT h.test:443 HTTP/1.1\r\n\r\n"[..],
                "501 Not Implemented",
            ),
            (
                b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n",
                "400 Bad Request",
            ),
            (b"GET https://h.test/ HTTP/1.1\r\n\r\n", "400 Bad Request"),
            (b"GET http://u@h.test/ HTTP/1.1\r\n\r\n", "400 Bad Request"),
            (b"GET http://h.test:x/ HTTP/1.1\r\n\r\n", "400 Bad Request"),
            (b"GET http:/// HTTP/1.1\r\n\r\n", "400 Bad Request"),
            (
                b"GET http://h.test/ HTTP/1.1\r\nbad line\r\n\r\n",
                "400 Bad Request",
            ),
        ] {
            assert_eq!(parse_head(head), Err(status), "{head:?}");
        }
    }
}

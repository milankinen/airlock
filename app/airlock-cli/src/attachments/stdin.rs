//! Terminal input filter for file drops.
//!
//! Sits between the terminal of the user and the sandbox process. Finds
//! bracketed pastes in the input and lets the store change the pasted file
//! paths. All other input goes to the sandbox unchanged and without delay.

use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;

use airlock_common::supervisor_capnp::{data_frame, process_input, stdin};
use futures::FutureExt;
use futures::future::LocalBoxFuture;
use tokio::sync::Mutex;

use super::Imports;
use super::paste::{Decoder, END, Part};

/// One read from the terminal input.
enum Input {
    Data(Vec<u8>),
    Resize(u16, u16),
    Eof,
}

#[derive(Default)]
struct State {
    decoder: Decoder,
    /// Input that is ready for the sandbox.
    ready: VecDeque<Input>,
    /// Read from the source that did not complete. A timeout must not
    /// cancel it, because the source can already have consumed the input.
    pending: Option<LocalBoxFuture<'static, Result<Input, capnp::Error>>>,
    eof: bool,
}

/// Input source that changes the file paths in bracketed pastes.
struct Filter {
    source: stdin::Client,
    imports: Imports,
    state: Mutex<State>,
}

/// Add the file drop filter to the terminal input of a sandbox process.
/// Args:
///  - `source`: Terminal input of the process
///  - `imports`: Store for the copies, or `None` if file drops are off
///  - `interactive`: True if the process has a PTY. Input without a PTY,
///    for example a pipe, is never changed.
///
/// Returns:
///   The input with the filter, or `source` unchanged if file drops are off
///   or the process has no PTY.
pub(crate) fn wrap(
    source: stdin::Client,
    imports: Option<&Imports>,
    interactive: bool,
) -> stdin::Client {
    match imports.filter(|_| interactive) {
        Some(imports) => capnp_rpc::new_client(Filter {
            source,
            imports: imports.clone(),
            state: Mutex::new(State::default()),
        }),
        None => source,
    }
}

/// Read one input from `source`.
async fn read_source(source: stdin::Client) -> Result<Input, capnp::Error> {
    let response = source.read_request().send().promise.await?;
    let input = response.get()?.get_input()?;
    Ok(match input.which()? {
        process_input::Stdin(frame) => match frame?.which()? {
            data_frame::Data(bytes) => Input::Data(bytes?.to_vec()),
            data_frame::Eof(()) => Input::Eof,
        },
        process_input::Resize(size) => {
            let size = size?;
            Input::Resize(size.get_rows(), size.get_cols())
        }
    })
}

impl stdin::Server for Filter {
    async fn read(
        self: Rc<Self>,
        _params: stdin::ReadParams,
        mut results: stdin::ReadResults,
    ) -> Result<(), capnp::Error> {
        let mut state = self.state.lock().await;
        let input = loop {
            if let Some(input) = state.ready.pop_front() {
                break input;
            }
            if state.eof {
                break Input::Eof;
            }
            if state.pending.is_none() {
                state.pending = Some(read_source(self.source.clone()).boxed_local());
            }
            // Keep suppressing paste markers across delayed terminal reply
            // fragments, but eventually recover from keys such as Alt+].
            let deadline = if state.decoder.in_control_string() {
                Duration::from_secs(5)
            } else if state.decoder.in_paste() {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(50)
            };
            let has_buffer = state.decoder.is_pending();
            let pending = state.pending.as_mut().expect("read is pending");
            let next = if has_buffer {
                tokio::time::timeout(deadline, pending).await.ok()
            } else {
                Some(pending.await)
            };
            let Some(next) = next else {
                let bytes = state.decoder.flush();
                if !bytes.is_empty() {
                    state.ready.push_back(Input::Data(bytes));
                }
                continue;
            };
            state.pending = None;
            match next? {
                Input::Data(bytes) => {
                    for part in state.decoder.feed(&bytes) {
                        let data = match part {
                            Part::Bytes(bytes) => bytes,
                            Part::Paste(bytes) => {
                                let mut rewritten = self.imports.rewrite(bytes).await;
                                rewritten.extend_from_slice(END);
                                rewritten
                            }
                        };
                        state.ready.push_back(Input::Data(data));
                    }
                }
                Input::Resize(rows, cols) => state.ready.push_back(Input::Resize(rows, cols)),
                Input::Eof => {
                    state.eof = true;
                    let bytes = state.decoder.flush();
                    if !bytes.is_empty() {
                        state.ready.push_back(Input::Data(bytes));
                    }
                }
            }
        };
        let dest = results.get().init_input();
        match input {
            Input::Data(bytes) => dest.init_stdin().set_data(&bytes),
            Input::Resize(rows, cols) => {
                let mut size = dest.init_resize();
                size.set_rows(rows);
                size.set_cols(cols);
            }
            Input::Eof => dest.init_stdin().set_eof(()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::attachments::paste::START;
    use crate::attachments::tests::{Fixture, put};

    /// Make a terminal input with the filter. Returns the sender of the
    /// terminal and the filtered input.
    fn channel(
        imports: &Imports,
        interactive: bool,
    ) -> (mpsc::Sender<airlock_monitor::TuiInputEvent>, stdin::Client) {
        let (tx, rx) = mpsc::channel(16);
        let source = capnp_rpc::new_client(airlock_monitor::TuiStdin::new(rx, Some((24, 80))));
        (tx, wrap(source, Some(imports), interactive))
    }

    /// Send bytes from the terminal.
    async fn send(tx: &mpsc::Sender<airlock_monitor::TuiInputEvent>, bytes: &[u8]) {
        tx.send(airlock_monitor::TuiInputEvent::Data(bytes.to_vec()))
            .await
            .unwrap();
    }

    /// Read the next data from the filtered input.
    async fn data(client: &stdin::Client) -> Vec<u8> {
        match read_source(client.clone()).await.unwrap() {
            Input::Data(bytes) => bytes,
            _ => panic!("expected data"),
        }
    }

    /// Read data until it ends with `end`. The markers of a paste arrive
    /// before its body, so one paste can need more than one read.
    async fn data_until(client: &stdin::Client, end: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        while !bytes.ends_with(end) {
            bytes.extend(data(client).await);
        }
        bytes
    }

    /// Test that a drop that the terminal splits across reads gets the path
    /// of the copy before the Enter key, and that resize and end of input
    /// still reach the sandbox in order.
    ///   1. Send a drop in three parts that split both markers, then Enter
    ///   2. Send a resize and close the terminal
    ///   3. Check the copy behind the new path, then Enter, the resize and
    ///      the end of input
    #[tokio::test]
    async fn drop_split_across_reads_is_rewritten_before_enter() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let fx = Fixture::new();
                let path = put(&fx.root, "external screenshot.png", b"image");
                let (tx, client) = channel(&fx.imports, true);
                send(&tx, b"\x1b[2").await;
                send(&tx, format!("00~'{path}'\x1b[20").as_bytes()).await;
                send(&tx, b"1~\r").await;
                tx.send(airlock_monitor::TuiInputEvent::Resize(40, 100))
                    .await
                    .unwrap();
                drop(tx);

                let output = data_until(&client, END).await;
                let body = output.strip_prefix(START).unwrap();
                let guest = std::str::from_utf8(body.strip_suffix(END).unwrap()).unwrap();
                assert_eq!(std::fs::read(fx.copy_path(guest)).unwrap(), b"image");
                assert_eq!(data(&client).await, b"\r");
                assert!(matches!(
                    read_source(client.clone()).await.unwrap(),
                    Input::Resize(40, 100)
                ));
                assert!(matches!(read_source(client).await.unwrap(), Input::Eof));
            })
            .await;
    }

    /// Test that the Esc key and partial paste markers go to the sandbox at
    /// once. Agents use Esc to interrupt, so a delay is visible.
    ///   1. Stop the clock of the test runtime
    ///   2. Send Esc and two partial start markers
    ///   3. Check that each arrives with no time passed
    #[tokio::test(start_paused = true)]
    async fn esc_key_is_forwarded_without_delay() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let fx = Fixture::new();
                let (tx, client) = channel(&fx.imports, true);
                for key in [b"\x1b".as_slice(), b"\x1b[", b"\x1b[20"] {
                    send(&tx, key).await;
                    let start = tokio::time::Instant::now();
                    assert_eq!(data(&client).await, key);
                    // The stopped clock moves only while a timer waits.
                    assert_eq!(start.elapsed(), Duration::ZERO, "{key:?}");
                }
            })
            .await;
    }

    /// A delayed window title reply must not trigger an import.
    #[tokio::test]
    async fn delayed_control_string_keeps_paste_markers_literal() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let fx = Fixture::new();
                let path = put(&fx.root, "photo.png", b"image");
                let (tx, client) = channel(&fx.imports, true);
                send(&tx, b"\x1b]l").await;
                assert_eq!(data(&client).await, b"\x1b]l");
                let rest = format!("\x1b[200~{path}\x1b[201~\x07");
                let delayed = async {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    send(&tx, rest.as_bytes()).await;
                };
                let (bytes, ()) = tokio::join!(data_until(&client, b"\x07"), delayed);
                assert_eq!(bytes, rest.as_bytes());
                assert_eq!(fx.published(), 0);
            })
            .await;
    }

    /// Test that the idle timeout does not lose input. The timeout must not
    /// cancel the read that waits for the next key.
    ///   1. Send Esc, which starts the idle timeout
    ///   2. Send more keys after the timeout
    ///   3. Check that all keys and the end of input arrive
    #[tokio::test]
    async fn idle_timeout_keeps_pending_read() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let fx = Fixture::new();
                let (tx, client) = channel(&fx.imports, true);
                send(&tx, b"\x1b").await;
                let first = tokio::time::timeout(Duration::from_secs(1), data(&client));
                assert_eq!(first.await.unwrap(), b"\x1b");

                send(&tx, b"following key").await;
                assert_eq!(data(&client).await, b"following key");
                drop(tx);
                assert!(matches!(read_source(client).await.unwrap(), Input::Eof));
            })
            .await;
    }

    /// Test that input is never changed without a PTY or without paste
    /// markers. Piped data and typed text must stay as they are.
    ///   1. Send a bracketed path to a process without a PTY
    ///   2. Send an unbracketed path to a process with a PTY
    ///   3. Check that both arrive unchanged and that nothing is copied
    #[tokio::test]
    async fn input_without_pty_or_paste_markers_is_unchanged() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let fx = Fixture::new();
                let path = put(&fx.root, "external.png", b"image");
                for (interactive, input) in [
                    (false, [START, path.as_bytes(), END].concat()),
                    (true, path.into_bytes()),
                ] {
                    let (tx, client) = channel(&fx.imports, interactive);
                    send(&tx, &input).await;
                    assert_eq!(data(&client).await, input);
                }
                assert_eq!(fx.imports.0.lock().files, 0);
            })
            .await;
    }

    /// Test that the end of input forwards an unfinished paste unchanged
    /// and copies nothing.
    ///   1. Send a start marker and a path, then close the terminal
    ///   2. Check that the bytes arrive unchanged, then the end of input
    #[tokio::test]
    async fn end_of_input_in_unfinished_paste_forwards_it_unchanged() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let fx = Fixture::new();
                let path = put(&fx.root, "external.png", b"image");
                let (tx, client) = channel(&fx.imports, true);
                let input = [START, path.as_bytes()].concat();
                send(&tx, &input).await;
                drop(tx);

                assert_eq!(data_until(&client, path.as_bytes()).await, input);
                assert!(matches!(read_source(client).await.unwrap(), Input::Eof));
                assert_eq!(fx.imports.0.lock().files, 0);
            })
            .await;
    }
}

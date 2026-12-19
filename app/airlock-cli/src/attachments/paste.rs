//! Bracketed pastes in terminal input, and file paths in a paste.
//!
//! Finds the pastes in a stream of terminal input. Markers and all other
//! bytes pass through at once. Only the text of a paste waits until its
//! end marker arrives. Text inside terminal replies never counts as a
//! paste, because the sandbox can control such text.
//!
//! A paste is a list of paths when it is shell-quoted absolute paths (a
//! drop) or one absolute path on each line (a copy in a file manager).

/// Start marker of a bracketed paste.
pub(super) const START: &[u8] = b"\x1b[200~";
/// End marker of a bracketed paste.
pub(super) const END: &[u8] = b"\x1b[201~";
/// Largest paste text that is kept for a path check. A larger paste passes
/// through unchanged.
pub(super) const MAX_PASTE: usize = 64 * 1024;
const MAX_PATHS: usize = 16;

/// A part of the terminal input.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Part {
    /// Bytes that go to the sandbox unchanged. They include the start
    /// markers of pastes.
    Bytes(Vec<u8>),
    /// The text of a paste without its markers. The end marker must follow
    /// it.
    Paste(Vec<u8>),
}

/// Position in terminal control strings (OSC, DCS, APC, PM, SOS). Terminal
/// replies, for example a window title report, can contain text from the
/// sandbox in such a string. Paste markers there must not start an import.
#[derive(Clone, Copy, Default, PartialEq)]
enum Control {
    #[default]
    Ground,
    Escape,
    String,
    StringEscape,
}

impl Control {
    fn next(self, byte: u8) -> Self {
        match (self, byte) {
            // BEL and ST terminate a string. CAN and SUB abort it.
            (Self::String | Self::StringEscape, 0x07 | 0x18 | 0x1a)
            | (Self::StringEscape, b'\\') => Self::Ground,
            (Self::String | Self::StringEscape, 0x1b) => Self::StringEscape,
            (Self::String | Self::StringEscape, _)
            | (Self::Escape, b']' | b'P' | b'_' | b'^' | b'X') => Self::String,
            (_, 0x1b) => Self::Escape,
            _ => Self::Ground,
        }
    }
}

/// Finds bracketed pastes in terminal input that arrives in parts.
#[derive(Default)]
pub(super) struct Decoder {
    /// Matched length of the current marker: the end marker in a paste or
    /// in a bypass, else the start marker.
    seen: usize,
    /// Text of the current paste.
    paste: Option<Vec<u8>>,
    /// The rest of an interrupted or too large paste passes through
    /// unchanged until its end marker.
    bypass: bool,
    control: Control,
}

/// Get the matched length of `marker` after `byte`. Neither marker repeats
/// its first byte, so a mismatch can only start a new match at that byte.
fn advance(marker: &[u8], seen: usize, byte: u8) -> usize {
    if byte == marker[seen] {
        seen + 1
    } else {
        usize::from(byte == marker[0])
    }
}

impl Decoder {
    /// Check if the decoder has partial state that the idle timeout must
    /// end.
    pub(super) fn is_pending(&self) -> bool {
        self.seen > 0 || self.paste.is_some() || self.control != Control::Ground
    }

    /// A terminal reply can span multiple reads with long pauses.
    pub(super) fn in_control_string(&self) -> bool {
        matches!(self.control, Control::String | Control::StringEscape)
    }

    /// Check if the decoder waits for the end of a paste.
    pub(super) fn in_paste(&self) -> bool {
        self.paste.is_some()
    }

    /// Split the next input bytes into parts.
    pub(super) fn feed(&mut self, bytes: &[u8]) -> Vec<Part> {
        let mut out = Vec::new();
        let mut raw = Vec::new();
        for &byte in bytes {
            if let Some(paste) = &mut self.paste {
                paste.push(byte);
                self.seen = advance(END, self.seen, byte);
                if self.seen == END.len() {
                    self.seen = 0;
                    let mut paste = self.paste.take().expect("paste exists");
                    paste.truncate(paste.len() - END.len());
                    if !raw.is_empty() {
                        out.push(Part::Bytes(std::mem::take(&mut raw)));
                    }
                    out.push(Part::Paste(paste));
                } else if paste.len() - self.seen > MAX_PASTE {
                    raw.extend(self.paste.take().expect("paste exists"));
                    self.bypass = true;
                }
                continue;
            }
            raw.push(byte);
            if self.bypass {
                self.seen = advance(END, self.seen, byte);
                if self.seen == END.len() {
                    self.seen = 0;
                    self.bypass = false;
                }
                continue;
            }
            if self.in_control_string() {
                self.control = self.control.next(byte);
                continue;
            }
            self.control = self.control.next(byte);
            self.seen = advance(START, self.seen, byte);
            if self.seen == START.len() {
                self.seen = 0;
                self.paste = Some(Vec::new());
            }
        }
        if !raw.is_empty() {
            out.push(Part::Bytes(raw));
        }
        out
    }

    /// End the partial state after the idle timeout or at the end of input.
    /// Returns:
    ///   The text of an unfinished paste. The rest of that paste then passes
    ///   through, so its end cannot start an import.
    pub(super) fn flush(&mut self) -> Vec<u8> {
        self.control = Control::Ground;
        if let Some(paste) = self.paste.take() {
            self.bypass = true;
            return paste;
        }
        if !self.bypass {
            self.seen = 0;
        }
        Vec::new()
    }
}

/// Read the paths in the text of a paste. Terminals quote dropped paths for
/// the shell, but file managers copy unquoted paths, one on each line.
/// Returns:
///   The absolute paths, or `None` if the text is not a list of 1 to 16
///   absolute paths.
pub(super) fn paths(text: &[u8]) -> Option<Vec<String>> {
    shell_words(text).or_else(|| literal_lines(text))
}

/// Read shell-quoted absolute paths. Variables and command substitutions
/// stay as text.
fn shell_words(text: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(text).ok()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    let mut paths = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            if quote == Some('"') && !matches!(c, '$' | '`' | '"' | '\\') {
                word.push('\\');
            }
            word.push(c);
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_some() {
            word.push(c);
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c == ' ' {
            if !word.is_empty() {
                paths.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if quote.is_some() || escaped {
        return None;
    }
    if !word.is_empty() {
        paths.push(word);
    }
    if paths.is_empty() || paths.len() > MAX_PATHS || paths.iter().any(|p| !p.starts_with('/')) {
        return None;
    }
    Some(paths)
}

/// Read one literal absolute path on each line. Terminals send the line
/// breaks of a paste as CR, so all line endings count.
fn literal_lines(text: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(text).ok()?;
    let text = text.trim_end_matches(['\r', '\n']);
    let paths: Vec<String> = text
        .split("\r\n")
        .flat_map(|line| line.split(['\r', '\n']))
        .map(str::to_owned)
        .collect();
    if paths.len() > MAX_PATHS
        || paths
            .iter()
            .any(|p| !p.starts_with('/') || p.chars().any(char::is_control))
    {
        return None;
    }
    Some(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Join parts back into the bytes that the sandbox gets.
    fn encode(parts: Vec<Part>) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            match part {
                Part::Bytes(bytes) => out.extend(bytes),
                Part::Paste(bytes) => {
                    out.extend(bytes);
                    out.extend_from_slice(END);
                }
            }
        }
        out
    }

    /// Get the paste texts in `parts`.
    fn pastes(parts: Vec<Part>) -> Vec<Vec<u8>> {
        parts
            .into_iter()
            .filter_map(|part| match part {
                Part::Paste(bytes) => Some(bytes),
                Part::Bytes(_) => None,
            })
            .collect()
    }

    /// Test that marker bytes pass through at once and only the paste text
    /// waits for the end marker.
    ///   1. Send the start marker and a path one byte at a time
    ///   2. Check that each marker byte passes and the path bytes wait
    ///   3. Send the end marker and check the paste
    #[test]
    fn marker_bytes_pass_through_and_only_paste_text_waits() {
        let mut decoder = Decoder::default();
        for byte in START.iter().chain(b"/a") {
            let parts = decoder.feed(&[*byte]);
            if b"/a".contains(byte) {
                assert!(parts.is_empty());
            } else {
                assert_eq!(parts, [Part::Bytes(vec![*byte])]);
            }
        }
        assert_eq!(pastes(decoder.feed(END)), [b"/a".to_vec()]);
    }

    /// Test that a paste is found at each split point between two reads,
    /// and that the sandbox gets the same bytes as without the decoder.
    ///   1. Split input with a paste at each position
    ///   2. Check the paste and the joined output
    #[test]
    fn paste_split_at_any_point_is_found_and_input_is_kept() {
        let input = b"before\x1b[200~/tmp/a.png\x1b[201~\rafter";
        for split in 0..=input.len() {
            let mut decoder = Decoder::default();
            let mut parts = decoder.feed(&input[..split]);
            parts.extend(decoder.feed(&input[split..]));
            assert!(parts.contains(&Part::Paste(b"/tmp/a.png".to_vec())));
            assert_eq!(encode(parts), input);
            assert!(decoder.flush().is_empty());
        }
    }

    /// Test that two pastes one after the other are found when the input
    /// arrives one byte at a time.
    ///   1. Send two pastes byte by byte
    ///   2. Check both pastes
    #[test]
    fn consecutive_pastes_byte_by_byte_are_found() {
        let input = b"\x1b[200~/a\x1b[201~\x1b[200~/b\x1b[201~";
        let mut decoder = Decoder::default();
        let parts: Vec<_> = input.iter().flat_map(|b| decoder.feed(&[*b])).collect();
        assert_eq!(pastes(parts), [b"/a".to_vec(), b"/b".to_vec()]);
    }

    /// Test that partial markers, an unfinished paste and a too large paste
    /// reach the sandbox unchanged.
    ///   1. Send each input, then end the partial state
    ///   2. Check that the output is the input
    #[test]
    fn unfinished_and_too_large_pastes_are_kept() {
        for input in [
            b"\x1b".to_vec(),
            b"a\x1b[200~/a\x1b[20".to_vec(),
            [START, &vec![b'x'; MAX_PASTE + 100], END, b"\r"].concat(),
        ] {
            let mut decoder = Decoder::default();
            let mut out = encode(decoder.feed(&input));
            out.extend(decoder.flush());
            assert_eq!(out, input);
        }
    }

    /// Test that the end of a paste that timed out cannot start an import.
    /// Its text could look like a new paste.
    ///   1. Start a paste and end it with the idle timeout
    ///   2. Send a full paste
    ///   3. Check that it passes through as plain bytes
    #[test]
    fn rest_of_timed_out_paste_is_not_a_paste() {
        let mut decoder = Decoder::default();
        decoder.feed(b"\x1b[200~unfinished");
        decoder.flush();
        let parts = decoder.feed(b"\x1b[200~/secret\x1b[201~");
        assert!(parts.iter().all(|p| matches!(p, Part::Bytes(_))));
    }

    /// Test that random input in random parts reaches the sandbox
    /// unchanged. The input mixes markers, control strings and other bytes.
    ///   1. Make random input and split it into random parts
    ///   2. Check that the joined output is the input
    #[test]
    fn random_input_in_random_parts_is_kept() {
        let mut seed = 12345_u32;
        for _ in 0..200 {
            let mut input = Vec::new();
            for _ in 0..100 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                match seed % 8 {
                    0 => input.extend_from_slice(START),
                    1 => input.extend_from_slice(END),
                    2 => input.extend_from_slice(b"\x1b]"),
                    3 => input.extend_from_slice(b"\x1b\\"),
                    4 => input.push(0x07),
                    _ => input.extend_from_slice(&seed.to_le_bytes()),
                }
            }
            let mut decoder = Decoder::default();
            let mut out = Vec::new();
            for chunk in input.chunks((seed as usize % 17) + 1) {
                out.extend(encode(decoder.feed(chunk)));
            }
            out.extend(decoder.flush());
            assert_eq!(out, input);
        }
    }

    /// Test that paste markers in terminal replies are plain bytes. The
    /// sandbox can put such markers in a reply, for example in a window
    /// title, to start an import that the user did not ask for.
    ///   1. Send OSC and DCS replies that contain a paste
    ///   2. Check that they pass through as plain bytes
    ///   3. Send a real paste and check that it is found
    #[test]
    fn paste_markers_in_terminal_replies_are_plain_bytes() {
        for input in [
            b"\x1b]l\x1b[200~/secret\x1b[201~\x1b\\".as_slice(),
            b"\x1b]10;\x1b[200~/secret\x1b[201~\x07",
            b"\x1bP1$r\x1b[200~/secret\x1b[201~\x1b\\",
        ] {
            let mut decoder = Decoder::default();
            assert_eq!(decoder.feed(input), [Part::Bytes(input.to_vec())]);
            assert!(!decoder.is_pending());
            assert_eq!(
                pastes(decoder.feed(b"\x1b[200~/a\x1b[201~")),
                [b"/a".to_vec()]
            );
        }
    }

    /// Test that a control string without an end, for example from the key
    /// Alt+], ends at the idle timeout. Later pastes must still be found.
    ///   1. Send the start of an OSC string
    ///   2. End the partial state and send a paste
    ///   3. Check that the paste is found
    #[test]
    fn unterminated_control_string_ends_at_flush() {
        let mut decoder = Decoder::default();
        assert_eq!(decoder.feed(b"\x1b]"), [Part::Bytes(b"\x1b]".to_vec())]);
        assert!(decoder.is_pending());
        assert!(decoder.flush().is_empty());
        assert_eq!(
            pastes(decoder.feed(b"\x1b[200~/a\x1b[201~")),
            [b"/a".to_vec()]
        );
    }

    /// Test that shell-quoted paths are read like a shell reads them, but
    /// without expansion, and that text that is not a list of absolute
    /// paths is refused.
    ///   1. Read single-quoted, escaped and double-quoted paths
    ///   2. Check texts that are not path lists
    ///   3. Check that a command substitution stays as text
    #[test]
    fn shell_quoted_paths_are_read_without_expansion() {
        assert_eq!(
            paths(r#"'/tmp/a b.png' /tmp/c\ d.png "/tmp/猫.png" "#.as_bytes()),
            Some(vec![
                "/tmp/a b.png".into(),
                "/tmp/c d.png".into(),
                "/tmp/猫.png".into()
            ])
        );
        for input in [
            "describe /tmp/a.png",
            "relative.png",
            "/a\n\n/b",
            "/a\r relative",
            "'/a",
            "file:///a",
            "",
            "/a\0",
        ] {
            assert_eq!(paths(input.as_bytes()), None, "{input:?}");
        }
        assert_eq!(
            paths(b"'/tmp/$(touch owned).png'"),
            Some(vec!["/tmp/$(touch owned).png".into()])
        );
    }

    /// Test that unquoted paths from a file manager are read one on each
    /// line, with each line ending. A path can contain spaces and quotes.
    ///   1. Read one path with a space
    ///   2. Read two paths with CR, LF and CRLF line endings
    ///   3. Check that text after a path is part of the file name. Such a
    ///      file does not exist, so the paste then passes through.
    #[test]
    fn file_manager_paths_are_read_one_on_each_line() {
        assert_eq!(
            paths(b"/home/me/Pictures/Screenshot 2026.png"),
            Some(vec!["/home/me/Pictures/Screenshot 2026.png".into()])
        );
        for separator in ["\r", "\n", "\r\n"] {
            let input = format!("/home/me/a b.png{separator}/home/me/it's.png{separator}");
            assert_eq!(
                paths(input.as_bytes()),
                Some(vec!["/home/me/a b.png".into(), "/home/me/it's.png".into()]),
                "{separator:?}"
            );
        }
        assert_eq!(
            paths(b"/home/me/a.png is broken"),
            Some(vec!["/home/me/a.png is broken".into()])
        );
    }

    /// Test that a backslash in double quotes stays in the path, except
    /// before the characters that a shell escapes there.
    ///   1. Read double-quoted paths with backslashes
    ///   2. Check each path
    #[test]
    fn double_quoted_paths_keep_literal_backslashes() {
        assert_eq!(
            paths(br#""/tmp/a\b.png" "/tmp/a\\b.png" "/tmp/a\"b.png" "/tmp/\$file.png""#),
            Some(vec![
                r"/tmp/a\b.png".into(),
                r"/tmp/a\b.png".into(),
                "/tmp/a\"b.png".into(),
                "/tmp/$file.png".into(),
            ])
        );
    }
}

//! Bounded line reading and the per-session log ring.
//!
//! The two rules this file exists to guarantee:
//!
//! - **A physical line is always drained, never buffered whole.** A Frida script
//!   that prints two megabytes without a newline must not deadlock the child on
//!   a full pipe, must not exhaust memory, and must not swallow the following
//!   lines. [`read_bounded_line`] retains at most the configured budget and
//!   discards the rest of that one line as it copies it out of the reader.
//! - **A session's history is bounded by count and by bytes.** [`LogRing`] keeps
//!   the newest lines, releases evicted messages, and assigns the sequence
//!   numbers the caller emits, so the retained history and the `session:log`
//!   events can never disagree.

use std::collections::VecDeque;

use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::events::{LogLevel, LogStream};

use super::{SessionId, SessionLogEntry};

/// Bytes of a physical line retained before truncation.
pub const MAX_LINE_BYTES: usize = 16 * 1024;

/// Appended to a line that lost bytes, so truncation is visible in the UI.
pub const TRUNCATION_MARKER: &str = " … [output truncated]";

/// Capacity of the buffered reader wrapped around each session pipe.
pub(crate) const READ_BUFFER_BYTES: usize = 16 * 1024;

/// One physical line, already truncated to the caller's budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundedLine {
    /// The retained text, without its line terminator.
    pub text: String,
    /// Whether bytes were dropped.
    pub truncated: bool,
}

/// Reads one physical line, retaining at most `limit` bytes of it.
///
/// The rest of an over-long line is still consumed, so the next call starts at
/// the next real line. `Ok(None)` means end of stream.
pub(crate) async fn read_bounded_line<R>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<BoundedLine>>
where
    R: AsyncBufRead + Unpin,
{
    let limit = if limit == 0 { MAX_LINE_BYTES } else { limit };
    let mut retained: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut started = false;

    loop {
        let available = reader.fill_buf().await?;

        if available.is_empty() {
            return if started {
                Ok(Some(finish(retained, truncated)))
            } else {
                Ok(None)
            };
        }

        started = true;

        match available.iter().position(|byte| *byte == b'\n') {
            Some(index) => {
                retain(&mut retained, &mut truncated, &available[..index], limit);
                reader.consume(index + 1);

                return Ok(Some(finish(retained, truncated)));
            }
            None => {
                let length = available.len();
                retain(&mut retained, &mut truncated, available, limit);
                reader.consume(length);
            }
        }
    }
}

/// Keeps at most `limit - retained.len()` bytes of `fragment`.
fn retain(retained: &mut Vec<u8>, truncated: &mut bool, fragment: &[u8], limit: usize) {
    let remaining = limit.saturating_sub(retained.len());
    let keep = remaining.min(fragment.len());

    retained.extend_from_slice(&fragment[..keep]);

    if fragment.len() > remaining {
        *truncated = true;
    }
}

/// Builds the entry from the retained bytes, stripping one CR and marking a cut.
fn finish(retained: Vec<u8>, truncated: bool) -> BoundedLine {
    let mut text = String::from_utf8_lossy(&retained).into_owned();

    if let Some(stripped) = text.strip_suffix('\r') {
        text = stripped.to_owned();
    }

    if truncated {
        // A cut inside a multi-byte character leaves one replacement character;
        // the line is truncated anyway, so it is removed rather than shown.
        while text.ends_with('\u{fffd}') {
            text.pop();
        }
        text.push_str(TRUNCATION_MARKER);
    }

    BoundedLine { text, truncated }
}

/// What one retained line carries beyond its session, sequence, and message.
///
/// Grouped rather than passed as six more arguments, so a caller that only logs a
/// plain line cannot accidentally place a payload on the wrong field.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct LineDetail {
    /// `log`, `send`, `error`, `meta`, `detached`, or `None` for a plain line.
    pub event_type: Option<String>,
    /// The structured `send()` payload, when there is one.
    pub payload: Option<Value>,
    /// Binary data carried beside the payload, base64, already bounded.
    pub data_base64: Option<String>,
    /// Whether the line is runner chrome rather than script output.
    pub meta: bool,
    /// The script line an uncaught exception came from, when Frida reported one.
    pub line_number: Option<u32>,
}

impl LineDetail {
    /// A plain stdout/stderr line, which is the legacy shape.
    pub(crate) fn plain() -> Self {
        Self::default()
    }
}

/// The bounded history of one session's output.
#[derive(Debug)]
pub(crate) struct LogRing {
    entries: VecDeque<SessionLogEntry>,
    bytes: usize,
    next_seq: u64,
    max_entries: usize,
    max_bytes: usize,
}

impl LogRing {
    /// Creates a ring with an entry count and a byte budget.
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
            next_seq: 0,
            max_entries,
            max_bytes,
        }
    }

    /// Appends one line under the next sequence number and returns the entry.
    ///
    /// The newest line is always kept: a budget smaller than one message must
    /// not hide the line that explains the failure.
    /// Appends one line with its structured detail under the next sequence.
    ///
    /// The byte budget counts the message only: a payload is bounded by the
    /// runner (`send()` data is capped at 64 KiB) and would otherwise let one
    /// event evict every line around it.
    pub(crate) fn push_line(
        &mut self,
        session_id: &SessionId,
        stream: LogStream,
        level: LogLevel,
        message: String,
        timestamp: String,
        detail: LineDetail,
    ) -> SessionLogEntry {
        self.next_seq += 1;
        let entry = SessionLogEntry {
            session_id: session_id.clone(),
            sequence: self.next_seq,
            timestamp,
            stream,
            level,
            message,
            event_type: detail.event_type,
            payload: detail.payload,
            data_base64: detail.data_base64,
            meta: detail.meta,
            line_number: detail.line_number,
        };

        self.bytes += entry.message.len();
        self.entries.push_back(entry.clone());

        // The newest line is never the one evicted (`len() > 1`), so `entry`
        // below is still the entry the ring holds.
        while self.entries.len() > 1
            && (self.entries.len() > self.max_entries || self.bytes > self.max_bytes)
        {
            if let Some(evicted) = self.entries.pop_front() {
                self.bytes = self.bytes.saturating_sub(evicted.message.len());
            }
        }

        entry
    }

    /// Retained entries in sequence order, optionally only those after `after`.
    pub(crate) fn entries_after(&self, after: Option<u64>) -> Vec<SessionLogEntry> {
        match after {
            Some(after) => self
                .entries
                .iter()
                .filter(|entry| entry.sequence > after)
                .cloned()
                .collect(),
            None => self.entries.iter().cloned().collect(),
        }
    }

    /// How many lines are retained right now.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    /// Reads every line a reader carries at `limit`.
    async fn read_all(source: &[u8], limit: usize) -> Vec<BoundedLine> {
        let mut reader = BufReader::with_capacity(READ_BUFFER_BYTES, source);
        let mut lines = Vec::new();

        while let Some(line) = read_bounded_line(&mut reader, limit)
            .await
            .expect("the in-memory reader never fails")
        {
            lines.push(line);
        }

        lines
    }

    #[tokio::test]
    async fn a_two_mebibyte_line_is_drained_truncated_and_followed_cleanly() {
        const OVERSIZED: usize = 2 * 1024 * 1024;
        let mut source = vec![b'x'; OVERSIZED];
        source.push(b'\n');
        source.extend_from_slice(b"next\n");

        let mut reader = BufReader::with_capacity(READ_BUFFER_BYTES, source.as_slice());

        let first = read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .expect("the first line is read")
            .expect("the first line exists");
        assert!(first.truncated, "a 2 MiB line must be marked truncated");
        assert_eq!(
            first.text.len(),
            MAX_LINE_BYTES + TRUNCATION_MARKER.len(),
            "retained content must stop at the budget, plus the marker"
        );
        assert!(first.text.starts_with(&"x".repeat(MAX_LINE_BYTES)));
        assert!(first.text.ends_with(TRUNCATION_MARKER));

        let second = read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .expect("the following line is read")
            .expect("the following line exists");
        assert_eq!(
            second,
            BoundedLine {
                text: "next".to_owned(),
                truncated: false,
            },
            "the oversized line must be fully drained, not just the retained prefix"
        );

        assert!(
            read_bounded_line(&mut reader, MAX_LINE_BYTES)
                .await
                .expect("end of stream")
                .is_none(),
            "the stream ends after the two lines"
        );
    }

    #[tokio::test]
    async fn a_line_at_the_budget_is_not_marked_truncated() {
        let source = format!("{}\n", "y".repeat(MAX_LINE_BYTES));

        let lines = read_all(source.as_bytes(), MAX_LINE_BYTES).await;

        assert_eq!(lines.len(), 1);
        assert!(!lines[0].truncated);
        assert_eq!(lines[0].text.len(), MAX_LINE_BYTES);
        assert!(!lines[0].text.contains(TRUNCATION_MARKER));
    }

    #[tokio::test]
    async fn a_line_one_byte_over_the_budget_is_marked_and_capped() {
        let source = format!("{}\n", "z".repeat(MAX_LINE_BYTES + 1));

        let lines = read_all(source.as_bytes(), MAX_LINE_BYTES).await;

        assert_eq!(lines.len(), 1);
        assert!(lines[0].truncated);
        assert!(lines[0].text.starts_with(&"z".repeat(MAX_LINE_BYTES)));
        assert!(lines[0].text.ends_with(TRUNCATION_MARKER));
    }

    #[tokio::test]
    async fn windows_line_endings_are_stripped_and_a_blank_line_is_an_entry() {
        let lines = read_all(b"first\r\n\r\nthird\r\n", MAX_LINE_BYTES).await;

        assert_eq!(
            lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>(),
            ["first", "", "third"]
        );
        assert!(lines.iter().all(|line| !line.truncated));
    }

    #[tokio::test]
    async fn a_cut_inside_a_multibyte_character_does_not_leave_a_replacement() {
        let source = format!("{}\n", "错".repeat(10));

        let lines = read_all(source.as_bytes(), 4).await;

        assert_eq!(lines.len(), 1);
        assert!(lines[0].truncated);
        assert!(!lines[0].text.contains('\u{fffd}'));
        assert_eq!(lines[0].text, format!("错{TRUNCATION_MARKER}"));
    }

    #[tokio::test]
    async fn a_stream_that_ends_mid_line_returns_its_partial_line_once() {
        let mut reader =
            BufReader::with_capacity(READ_BUFFER_BYTES, b"tail without newline" as &[u8]);

        assert_eq!(
            read_bounded_line(&mut reader, MAX_LINE_BYTES)
                .await
                .expect("the partial line is read"),
            Some(BoundedLine {
                text: "tail without newline".to_owned(),
                truncated: false,
            })
        );
        assert!(read_bounded_line(&mut reader, MAX_LINE_BYTES)
            .await
            .expect("end of stream")
            .is_none());
    }

    #[tokio::test]
    async fn an_empty_stream_has_no_lines() {
        assert!(read_all(b"", MAX_LINE_BYTES).await.is_empty());
    }

    #[tokio::test]
    async fn a_budget_of_zero_falls_back_to_the_default_budget() {
        let source = format!("{}\n", "w".repeat(MAX_LINE_BYTES + 10));

        let lines = read_all(source.as_bytes(), 0).await;

        assert_eq!(lines.len(), 1);
        assert!(lines[0].truncated);
        assert!(lines[0].text.starts_with(&"w".repeat(MAX_LINE_BYTES)));
    }

    fn entry(ring: &mut LogRing, message: &str) -> SessionLogEntry {
        ring.push_line(
            &SessionId::from("s-1"),
            LogStream::Stdout,
            LogLevel::Info,
            message.to_owned(),
            "2024-01-01T00:00:00.000Z".to_owned(),
            LineDetail::plain(),
        )
    }

    #[test]
    fn the_ring_keeps_the_newest_lines_when_the_count_budget_is_exceeded() {
        let mut ring = LogRing::new(2, 1024);

        for index in 1..=3 {
            entry(&mut ring, &index.to_string());
        }

        let retained = ring.entries_after(None);
        assert_eq!(
            retained
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>(),
            ["2", "3"]
        );
        assert_eq!(retained[0].sequence, 2);
        assert_eq!(retained[1].sequence, 3);
        assert_eq!(ring.len(), 2);
    }

    #[test]
    fn the_ring_keeps_the_newest_lines_when_the_byte_budget_is_exceeded() {
        let mut ring = LogRing::new(10, 4);

        entry(&mut ring, "aaaa");
        entry(&mut ring, "bbbb");

        let retained = ring.entries_after(None);
        assert_eq!(
            retained
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>(),
            ["bbbb"]
        );
        assert_eq!(retained[0].sequence, 2, "eviction must not renumber");
    }

    #[test]
    fn the_newest_line_is_kept_even_when_it_alone_exceeds_the_byte_budget() {
        let mut ring = LogRing::new(10, 2);

        entry(&mut ring, "oversized");

        assert_eq!(ring.len(), 1);
        assert_eq!(ring.entries_after(None)[0].message, "oversized");
    }

    #[test]
    fn after_sequence_returns_only_newer_lines() {
        let mut ring = LogRing::new(10, 1024);
        entry(&mut ring, "one");
        entry(&mut ring, "two");
        entry(&mut ring, "three");

        let after = ring.entries_after(Some(1));

        assert_eq!(
            after
                .iter()
                .map(|line| (line.sequence, line.message.as_str()))
                .collect::<Vec<_>>(),
            [(2, "two"), (3, "three")]
        );
    }
}

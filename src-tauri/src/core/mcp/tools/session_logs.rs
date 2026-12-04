//! The one filter, de-duplicator, and aggregator both log-reading tools share.
//!
//! `read_session_logs` and `run_and_collect_logs` answer the same question —
//! "what did this session print that matters?" — so they must apply the same
//! rules. Keeping those rules in one type is what stops a `regex` filter from
//! meaning two things depending on which tool an agent happened to call.
//!
//! Four filters, applied in this order: pipe (`stream`), runner chrome
//! (`includeMeta`), a substring (`query`), and the two regular expressions
//! (`regex`, `excludeRegex`). Meta lines are excluded by default because the
//! CLI's banner and prompt are not script output, and an agent that counts them
//! as evidence reads the transcript wrong.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::core::frida::SessionLogEntry;
use crate::error::AppError;
use crate::events::LogStream;

use super::{flag, matches_query, optional_str, params_error, regex_arg};

/// How much of one line an aggregate sample keeps.
const SAMPLE_BYTES: usize = 200;

/// The output filters one call asked for.
pub(super) struct LogFilters {
    /// Keep one pipe only.
    stream: Option<LogStream>,
    /// Case-insensitive substring the message must contain.
    query: Option<String>,
    /// Pattern the message must match.
    regex: Option<regex_lite::Regex>,
    /// Pattern the message must not match.
    exclude: Option<regex_lite::Regex>,
    /// Whether runner chrome is included.
    include_meta: bool,
}

impl LogFilters {
    /// Reads the filters a call supplied; every one is optional.
    pub(super) fn from_arguments(arguments: &Value) -> Result<Self, AppError> {
        let stream = match optional_str(arguments, "stream") {
            None => None,
            Some(name) => Some(parse_stream(&name)?),
        };

        Ok(Self {
            stream,
            query: optional_str(arguments, "query"),
            regex: regex_arg(arguments, "regex")?,
            exclude: regex_arg(arguments, "excludeRegex")?,
            include_meta: flag(arguments, "includeMeta", false),
        })
    }

    /// Whether one retained line survives every filter.
    pub(super) fn keep(&self, entry: &SessionLogEntry) -> bool {
        if self.stream.is_some_and(|stream| entry.stream != stream) {
            return false;
        }
        if !self.include_meta && entry.meta {
            return false;
        }
        if let Some(query) = &self.query {
            if !matches_query(&entry.message, query) {
                return false;
            }
        }
        if let Some(regex) = &self.regex {
            if !regex.is_match(&entry.message) {
                return false;
            }
        }
        if let Some(exclude) = &self.exclude {
            if exclude.is_match(&entry.message) {
                return false;
            }
        }

        true
    }

    /// Every line that passes the filters, in arrival order.
    pub(super) fn apply(&self, entries: &[SessionLogEntry]) -> Vec<SessionLogEntry> {
        entries
            .iter()
            .filter(|entry| self.keep(entry))
            .cloned()
            .collect()
    }
}

/// The wire entries, after an optional consecutive-duplicate collapse.
///
/// Identical means the same pipe and the same text: two identical lines from
/// different pipes are two facts, and a script that prints the same line twice
/// on purpose keeps its count in `repeatCount`.
pub(super) fn render(entries: &[SessionLogEntry], dedupe: bool) -> Vec<Value> {
    if !dedupe {
        return entries.iter().map(encode).collect();
    }

    let mut rendered: Vec<(Value, u64)> = Vec::new();
    for entry in entries {
        let repeated = rendered.last().is_some_and(|(last, _)| {
            last["stream"] == json!(entry.stream) && last["message"] == json!(entry.message)
        });

        match rendered.last_mut() {
            Some((_, count)) if repeated => *count = count.saturating_add(1),
            _ => rendered.push((encode(entry), 1)),
        }
    }

    rendered
        .into_iter()
        .map(|(mut value, count)| {
            if count > 1 {
                if let Some(fields) = value.as_object_mut() {
                    fields.insert("repeatCount".to_owned(), json!(count));
                }
            }
            value
        })
        .collect()
}

/// The kept lines grouped by the event they represent.
///
/// The key is, in order of specificity: the structured `payload.kind` or
/// `payload.type`, a `kind=...` token in the line, the `[tag]` prefix the
/// Script Hub templates print, or the pipe. Sorted by count descending so the
/// loudest event is first, then by key so two runs answer identically.
pub(super) fn aggregate(entries: &[SessionLogEntry]) -> Vec<Value> {
    struct Group<'a> {
        count: u64,
        first_at: &'a str,
        last_at: &'a str,
        sample: String,
    }

    let mut groups: BTreeMap<String, Group<'_>> = BTreeMap::new();

    for entry in entries {
        let key = event_key(entry);
        let sample = truncate(&entry.message);

        groups
            .entry(key)
            .and_modify(|group| {
                group.count = group.count.saturating_add(1);
                group.last_at = &entry.timestamp;
            })
            .or_insert(Group {
                count: 1,
                first_at: &entry.timestamp,
                last_at: &entry.timestamp,
                sample,
            });
    }

    let mut grouped: Vec<(String, Group<'_>)> = groups.into_iter().collect();
    grouped.sort_by(|(left_key, left), (right_key, right)| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left_key.cmp(right_key))
    });

    grouped
        .into_iter()
        .map(|(key, group)| {
            json!({
                "key": key,
                "count": group.count,
                "firstAt": group.first_at,
                "lastAt": group.last_at,
                "sample": group.sample,
            })
        })
        .collect()
}

/// The event key one line aggregates under.
fn event_key(entry: &SessionLogEntry) -> String {
    if let Some(payload) = &entry.payload {
        for field in ["kind", "type"] {
            if let Some(kind) = payload.get(field).and_then(Value::as_str) {
                let kind = kind.trim();
                if !kind.is_empty() {
                    return kind.to_owned();
                }
            }
        }
    }

    if let Some(kind) = token(&entry.message, "kind=") {
        return kind;
    }
    if let Some(tag) = bracket_tag(&entry.message) {
        return tag;
    }

    match entry.stream {
        LogStream::Stdout => "stdout".to_owned(),
        LogStream::Stderr => "stderr".to_owned(),
        LogStream::System => "system".to_owned(),
    }
}

/// The value of a `kind=...` token, when the line carries one.
fn token(message: &str, marker: &str) -> Option<String> {
    let start = message.find(marker)? + marker.len();
    let value: String = message[start..]
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != ',' && *c != ']' && *c != ')')
        .collect();

    (!value.is_empty()).then_some(value)
}

/// The `[tag]` prefix a Script Hub template prints, when the line starts with one.
fn bracket_tag(message: &str) -> Option<String> {
    let trimmed = message.trim_start();
    let rest = trimmed.strip_prefix('[')?;
    let (tag, _) = rest.split_once(']')?;
    let tag = tag.trim();

    (!tag.is_empty()).then(|| tag.to_owned())
}

/// One line, capped so an aggregate stays small.
fn truncate(message: &str) -> String {
    if message.len() <= SAMPLE_BYTES {
        return message.to_owned();
    }

    let mut end = SAMPLE_BYTES;
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }

    format!("{}…", &message[..end])
}

/// One entry as the wire renders it.
fn encode(entry: &SessionLogEntry) -> Value {
    serde_json::to_value(entry).unwrap_or_else(
        |error| json!({"error": "the line could not be encoded", "detail": error.to_string()}),
    )
}

/// One pipe by wire name.
fn parse_stream(raw: &str) -> Result<LogStream, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "stdout" => Ok(LogStream::Stdout),
        "stderr" => Ok(LogStream::Stderr),
        "system" => Ok(LogStream::System),
        other => Err(params_error(&format!(
            "stream must be \"stdout\", \"stderr\", or \"system\", not \"{other}\""
        ))),
    }
}

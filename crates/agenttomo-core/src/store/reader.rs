//! Pure-std read-only trajectory loader (`load_run`) and zero-copy per-turn
//! grouping view (`group_turns` / [`TurnView`]).
//!
//! Security boundaries enforced here:
//! - Rejects symlinks on run directory and artifact files.
//! - Enforces bounded reads on JSON/JSONL files and exact `[offset, offset + len]`
//!   bounds + `MAX_CONTENT` cap on `agent-payloads.bin`.
//! - Never silently falls back to truncated `preview` when an out-of-band payload
//!   is `Unavailable`; `has_unavailable_payload()` stays `true` so graders emit
//!   `error` (Fail-Closed).
use super::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE, RUN_META_FILE, RunMeta};
use crate::{
    fact::{EventData, EventRecord},
    limits::{
        MAX_CONTENT, MAX_EVENTS_FILE_BYTES, MAX_META_FILE_BYTES, MAX_RUN_RESOLVED_PAYLOAD_BYTES,
    },
    trajectory::{MessageKind, ModelEvent, PayloadRef, Scope, TaskStatus, Usage},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectionStatus {
    pub state: String,
    #[serde(default)]
    pub collector_pid: Option<u32>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Complete run loaded from disk with all available out-of-band payloads restored
/// directly into typed [`EventRecord`]s.
#[derive(Clone, Debug)]
pub struct LoadedRun {
    pub directory: PathBuf,
    pub meta: Option<RunMeta>,
    pub status: CollectionStatus,
    pub events: Vec<EventRecord>,
}

impl LoadedRun {
    pub fn turns(&self) -> Vec<TurnView<'_>> {
        group_turns(&self.events)
    }
}

/// Zero-copy borrowed reference to a message inside a [`TurnView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageRef<'a> {
    pub item_id: &'a str,
    pub role: Option<&'a str>,
    pub message_kind: MessageKind,
    pub text: &'a str,
}

/// Legacy adapters may omit the role. Explicit non-assistant roles are inputs.
pub fn is_assistant_role(role: Option<&str>) -> bool {
    role.is_none_or(|r| r.eq_ignore_ascii_case("assistant") || r.eq_ignore_ascii_case("model"))
}

/// Zero-copy borrowed reference to a paired tool call and optional result inside
/// a [`TurnView`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ToolCallRef<'a> {
    pub tool_call_id: Option<&'a str>,
    pub external_call_id: Option<&'a str>,
    pub name: &'a str,
    pub arguments: Option<&'a Value>,
    pub output: Option<&'a Value>,
}

/// Zero-copy per-turn read view grouping [`EventRecord`] references by [`Scope`].
#[derive(Clone, Debug)]
pub struct TurnView<'a> {
    pub scope: &'a Scope,
    pub events: Vec<&'a EventRecord>,
}

impl<'a> TurnView<'a> {
    pub fn turn_index(&self) -> Option<u32> {
        self.events.iter().find_map(|ev| match &ev.data {
            EventData::TaskStarted(t) => t.turn_index,
            _ => None,
        })
    }

    pub fn prompt(&self) -> &'a str {
        self.events
            .iter()
            .find_map(|ev| match &ev.data {
                EventData::TaskStarted(t) => Some(t.prompt.as_str()),
                _ => None,
            })
            .unwrap_or("")
    }

    pub fn status(&self) -> Option<TaskStatus> {
        self.events.iter().rev().find_map(|ev| match &ev.data {
            EventData::TaskFinished(t) => Some(t.status),
            _ => None,
        })
    }

    pub fn error(&self) -> Option<&'a str> {
        self.events.iter().rev().find_map(|ev| match &ev.data {
            EventData::TaskFinished(t) => t.error.as_deref().filter(|s| !s.is_empty()),
            _ => None,
        })
    }

    /// Borrow all available messages in chronological order (skips any event
    /// whose out-of-band payload was marked `Unavailable`).
    pub fn messages(&self) -> Vec<MessageRef<'a>> {
        self.iter_messages().collect()
    }

    /// Visible assistant messages in chronological order, including intermediate replies.
    pub fn assistant_messages(&self) -> impl DoubleEndedIterator<Item = MessageRef<'a>> + '_ {
        self.iter_messages()
            .filter(|msg| is_assistant_role(msg.role))
    }

    /// Last assistant final in this turn. Unknown is a fallback for protocols
    /// without phase metadata. An intermediate message never completes a turn.
    pub fn final_message(&self) -> Option<MessageRef<'a>> {
        let mut fallback = None;
        for msg in self.assistant_messages().rev() {
            match msg.message_kind {
                MessageKind::Final => return Some(msg),
                MessageKind::Unknown if fallback.is_none() => fallback = Some(msg),
                _ => {}
            }
        }
        fallback
    }

    fn iter_messages(&self) -> impl DoubleEndedIterator<Item = MessageRef<'a>> + '_ {
        self.events.iter().filter_map(|ev| {
            let EventData::Model {
                event:
                    ModelEvent::Message {
                        item_id,
                        role,
                        message_kind,
                        text,
                        ..
                    },
                ..
            } = &ev.data
            else {
                return None;
            };
            (!ev.has_unavailable_payload()).then(|| MessageRef {
                item_id,
                role: role.as_deref(),
                message_kind: *message_kind,
                text,
            })
        })
    }

    /// Borrow all non-empty available reasoning blocks in chronological order.
    pub fn reasoning(&self) -> Vec<&'a str> {
        let mut out = Vec::new();
        for ev in &self.events {
            if ev.has_unavailable_payload() {
                continue;
            }
            if let EventData::Model {
                event: ModelEvent::Reasoning { text, .. },
                ..
            } = &ev.data
                && !text.is_empty()
            {
                out.push(text.as_str());
            }
        }
        out
    }

    /// Pair `agent.tool.call` and `agent.tool.result` events by `tool_call_id` /
    /// `external_call_id` without cloning arguments or outputs.
    pub fn tool_calls(&self) -> Vec<ToolCallRef<'a>> {
        self.indexed_tool_calls()
            .into_iter()
            .map(|(_, call)| call)
            .collect()
    }

    /// Pair only complementary events. A reused ID must never replace an earlier
    /// request or result. The index of the first event anchors each pair in the report.
    pub fn indexed_tool_calls(&self) -> Vec<(usize, ToolCallRef<'a>)> {
        let mut calls: Vec<(usize, ToolCallRef<'a>)> = Vec::new();
        for (pos, ev) in self.events.iter().enumerate() {
            let EventData::Model { context, event } = &ev.data else {
                continue;
            };
            if ev.has_unavailable_payload() {
                continue;
            }
            let (name, arguments, output) = match event {
                ModelEvent::ToolCall {
                    name, arguments, ..
                } => (Some(name.as_str()), Some(arguments), None),
                ModelEvent::ToolResult { name, output, .. } => {
                    (name.as_deref(), None, Some(output))
                }
                _ => continue,
            };
            let external = event.external_call_id().filter(|s| !s.is_empty());
            let id = context
                .tool_call_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(external);
            // Concurrent requests may share an ID and finish in reverse order.
            // Never attribute a named result to a different tool.
            if let Some(id) = id
                && let Some((_, prior)) = calls.iter_mut().find(|(_, c)| {
                    let complementary = arguments.is_some() != c.arguments.is_some()
                        && output.is_some() != c.output.is_some();
                    let same_id = c.tool_call_id == Some(id) || c.external_call_id == Some(id);
                    let result_has_no_name = if output.is_some() {
                        name.is_none_or(str::is_empty)
                    } else {
                        c.name == "tool" || c.name.is_empty()
                    };
                    complementary && same_id && (result_has_no_name || name == Some(c.name))
                })
            {
                if arguments.is_some() {
                    prior.name = name.unwrap_or("tool");
                    prior.arguments = arguments;
                } else {
                    prior.output = output;
                }
                prior.external_call_id = prior.external_call_id.or(external);
            } else {
                calls.push((
                    pos,
                    ToolCallRef {
                        tool_call_id: id,
                        external_call_id: external,
                        name: name.unwrap_or("tool"),
                        arguments,
                        output,
                    },
                ));
            }
        }
        calls
    }

    pub fn step_count(&self) -> usize {
        let mut steps: HashSet<&'a str> = HashSet::new();
        for ev in &self.events {
            if let EventData::Model { context, .. } = &ev.data
                && let Some(step_id) = context.step_id.as_deref().filter(|s| !s.is_empty())
            {
                steps.insert(step_id);
            }
        }
        steps.len()
    }

    pub fn usage(&self) -> Option<Usage> {
        let mut acc: Option<Usage> = None;
        for ev in &self.events {
            if let EventData::Model {
                event: ModelEvent::Complete { usage: Some(u), .. },
                ..
            } = &ev.data
            {
                Usage::merge_option(&mut acc, u);
            }
        }
        acc
    }

    pub fn capture_errors(&self) -> Vec<&'a str> {
        let mut out = Vec::new();
        for ev in &self.events {
            if let EventData::Model {
                event: ModelEvent::CaptureError { error, .. },
                ..
            } = &ev.data
                && !error.is_empty()
            {
                out.push(error.as_str());
            }
        }
        out
    }

    pub fn has_unavailable_payload(&self) -> bool {
        self.events.iter().any(|ev| ev.has_unavailable_payload())
    }

    /// Wall-clock duration in milliseconds derived from `TaskStarted.timestamp`
    /// and `TaskFinished.timestamp`.
    pub fn duration_ms(&self) -> Option<u64> {
        let started = self
            .events
            .iter()
            .find_map(|ev| matches!(ev.data, EventData::TaskStarted(_)).then_some(ev.timestamp))?;
        let finished =
            self.events.iter().rev().find_map(|ev| {
                matches!(ev.data, EventData::TaskFinished(_)).then_some(ev.timestamp)
            })?;
        finished.checked_sub(started)
    }
}

/// Group canonical [`EventRecord`]s by [`Scope`] into zero-copy [`TurnView`]s.
/// Works identically for on-disk [`LoadedRun`] and in-memory runs.
pub fn group_turns(events: &[EventRecord]) -> Vec<TurnView<'_>> {
    let mut turns: Vec<TurnView<'_>> = Vec::new();
    let mut index_by_scope: HashMap<&Scope, usize> = HashMap::new();

    for ev in events {
        let Some(scope) = ev.scope() else {
            continue;
        };
        let turn_idx = *index_by_scope.entry(scope).or_insert_with(|| {
            let idx = turns.len();
            turns.push(TurnView {
                scope,
                events: Vec::new(),
            });
            idx
        });
        turns[turn_idx].events.push(ev);
    }

    turns
}

/// Read a bounded completion marker without loading the event or payload files.
pub fn read_collection_status(directory: &Path) -> io::Result<CollectionStatus> {
    reject_symlink(directory)?;
    let status_path = directory.join(COLLECTION_STATUS_FILE);
    let status_bytes = read_regular_bounded(&status_path, MAX_META_FILE_BYTES)?;
    serde_json::from_slice(&status_bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid {COLLECTION_STATUS_FILE}: {e}"),
        )
    })
}

/// Load a recorded run directory from disk, validating symlinks, reading `run-meta.json`
/// (optional) and `collection-status.json`, and safely resolving out-of-band payloads
/// from `agent-payloads.bin`.
pub fn load_run(directory: &Path) -> io::Result<LoadedRun> {
    reject_symlink(directory)?;

    let meta_path = directory.join(RUN_META_FILE);
    let meta = match read_regular_bounded(&meta_path, MAX_META_FILE_BYTES) {
        Ok(bytes) => {
            let parsed: RunMeta = serde_json::from_slice(&bytes).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid {RUN_META_FILE}: {e}"),
                )
            })?;
            Some(parsed)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    let status = read_collection_status(directory)?;

    let payload_path = directory.join(PAYLOAD_FILE);
    let payload_file = match open_regular(&payload_path) {
        Ok(file) => Some(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    let events_path = directory.join(EVENTS_FILE);
    let (events_file, events_len) = open_regular(&events_path)?;
    if events_len > MAX_EVENTS_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{EVENTS_FILE} exceeds {MAX_EVENTS_FILE_BYTES} byte limit"),
        ));
    }

    let events = read_events(events_file, events_len, payload_file)?;
    Ok(LoadedRun {
        directory: directory.to_path_buf(),
        meta,
        status,
        events,
    })
}

fn read_events(
    events_file: impl Read,
    expected_len: u64,
    mut payload_file: Option<(File, u64)>,
) -> io::Result<Vec<EventRecord>> {
    // The opened file is already bounded by MAX_EVENTS_FILE_BYTES. Keep one
    // sentinel byte to detect growth even at a valid JSONL record boundary.
    let mut reader = BufReader::new(events_file.take(expected_len + 1));
    let mut events = Vec::new();
    let mut total_resolved_payload_bytes: usize = 0;
    for (idx, line_res) in reader.by_ref().lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut record: EventRecord = serde_json::from_str(trimmed).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid event at line {}: {e}", idx + 1),
            )
        })?;
        resolve_event_payload(
            &mut record,
            payload_file.as_mut(),
            &mut total_resolved_payload_bytes,
        )?;
        events.push(record);
    }
    if reader.get_ref().limit() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{EVENTS_FILE} size changed during read"),
        ));
    }

    Ok(events)
}

fn resolve_event_payload(
    record: &mut EventRecord,
    payload_file: Option<&mut (File, u64)>,
    total_resolved_payload_bytes: &mut usize,
) -> io::Result<()> {
    let EventData::Model { context, event } = &mut record.data else {
        return Ok(());
    };
    let Some(reference) = context.payload.as_ref() else {
        return Ok(());
    };

    match reference {
        PayloadRef::Complete {
            offset,
            captured_bytes,
            encoding,
        } => {
            if encoding != "json" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unsupported payload encoding on sequence {}",
                        record.sequence
                    ),
                ));
            }
            let offset = *offset;
            let captured_bytes = *captured_bytes;
            if captured_bytes > MAX_CONTENT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "payload on sequence {} exceeds {MAX_CONTENT} byte limit",
                        record.sequence
                    ),
                ));
            }
            if captured_bytes
                > MAX_RUN_RESOLVED_PAYLOAD_BYTES.saturating_sub(*total_resolved_payload_bytes)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "cumulative resolved payloads exceed {MAX_RUN_RESOLVED_PAYLOAD_BYTES} byte run budget"
                    ),
                ));
            }
            *total_resolved_payload_bytes =
                total_resolved_payload_bytes.saturating_add(captured_bytes);
            let (file, file_len) = payload_file.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "missing {PAYLOAD_FILE} referenced by sequence {}",
                        record.sequence
                    ),
                )
            })?;
            let end = offset.checked_add(captured_bytes as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "payload offset overflow")
            })?;
            if end > *file_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "payload range [{offset}..{end}] exceeds {PAYLOAD_FILE} size ({file_len})"
                    ),
                ));
            }
            file.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; captured_bytes];
            file.read_exact(&mut buf)?;
            let decoded: Value = serde_json::from_slice(&buf).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupt JSON payload at offset {offset}: {e}"),
                )
            })?;
            event.set_payload(decoded);
            context.payload = None;
            context.preview = None;
        }
        PayloadRef::Inline { value } => {
            let cloned = value.clone();
            event.set_payload(cloned);
            context.payload = None;
            context.preview = None;
        }
        PayloadRef::Unavailable { .. } => {
            // Never silently copy truncated `preview`; keep `Unavailable` so callers fail closed.
        }
    }
    Ok(())
}

/// Reject symlinked paths via `lstat` (`symlink_metadata`).
pub fn reject_symlink(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing symlinked path {}", path.display()),
        ));
    }
    Ok(())
}

/// Check the path before opening (notably, do not block on a FIFO), then
/// validate the opened handle before reading any data.
fn open_regular(path: &Path) -> io::Result<(File, u64)> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() {
        let kind = if before.is_symlink() {
            "symlinked"
        } else {
            "non-regular"
        };
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing {kind} file {}", path.display()),
        ));
    }
    let file = File::open(path)?;
    let actual = file.metadata()?;
    if !actual.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (actual.dev(), actual.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("file changed while opening {}", path.display()),
            ));
        }
    }
    Ok((file, actual.len()))
}

/// Read a non-symlinked regular file up to `limit` bytes (single source of truth across crates).
pub fn read_regular_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let (file, len) = open_regular(path)?;
    let oversized = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds {limit} byte limit", path.display()),
        )
    };
    if len > limit {
        return Err(oversized());
    }
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(oversized());
    }
    Ok(buf)
}

/// Synchronous atomic private (`0o600`) write using a unique sibling temporary file + rename.
pub fn atomic_write_private_sync(path: &Path, body: &[u8]) -> io::Result<()> {
    let temp = super::private_temp_path(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let write_res = file.write_all(body).and_then(|()| file.flush());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_reader_rejects_growth_even_when_the_extra_byte_is_a_newline() {
        let first = EventRecord::task_finished(
            1,
            "test",
            1,
            crate::trajectory::TaskFinished {
                scope: Scope {
                    session_id: "s".into(),
                    task_id: "t".into(),
                },
                status: TaskStatus::Completed,
                error: None,
            },
        );
        let mut file = serde_json::to_vec(&first).unwrap();
        let observed_len = file.len() as u64;
        assert_eq!(read_events(&file[..], observed_len, None).unwrap().len(), 1);
        // File grew after stat. A byte limit cutting immediately after the
        // newline still leaves a valid first record but hides the second.
        file.push(b'\n');
        file.extend_from_within(..);
        let error = read_events(&file[..], observed_len, None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

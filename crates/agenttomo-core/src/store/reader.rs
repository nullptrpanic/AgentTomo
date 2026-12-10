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
    limits::{MAX_CONTENT, MAX_EVENTS_FILE_BYTES, MAX_META_FILE_BYTES},
    protocol::{MessageKind, ModelEvent, Usage},
    trajectory::{PayloadRef, Scope, TaskStatus},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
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
        let mut out = Vec::new();
        for ev in &self.events {
            if ev.has_unavailable_payload() {
                continue;
            }
            if let EventData::Model {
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
            {
                out.push(MessageRef {
                    item_id: item_id.as_str(),
                    role: role.as_deref(),
                    message_kind: *message_kind,
                    text: text.as_str(),
                });
            }
        }
        out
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
        let mut calls: Vec<ToolCallRef<'a>> = Vec::new();
        for ev in &self.events {
            if ev.has_unavailable_payload() {
                continue;
            }
            match &ev.data {
                EventData::Model {
                    context,
                    event:
                        ModelEvent::ToolCall {
                            external_call_id,
                            name,
                            arguments,
                            ..
                        },
                } => {
                    let call_id = context
                        .tool_call_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .or_else(|| external_call_id.as_deref().filter(|s| !s.is_empty()));
                    let ext_id = external_call_id.as_deref().filter(|s| !s.is_empty());
                    if let Some(id) = call_id
                        && let Some(existing) = calls
                            .iter_mut()
                            .find(|c| c.tool_call_id == Some(id) || c.external_call_id == Some(id))
                    {
                        existing.name = name.as_str();
                        existing.arguments = Some(arguments);
                        if existing.external_call_id.is_none() {
                            existing.external_call_id = ext_id;
                        }
                    } else {
                        calls.push(ToolCallRef {
                            tool_call_id: call_id,
                            external_call_id: ext_id,
                            name: name.as_str(),
                            arguments: Some(arguments),
                            output: None,
                        });
                    }
                }
                EventData::Model {
                    context,
                    event:
                        ModelEvent::ToolResult {
                            external_call_id,
                            name,
                            output,
                            ..
                        },
                } => {
                    let call_id = context
                        .tool_call_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .or_else(|| external_call_id.as_deref().filter(|s| !s.is_empty()));
                    let ext_id = external_call_id.as_deref().filter(|s| !s.is_empty());
                    if let Some(id) = call_id
                        && let Some(existing) = calls
                            .iter_mut()
                            .find(|c| c.tool_call_id == Some(id) || c.external_call_id == Some(id))
                    {
                        existing.output = Some(output);
                    } else {
                        calls.push(ToolCallRef {
                            tool_call_id: call_id,
                            external_call_id: ext_id,
                            name: name.as_deref().unwrap_or("tool"),
                            arguments: None,
                            output: Some(output),
                        });
                    }
                }
                _ => {}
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
        let mut input: Option<u64> = None;
        let mut output: Option<u64> = None;
        let mut total: Option<u64> = None;
        for ev in &self.events {
            if let EventData::Model {
                event: ModelEvent::Complete { usage: Some(u), .. },
                ..
            } = &ev.data
            {
                if let Some(v) = u.input_tokens {
                    input = Some(input.unwrap_or(0).saturating_add(v));
                }
                if let Some(v) = u.output_tokens {
                    output = Some(output.unwrap_or(0).saturating_add(v));
                }
                if let Some(v) = u.total_tokens {
                    total = Some(total.unwrap_or(0).saturating_add(v));
                }
            }
        }
        Usage::from_counts(input, output, total)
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

/// Load a recorded run directory from disk, validating symlinks, reading `run-meta.json`
/// (optional) and `collection-status.json`, and safely resolving out-of-band payloads
/// from `agent-payloads.bin`.
pub fn load_run(directory: &Path) -> io::Result<LoadedRun> {
    reject_symlink(directory)?;

    let meta_path = directory.join(RUN_META_FILE);
    let meta = match fs::symlink_metadata(&meta_path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlinked {}", meta_path.display()),
                ));
            }
            let bytes = read_bounded(&meta_path, MAX_META_FILE_BYTES)?;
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

    let status_path = directory.join(COLLECTION_STATUS_FILE);
    let status_bytes = read_bounded(&status_path, MAX_META_FILE_BYTES)?;
    let status: CollectionStatus = serde_json::from_slice(&status_bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid {COLLECTION_STATUS_FILE}: {e}"),
        )
    })?;

    let payload_path = directory.join(PAYLOAD_FILE);
    let mut payload_file = match fs::symlink_metadata(&payload_path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlinked {}", payload_path.display()),
                ));
            }
            let f = File::open(&payload_path)?;
            let len = f.metadata()?.len();
            Some((f, len))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    let events_path = directory.join(EVENTS_FILE);
    reject_symlink(&events_path)?;
    let events_file = File::open(&events_path)?;
    let events_len = events_file.metadata()?.len();
    if events_len > MAX_EVENTS_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{EVENTS_FILE} exceeds {MAX_EVENTS_FILE_BYTES} byte limit"),
        ));
    }

    let reader = BufReader::new(events_file.take(MAX_EVENTS_FILE_BYTES + 1));
    let mut events = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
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
        resolve_event_payload(&mut record, payload_file.as_mut())?;
        events.push(record);
    }

    Ok(LoadedRun {
        directory: directory.to_path_buf(),
        meta,
        status,
        events,
    })
}

fn resolve_event_payload(
    record: &mut EventRecord,
    payload_file: Option<&mut (File, u64)>,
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
            ..
        } => {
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

fn reject_symlink(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing symlinked path {}", path.display()),
        ));
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    reject_symlink(path)?;
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds {limit} byte limit", path.display()),
        ));
    }
    Ok(buf)
}

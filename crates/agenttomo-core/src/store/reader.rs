//! Pure-std read-only trajectory loader (`load_run`) and per-turn materializer
//! (`materialize_turns`) bridging Chapter 7 fact storage to Chapter 8 detection.
//!
//! Security boundaries enforced here:
//! - Rejects symlinks on run directory and artifact files.
//! - Enforces bounded reads on JSON/JSONL files and exact `[offset, offset + len]`
//!   bounds + `MAX_CONTENT` (32 MiB) cap on `agent-payloads.bin`.
//! - Never silently falls back to truncated 4096-char `preview` when an out-of-band
//!   payload is `Unavailable`; sets `has_unavailable_payload = true` so graders can
//!   emit `indeterminate`.
use super::{
    COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE, RUN_META_FILE, RunMeta,
    payload_field_for_kind,
};
use crate::{
    fact::{EventRecord, SCHEMA_VERSION, category},
    protocol::{MAX_CONTENT, MessageKind, Usage},
    trajectory::{PayloadRef, TaskStatus, kind},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

const MAX_META_BYTES: u64 = 1024 * 1024;
const MAX_EVENTS_FILE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectionStatus {
    pub state: String,
    #[serde(default)]
    pub collector_pid: Option<u32>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Complete run loaded from disk with all available out-of-band payloads restored
/// back into `events[i].data` (`text` / `body` / `arguments` / `output`).
#[derive(Clone, Debug)]
pub struct LoadedRun {
    pub directory: PathBuf,
    pub meta: Option<RunMeta>,
    pub status: CollectionStatus,
    pub events: Vec<EventRecord>,
}

impl LoadedRun {
    pub fn materialize_turns(&self) -> Vec<MaterializedTurn> {
        materialize_turns(&self.events)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterializedMessage {
    pub item_id: String,
    pub role: Option<String>,
    pub message_kind: MessageKind,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MaterializedToolCall {
    pub tool_call_id: String,
    pub external_call_id: Option<String>,
    pub name: String,
    pub arguments: Value,
    pub output: Option<Value>,
}

/// Per-turn detection view materialized from canonical [`EventRecord`]s.
#[derive(Clone, Debug, PartialEq)]
pub struct MaterializedTurn {
    pub session_id: String,
    pub task_id: String,
    pub turn_index: Option<u32>,
    pub prompt: String,
    pub status: Option<TaskStatus>,
    pub error: Option<String>,
    pub messages: Vec<MaterializedMessage>,
    pub reasoning: Vec<String>,
    pub tool_calls: Vec<MaterializedToolCall>,
    pub step_count: usize,
    pub usage: Option<Usage>,
    pub capture_errors: Vec<String>,
    pub has_unavailable_payload: bool,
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
            let bytes = read_bounded(&meta_path, MAX_META_BYTES)?;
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
    let status_bytes = read_bounded(&status_path, MAX_META_BYTES)?;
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
        let mut record = parse_event_record_line(trimmed).map_err(|e| {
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

/// Group canonical [`EventRecord`]s by `(session_id, task_id)` into per-turn
/// detection views. Works identically for on-disk [`LoadedRun`] and in-memory runs.
pub fn materialize_turns(events: &[EventRecord]) -> Vec<MaterializedTurn> {
    let mut turns: Vec<MaterializedTurn> = Vec::new();
    let mut index_by_scope: HashMap<(String, String), usize> = HashMap::new();
    let mut steps_by_turn: Vec<HashSet<String>> = Vec::new();
    let mut usage_by_turn: Vec<(Option<u64>, Option<u64>, Option<u64>)> = Vec::new();

    for ev in events {
        let Some(obj) = ev.data.as_object() else {
            continue;
        };
        let Some(task_id) = obj.get("task_id").and_then(Value::as_str) else {
            continue;
        };
        let session_id = obj
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let key = (session_id.clone(), task_id.to_owned());

        let turn_idx = *index_by_scope.entry(key).or_insert_with(|| {
            let i = turns.len();
            turns.push(MaterializedTurn {
                session_id,
                task_id: task_id.to_owned(),
                turn_index: None,
                prompt: String::new(),
                status: None,
                error: None,
                messages: Vec::new(),
                reasoning: Vec::new(),
                tool_calls: Vec::new(),
                step_count: 0,
                usage: None,
                capture_errors: Vec::new(),
                has_unavailable_payload: false,
            });
            steps_by_turn.push(HashSet::new());
            usage_by_turn.push((None, None, None));
            i
        });

        let turn = &mut turns[turn_idx];

        if let Some(step_id) = obj
            .get("step_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            steps_by_turn[turn_idx].insert(step_id.to_owned());
        }

        if obj
            .get("payload")
            .and_then(|p| p.get("status"))
            .and_then(Value::as_str)
            == Some("unavailable")
        {
            turn.has_unavailable_payload = true;
        }

        match ev.kind.as_str() {
            kind::TASK_STARTED => {
                if let Some(prompt) = obj.get("prompt").and_then(Value::as_str) {
                    turn.prompt = prompt.to_owned();
                }
                if let Some(n) = obj.get("turn_index").and_then(Value::as_u64) {
                    turn.turn_index = u32::try_from(n).ok();
                }
            }
            kind::TASK_FINISHED => {
                if let Some(status_val) = obj.get("status")
                    && let Ok(parsed) = serde_json::from_value::<TaskStatus>(status_val.clone())
                {
                    turn.status = Some(parsed);
                }
                if let Some(err) = obj
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    turn.error = Some(err.to_owned());
                }
            }
            kind::MESSAGE => {
                // Only materialize message when full `text` is present (never substitute truncated `preview`).
                if let Some(text) = obj.get("text").and_then(Value::as_str) {
                    let message_kind = obj
                        .get("message_kind")
                        .cloned()
                        .and_then(|v| serde_json::from_value::<MessageKind>(v).ok())
                        .unwrap_or(MessageKind::Unknown);
                    turn.messages.push(MaterializedMessage {
                        item_id: obj
                            .get("item_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        role: obj.get("role").and_then(Value::as_str).map(str::to_owned),
                        message_kind,
                        text: text.to_owned(),
                    });
                }
            }
            kind::REASONING => {
                if let Some(text) = obj.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    turn.reasoning.push(text.to_owned());
                }
            }
            kind::TOOL_CALL => {
                let tool_call_id = obj
                    .get("tool_call_id")
                    .or_else(|| obj.get("external_call_id"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("tool-{}", turn.tool_calls.len() + 1));
                let external_call_id = obj
                    .get("external_call_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_owned();
                let arguments = obj.get("arguments").cloned().unwrap_or(Value::Null);
                if let Some(existing) = turn
                    .tool_calls
                    .iter_mut()
                    .find(|c| c.tool_call_id == tool_call_id)
                {
                    existing.name = name;
                    existing.arguments = arguments;
                } else {
                    turn.tool_calls.push(MaterializedToolCall {
                        tool_call_id,
                        external_call_id,
                        name,
                        arguments,
                        output: None,
                    });
                }
            }
            kind::TOOL_RESULT => {
                let target_id = obj
                    .get("tool_call_id")
                    .or_else(|| obj.get("external_call_id"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let output = obj.get("output").cloned().unwrap_or(Value::Null);
                if let Some(id) = target_id
                    && let Some(existing) = turn
                        .tool_calls
                        .iter_mut()
                        .find(|c| c.tool_call_id == id || c.external_call_id.as_deref() == Some(id))
                {
                    existing.output = Some(output);
                } else {
                    let tool_call_id = target_id
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("tool-{}", turn.tool_calls.len() + 1));
                    turn.tool_calls.push(MaterializedToolCall {
                        tool_call_id,
                        external_call_id: obj
                            .get("external_call_id")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        name: obj
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("tool")
                            .to_owned(),
                        arguments: Value::Null,
                        output: Some(output),
                    });
                }
            }
            kind::MODEL_COMPLETE => {
                if let Some(u_val) = obj.get("usage")
                    && let Ok(u) = serde_json::from_value::<Usage>(u_val.clone())
                {
                    let acc = &mut usage_by_turn[turn_idx];
                    if let Some(v) = u.input_tokens {
                        acc.0 = Some(acc.0.unwrap_or(0).saturating_add(v));
                    }
                    if let Some(v) = u.output_tokens {
                        acc.1 = Some(acc.1.unwrap_or(0).saturating_add(v));
                    }
                    if let Some(v) = u.total_tokens {
                        acc.2 = Some(acc.2.unwrap_or(0).saturating_add(v));
                    }
                }
            }
            kind::CAPTURE_ERROR => {
                if let Some(err) = obj.get("error").and_then(Value::as_str) {
                    turn.capture_errors.push(err.to_owned());
                }
            }
            _ => {}
        }
    }

    for (idx, turn) in turns.iter_mut().enumerate() {
        turn.step_count = steps_by_turn[idx].len();
        let (inp, out, tot) = usage_by_turn[idx];
        turn.usage = Usage::from_counts(inp, out, tot);
    }

    turns
}

fn parse_event_record_line(line: &str) -> io::Result<EventRecord> {
    let val: Value =
        serde_json::from_str(line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Ok(rec) = serde_json::from_value::<EventRecord>(val.clone()) {
        return Ok(rec);
    }
    // Compatibility fallback for legacy `FactRecord` (`observed_unix_ns` -> ms).
    let obj = val.as_object().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "event line is not a JSON object",
        )
    })?;
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing `kind`"))?
        .to_owned();
    let sequence = obj
        .get("sequence")
        .and_then(Value::as_u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing `sequence`"))?;
    let source = obj
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let timestamp = obj
        .get("timestamp")
        .and_then(Value::as_u64)
        .or_else(|| {
            obj.get("observed_unix_ns")
                .and_then(Value::as_u64)
                .map(|ns| ns / 1_000_000)
        })
        .unwrap_or(0);
    let schema_version = obj
        .get("schema_version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(SCHEMA_VERSION);
    let cat = obj
        .get("category")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| category(&kind).to_owned());
    let data = obj.get("data").cloned().unwrap_or(Value::Null);
    Ok(EventRecord {
        schema_version,
        sequence,
        category: cat,
        kind,
        source,
        timestamp,
        data,
    })
}

fn resolve_event_payload(
    record: &mut EventRecord,
    payload_file: Option<&mut (File, u64)>,
) -> io::Result<()> {
    let Some(field_name) = payload_field_for_kind(&record.kind) else {
        return Ok(());
    };
    let Some(obj) = record.data.as_object_mut() else {
        return Ok(());
    };
    if obj.contains_key(field_name) {
        return Ok(());
    }
    let Some(payload_val) = obj.get("payload").cloned() else {
        return Ok(());
    };
    let reference: PayloadRef = serde_json::from_value(payload_val).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid payload reference on sequence {}: {e}",
                record.sequence
            ),
        )
    })?;

    match reference {
        PayloadRef::Complete {
            offset,
            captured_bytes,
            ..
        } => {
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
            obj.insert(field_name.to_owned(), decoded);
        }
        PayloadRef::Inline { value } => {
            obj.insert(field_name.to_owned(), value);
        }
        PayloadRef::Unavailable { .. } => {
            // Never silently copy truncated `preview`; leave field missing so materializer flags unavailable.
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

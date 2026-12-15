//! Retained data estimates for the in-memory recorder and semantic write queue.
//! These estimates avoid serialization and exclude allocator overhead.

use crate::{
    fact::{EventData, EventRecord},
    trajectory::{EventContext, ModelEvent, PayloadRef},
};
use serde_json::Value;

pub(super) fn event_bytes(event: &EventRecord) -> usize {
    let base = 64 + event.category().len() + event.kind().len() + event.source.capacity();
    let data = match &event.data {
        EventData::TaskStarted(t) => {
            32 + t.scope.session_id.capacity() + t.scope.task_id.capacity() + t.prompt.capacity()
        }
        EventData::TaskFinished(t) => {
            32 + t.scope.session_id.capacity()
                + t.scope.task_id.capacity()
                + t.error.as_ref().map_or(0, String::capacity)
        }
        EventData::Model { context, event } => 48 + model_event_heap_bytes(context, event),
        EventData::Custom { data, .. } => json_bytes(data),
    };
    base.saturating_add(data)
}

/// Estimate dynamic allocations owned by one model event and its context.
/// The caller accounts for the containing record or batch's inline storage.
pub fn model_event_heap_bytes(context: &EventContext, event: &ModelEvent) -> usize {
    let string = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
    let mut bytes = string(&context.preview);
    bytes += match &context.payload {
        Some(PayloadRef::Inline { value }) => json_bytes(value),
        Some(PayloadRef::Complete { encoding, .. }) => encoding.capacity(),
        Some(PayloadRef::Unavailable { error }) => error.capacity(),
        None => 0,
    };
    if let Some(scope) = &context.scope {
        bytes += scope.session_id.capacity() + scope.task_id.capacity();
    }
    bytes += string(&context.protocol) + string(&context.step_id) + string(&context.tool_call_id);
    bytes += event.response_id().map_or(0, str::len);
    bytes += event.external_call_id().map_or(0, str::len);
    bytes += match event {
        ModelEvent::Request { model, body, .. } => string(model) + json_bytes(body),
        ModelEvent::Started {
            model,
            status,
            detail,
            ..
        } => string(model) + string(status) + detail.as_ref().map_or(0, json_bytes),
        ModelEvent::MessageDelta {
            item_id,
            role,
            delta,
            ..
        } => item_id.capacity() + string(role) + delta.capacity(),
        ModelEvent::Message {
            item_id,
            text,
            role,
            phase,
            finish_reason,
            ..
        } => {
            item_id.capacity()
                + text.capacity()
                + string(role)
                + string(phase)
                + string(finish_reason)
        }
        ModelEvent::Reasoning { item_id, text, .. } => item_id.capacity() + text.capacity(),
        ModelEvent::ToolStarted {
            item_id,
            name,
            tool_type,
            ..
        } => string(item_id) + name.capacity() + tool_type.capacity(),
        ModelEvent::ToolCall {
            item_id,
            name,
            tool_type,
            arguments,
            ..
        } => string(item_id) + name.capacity() + tool_type.capacity() + json_bytes(arguments),
        ModelEvent::ToolResult {
            item_id,
            name,
            tool_type,
            output,
            ..
        } => string(item_id) + string(name) + string(tool_type) + json_bytes(output),
        ModelEvent::Complete { error, detail, .. } => {
            string(error) + detail.as_ref().map_or(0, json_bytes)
        }
        ModelEvent::CaptureError { error, .. } => error.capacity(),
    };
    bytes
}

fn json_bytes(value: &Value) -> usize {
    match value {
        Value::String(s) => s.capacity(),
        Value::Array(items) => {
            items.capacity() * size_of::<Value>() + items.iter().map(json_bytes).sum::<usize>()
        }
        Value::Object(items) => items
            .iter()
            .map(|(k, v)| size_of::<(String, Value)>() + k.capacity() + json_bytes(v))
            .sum(),
        _ => 0,
    }
}

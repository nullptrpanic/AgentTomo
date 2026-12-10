use super::{Prefix, Recorder};
use crate::proxy::http::MessageContext;
use agenttomo_core::{
    content_encoding::{ContentEncoding, SseDecoder},
    protocol::StreamEvent,
};
use serde_json::json;
use sse_parse::SseParser;
use std::sync::{Arc, Mutex};

pub(in crate::proxy::http) struct Observer {
    parser: SseParser,
    recorder: Recorder,
    decoder: Option<SseDecoder>,
    stream_end: bool,
    failed: bool,
    start: Option<u128>,
    line_has_bytes: bool,
    skip_lf: bool,
    model: Option<Arc<Mutex<crate::agent::Observer>>>,
    context: MessageContext,
}
impl Observer {
    pub fn new(message: &MessageContext, encoding: &str) -> Self {
        let recorder = Recorder::new(message, "sse", "downstream");
        let model = message.shared_model_observer();
        let (decoder, failed) = match ContentEncoding::parse(encoding)
            .ok_or_else(|| std::io::Error::other("unsupported SSE Content-Encoding"))
            .and_then(SseDecoder::new)
        {
            Ok(decoder) => (decoder, false),
            Err(error) => {
                recorder.error(&error.to_string());
                if let Some(model) = &model {
                    message.semantic(model.lock().unwrap().failure(&error.to_string()));
                }
                (None, true)
            }
        };
        Self {
            parser: SseParser::new().max_buffer(if message.model_protocol.is_some() {
                crate::agent::MAX_CONTENT
            } else {
                1024 * 1024
            }),
            recorder,
            decoder,
            stream_end: false,
            failed,
            start: None,
            line_has_bytes: false,
            skip_lf: false,
            model,
            context: message.clone(),
        }
    }
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.failed {
            return;
        }
        let mut decoder = self.decoder.take();
        for chunk in bytes.chunks(8192) {
            if let Some(decoder) = &mut decoder {
                let mut ended = self.stream_end;
                if let Err(error) = decoder.feed(chunk, &mut ended, |bytes| self.parsed(bytes)) {
                    self.recorder.error(&error);
                    if let Some(model) = &self.model {
                        self.context.semantic(model.lock().unwrap().failure(&error));
                    }
                    self.failed = true;
                    break;
                }
                self.stream_end = ended;
            } else {
                self.parsed(chunk);
            }
        }
        self.decoder = decoder;
    }
    fn parsed(&mut self, bytes: &[u8]) {
        let now = crate::proxy::http::now();
        // Feed the library at line boundaries solely to timestamp each block's
        // first bytes. The library still owns SSE fields, UTF-8 and dispatch.
        for piece in bytes.split_inclusive(|byte| matches!(byte, b'\r' | b'\n')) {
            if self.skip_lf && piece == b"\n" {
                self.parser.feed(piece);
                self.skip_lf = false;
                continue;
            }
            self.skip_lf = false;
            let terminated = piece
                .last()
                .is_some_and(|byte| matches!(byte, b'\r' | b'\n'));
            let empty_line = terminated && piece.len() == 1 && !self.line_has_bytes;
            self.parse_piece(piece, now);
            if terminated {
                self.line_has_bytes = false;
                self.skip_lf = piece.last() == Some(&b'\r');
                if empty_line {
                    self.start = None;
                }
            } else {
                self.line_has_bytes = true;
            }
        }
    }
    fn parse_piece(&mut self, bytes: &[u8], now: u128) {
        let started = *self.start.get_or_insert(now);
        let before = self.parser.overflows();
        self.parser.feed(bytes);
        if self.parser.overflows() != before {
            if let Some(model) = &self.model {
                self.context.semantic(model.lock().unwrap().failure(&format!(
                    "model SSE block exceeded {} MiB; complete tool evidence is unavailable",
                    agenttomo_core::protocol::MAX_CONTENT_MIB
                )));
            }
            self.recorder.error(
                "SSE block exceeded the configured parser limit; skipped until the next event",
            );
            self.start = None;
        }
        while let Some(event) = self.parser.next_event() {
            if let Some(model) = &self.model {
                let stream_event = StreamEvent {
                    event: (!event.event.is_empty()).then_some(event.event.as_str()),
                    id: (!event.id.is_empty()).then_some(event.id.as_str()),
                    data: &event.data,
                };
                self.context
                    .semantic(model.lock().unwrap().event(&stream_event));
            }
            let mut prefix = Prefix::new(self.recorder.store.limits.message_bytes as usize);
            prefix.feed(event.data.as_bytes());
            let mut metadata = prefix.metadata();
            metadata["kind"] = "event".into();
            metadata["event"] = event.event.chars().take(1024).collect::<String>().into();
            metadata["event_id"] = event.id.chars().take(1024).collect::<String>().into();
            metadata["metadata_truncated"] =
                (event.event.chars().count() > 1024 || event.id.chars().count() > 1024).into();
            metadata["retry_ms"] = json!(event.retry.map(|duration| duration.as_millis()));
            metadata["started_unix_ns"] = json!(started);
            metadata["completed_unix_ns"] = json!(now);
            metadata["start_source"] = "proxy_body_chunk".into();
            metadata["complete"] = true.into();
            self.recorder.record(metadata, prefix.bytes);
        }
    }
    pub fn finish(&mut self, complete: bool) {
        let truncated = self.decoder.is_some() && !self.stream_end && !self.failed && complete;
        if truncated {
            self.recorder.error("incomplete compressed SSE stream");
        }
        if let Some(model) = &self.model
            && !self.failed
        {
            let events = if truncated {
                model
                    .lock()
                    .unwrap()
                    .failure("incomplete compressed SSE stream")
            } else {
                model.lock().unwrap().finish_response(complete)
            };
            self.context.semantic(events);
        }
        self.parser.finish();
    }
}

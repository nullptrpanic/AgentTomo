//! Bounded WebSocket permessage-deflate inflate helper; SSE streaming
//! decompression lives in [`agenttomo_core::content_encoding::SseDecoder`].
use flate2::Decompress;

pub(super) fn feed(
    decoder: &mut Decompress,
    bytes: &[u8],
    emit: &mut impl FnMut(&[u8]),
) -> Result<(), String> {
    let mut produced = 0;
    let (consumed, _) =
        agenttomo_core::content_encoding::inflate_chunk(decoder, bytes, &mut produced, emit)?;
    if consumed != bytes.len() {
        return Err("unexpected trailing compressed data".into());
    }
    Ok(())
}

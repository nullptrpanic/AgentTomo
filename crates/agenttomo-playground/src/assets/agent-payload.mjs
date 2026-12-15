// The bridge buffers at most 32 MiB per read. Larger stored JSON is downloaded
// on demand, without parsing it or feeding it to Markdown/DOM rendering.
const chunkBytes = 32 * 1024 * 1024;
const maxBytes = 128 * 1024 * 1024;
export const displayLimit = "Saved content exceeds the 32 MiB display limit.";

function validRange(ref) {
  return ref?.status === "complete" && Number.isSafeInteger(ref.offset) && ref.offset >= 0
    && Number.isSafeInteger(ref.captured_bytes) && ref.captured_bytes > 0 && ref.captured_bytes <= maxBytes
    && Number.isSafeInteger(ref.offset + ref.captured_bytes);
}

export function downloadOnly(ref) {
  return validRange(ref) && ref.captured_bytes > chunkBytes;
}

export async function loadAgentPayload(target, token, ref, signal, download = false) {
  if (ref?.status === "inline") return ref.value;
  if (!validRange(ref)) throw new Error("Invalid semantic payload reference");
  if (!download && downloadOnly(ref)) throw new Error(displayLimit);
  const parts = [];
  for (let position = 0; position < ref.captured_bytes; position += chunkBytes) {
    signal?.throwIfAborted();
    const length = Math.min(chunkBytes, ref.captured_bytes - position);
    const url = new URL(target);
    url.searchParams.set("offset", ref.offset + position);
    url.searchParams.set("length", length);
    const response = await fetch(url, { headers: {Authorization: `Bearer ${token}`}, signal, cache: "no-store" });
    if (!response.ok) throw new Error(`Complete content unavailable (HTTP ${response.status})`);
    signal?.throwIfAborted();
    const part = await response.blob();
    if (part.size !== length) throw new Error("Payload length does not match the event");
    parts.push(part);
  }
  signal?.throwIfAborted();
  if (download) return new Blob(parts, {type: "application/json"});
  const bytes = await parts[0].arrayBuffer();
  signal?.throwIfAborted();
  return JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(bytes));
}

export function payloadDownload(ref, load, signal) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "agent-payload-download";
  button.textContent = "Download full JSON";
  let active;
  signal?.addEventListener("abort", () => active?.abort(), {once: true});
  button.addEventListener("click", async () => {
    if (active) { active.abort(); return; }
    if (signal?.aborted) return;
    active = new AbortController();
    button.textContent = "Cancel download";
    try {
      const blob = await load(ref, active.signal, true);
      active.signal.throwIfAborted();
      if (!button.isConnected) return;
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = `agent-payload-${ref.offset}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      button.textContent = "Download full JSON";
    } catch (error) {
      button.textContent = active.signal.aborted ? "Download full JSON" : `${error.message} · Retry download`;
    } finally {
      active = null;
    }
  });
  return button;
}

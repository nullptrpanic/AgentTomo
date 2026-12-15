// Agent semantics are projected separately from process and resource records.
import { orderByStart } from "./event-time.mjs";

const toMillis = raw => Number.isFinite(raw) ? raw / 1e6 : NaN;

export const capturedTime = event =>
  Number.isFinite(event?.timestamp)
    ? event.timestamp
    : toMillis(event?.data?.captured_unix_ns ?? event?.observed_unix_ns);

export function elapsedTime(task, start, end = task.finished) {
  const began = capturedTime(start);
  const finished = capturedTime(end);
  const localEnd = task.endedAt ?? Date.now();
  if (!Number.isFinite(began)) return localEnd - task.queuedAt;
  if (Number.isFinite(finished)) return finished - began;
  if (!Number.isFinite(task.clockOffset)) return localEnd - task.queuedAt;
  return localEnd + task.clockOffset - began;
}

export function orderedRounds(task) {
  return orderByStart(task.rounds.map(round => ({
    event: round.request || round.started || round.first,
    id: round.first?.sequence || 0,
    round,
  }))).map(entry => entry.round);
}

export function isFinalMessage(task, message) {
  if (message.kind === "final") return true;
  if (message.kind === "intermediate") return false;
  const last = task.timeline.at(-1);
  return task.state === "completed" && last?.type === "message" && last.id === message.id;
}

function messageKind(data) {
  return ["final", "intermediate"].includes(data.message_kind) ? data.message_kind : "unknown";
}

function finishMessage(message, event) {
  const d = event.data;
  const inline = d.payload?.status === "inline" ? d.payload.value : !d.payload ? d.text : undefined;
  if (typeof inline === "string") {
    message.text = inline;
    message.partial = false;
    message.captureError = null;
  } else {
    // A v2 preview is only a prefix. Serialized JSON byte counts cannot prove
    // that the streamed text is complete (quotes and escapes count too).
    if (typeof d.preview === "string" && !message.text.startsWith(d.preview)) message.text = d.preview;
    message.partial = true;
    message.captureError = d.payload?.status === "complete" ? null : d.payload?.error || "Complete payload unavailable";
  }
  message.kind = messageKind(d);
  message.event = event;
  message.complete = true;
}

function progress(task, phase) {
  task.phase = phase;
  task.activeDiagnostic = null;
}

export class AgentModel {
  constructor() { this.name = "Agent"; this.sessions = new Map(); this.tasks = new Map(); this.runningTasks = new Set(); this.tools = new Map(); this.bindings = new Map(); }
  session(id) {
    if (!this.sessions.has(id)) {
      this.sessions.set(id, { id, tasks: new Map(), taskIds: [], activity: 0 });
    }
    return this.sessions.get(id);
  }
  task(id) {
    if (!this.tasks.has(id)) {
      const task = {
        id, sessionId: null, prompt: "", state: "running", sourceMode: null, conversationId: null, resetBefore: false, resetAfter: false,
        phase: `Starting ${this.name}`, queuedAt: Date.now(), activity: 0,
        timeline: [], rounds: [], stepsById: new Map(), messages: new Map(), tools: new Map(), errors: [], current: null,
      };
      this.tasks.set(id, task);
      this.runningTasks.add(task);
    }
    return this.tasks.get(id);
  }
  add(event) {
    const d = event.data || {};
    if (d.agent && Number.isSafeInteger(d.process_instance_id)) {
      this.bindings.delete(d.process_instance_id);
      this.bindings.set(d.process_instance_id, d.agent);
      if (this.bindings.size > 2048) this.bindings.delete(this.bindings.keys().next().value);
    }
    if (!event.kind.startsWith("agent.") || !d.task_id) return;
    const task = this.task(d.task_id);
    if (typeof d.session_id === "string" && d.session_id) {
      task.sessionId = d.session_id;
      const session = this.session(d.session_id);
      if (!session.tasks.has(task.id)) {
        session.tasks.set(task.id, task);
        session.taskIds.push(task.id);
      }
      session.activity = Math.max(session.activity, event.sequence || 0);
    }
    const observed = Number.isFinite(event.timestamp)
      ? event.timestamp
      : toMillis(event.observed_unix_ns ?? d.captured_unix_ns);
    if (task.state === "running" && !task.finished && Number.isFinite(observed)) {
      // A replayed or delayed event must not rewind the live clock.
      task.clockOffset = Math.max(task.clockOffset ?? -Infinity, observed - Date.now());
    }
    task.activity = Math.max(task.activity, event.sequence || 0);
    if (event.kind === "agent.task.diagnostic" && !d.error) {
      if (d.phase === "started") {
        task.resetBefore = d.context_reset === true;
        task.conversationId = d.conversation_id || task.conversationId;
      }
      if (d.phase === "finished") task.resetAfter = d.context_reset === true;
    }
    if (event.kind === "agent.task.started") {
      task.resetBefore ||= d.context_reset === true;
      task.prompt = d.prompt;
      task.sourceMode = d.source_mode || task.sourceMode;
      task.conversationId = d.conversation_id || task.conversationId;
      task.started = event;
      if (!task.finished && task.state === "running") {
        task.endedAt = undefined;
        this.runningTasks.add(task);
        progress(task, "Connecting to model");
      }
    }
    if (event.kind === "agent.task.finished") {
      task.state = ["completed", "failed", "cancelled"].includes(d.status) ? d.status : "failed";
      task.finished = event;
    }
    if (event.kind === "agent.task.rejected") {
      task.state = d.status === "cancelled" ? "cancelled" : "rejected";
      task.finished = event;
    }
    if (task.finished === event) task.resetAfter ||= d.context_reset === true;
    if (task.state !== "running") {
      task.endedAt ??= Date.now();
      this.runningTasks.delete(task);
    }
    if (d.error && task.state !== "cancelled" && ["agent.task.diagnostic", "agent.task.finished", "agent.task.rejected", "agent.capture.error"].includes(event.kind) && task.errors.at(-1)?.data.error !== d.error) {
      task.errors.push(event);
    }
    if (d.error && task.state === "running" && ["agent.task.diagnostic", "agent.capture.error"].includes(event.kind)) {
      task.activeDiagnostic = event;
      if (event.kind === "agent.task.diagnostic") task.phase = /reconnect|retry/i.test(d.error) ? "Retrying connection" : `${this.name} reported a problem`;
    }
    if (event.kind === "agent.model.request") {
      const round = this.round(task, event);
      round.request = event;
      task.current = round;
      progress(task, round.stepKind === "agent" ? "Waiting for agent" : "Waiting for model");
    }
    if (event.kind === "agent.model.started") {
      const round = this.round(task, event);
      round.started = event;
      round.responseId = d.response_id;
      progress(task, "Receiving model response");
    }
    if (event.kind === "agent.model.complete") {
      const round = this.round(task, event);
      round.complete = event;
      if (d.usage) round.usage = d.usage;
      if (task.activeDiagnostic && d.status === "completed") progress(task, "Model response received");
    }
    if (event.kind === "agent.reasoning") {
      const round = this.round(task, event);
      const id = d.item_id || `reasoning-${event.sequence}`;
      round.reasoning.set(id, { id, preview: d.preview || "", event, activity: event.sequence || 0 });
    }
    if (event.kind.startsWith("agent.tool.")) {
      const id = d.tool_call_id;
      if (!id) return;
      let tool = this.tools.get(id);
      if (!tool) {
        tool = { id, taskId: task.id, name: d.name || "Tool call", external: d.external_call_id, started: event };
        this.tools.set(id, tool); task.tools.set(id, tool);
        task.timeline.push({ type: "tool", id });
      }
      if (d.name) tool.name = d.name;
      if (d.external_call_id) tool.external = d.external_call_id;
      tool.activity = Math.max(tool.activity || 0, event.sequence || 0);
      progress(task, event.kind === "agent.tool.result" ? "Waiting for model" : `Running ${tool.name}`);
      if (event.kind === "agent.tool.call") tool.arguments = event;
      if (event.kind === "agent.tool.result") tool.output = event;
      if (event.kind !== "agent.tool.result") {
        this.round(task, event).tools.set(id, tool);
      }
    }
    if (event.kind === "agent.message.delta" || event.kind === "agent.message") {
      const id = d.item_id || `message-${d.step_id || event.sequence}`;
      progress(task, "Receiving reply");
      let message = task.messages.get(id);
      if (!message) {
        message = { id, text: "", kind: messageKind(d), event, started: event };
        task.timeline.push({ type: "message", id });
      }
      if (event.kind === "agent.message.delta") {
        if (!message.complete && !message.deltaGap) message.text += d.delta || "";
        if (d.delta_truncated) message.deltaGap = true;
      } else finishMessage(message, event);
      task.messages.set(id, message);
      message.activity = Math.max(message.activity || 0, event.sequence || 0);
      this.round(task, event).messages.set(id, message);
    }
  }
  round(task, event) {
    const d = event.data || {};
    const stepId = typeof d.step_id === "string" && d.step_id ? d.step_id : null;
    let round = stepId ? task.stepsById.get(stepId) : task.current;
    if (!round) round = this.newRound(task, event, stepId);
    if (d.step_kind) round.stepKind = d.step_kind;
    if (d.transport_request_id !== undefined) round.transportRequestId = d.transport_request_id;
    round.activity = Math.max(round.activity || 0, event.sequence || 0);
    return round;
  }
  newRound(task, event, stepId = null) {
    const d = event.data || {};
    const id = stepId || `round-${event.sequence}`;
    const round = {
      id,
      stepId,
      stepKind: d.step_kind || "llm",
      transportRequestId: d.transport_request_id,
      first: event,
      responseId: d.response_id,
      usage: null,
      reasoning: new Map(),
      tools: new Map(),
      messages: new Map(),
    };
    task.rounds.push(round);
    if (stepId) task.stepsById.set(stepId, round);
    task.current = round;
    return round;
  }
  end() {
    for (const task of this.runningTasks) if (task.state === "running") {
      task.state = "interrupted"; task.endedAt = Date.now();
    }
    this.runningTasks.clear();
  }
}

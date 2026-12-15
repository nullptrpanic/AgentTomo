import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { AgentView } from "../src/assets/agent-view.mjs";
import { AgentModel, capturedTime, elapsedTime, isFinalMessage } from "../src/assets/agent-model.mjs";

// Generated with EventRecord::model. The Rust asset test checks the wire shape.
const [delta, unavailable, stored] = JSON.parse(readFileSync(new URL("./fixtures/message-v2.json", import.meta.url), "utf8"));
const expand = (event, fields) => ({ ...event, data: { ...event.data, ...fields } });

test("live and interrupted durations stay on the server timeline when browser clocks differ", t => {
  let local = 10_000_000;
  t.mock.method(Date, "now", () => local);
  for (const skew of [-3_600_000, 3_600_000]) {
    const model = new AgentModel();
    const remote = local + skew;
    const add = (kind, at, fields = {}) => model.add({
      kind,
      observed_unix_ns: at * 1e6,
      data: { session_id: "s", task_id: "t", step_id: "step-1", captured_unix_ns: at * 1e6, ...fields },
    });
    add("agent.task.started", remote, { source_mode: "box", prompt: "test" });
    const task = model.task("t");
    local += 300;
    add("agent.tool.call", remote + 300, { tool_call_id: "tool", external_call_id: "ext-1" });
    const tool = task.tools.get("tool");
    local += 900;
    assert.equal(elapsedTime(task, task.started), 1200);
    assert.equal(elapsedTime(task, tool.started), 900);
    model.end();
    local += 50_000;
    assert.equal(elapsedTime(task, tool.started), 900);
  }
});

test("completion keeps the streamed answer when full payload is unavailable and flags delta gaps", () => {
  const model = new AgentModel();
  const prefix = unavailable.data.preview.repeat(4096), answer = prefix + " — the ending";
  const add = (kind, data) => model.add({ kind, data: { task_id: "t", step_id: "step-1", item_id: "m", ...data } });
  model.add(expand(delta, { delta: answer }));
  model.add(expand(unavailable, { preview: prefix }));
  assert.equal(model.task("t").messages.get("m").text, answer);
  assert.equal(model.task("t").messages.get("m").partial, true);
  assert.equal(model.task("t").messages.get("m").captureError, "budget exhausted");
  add("agent.message", { message_kind: "final", preview: "文", payload: {status: "inline", value: "文"} });
  assert.equal(model.task("t").messages.get("m").text, "文", "a shorter authoritative answer wins");

  add("agent.message.delta", { item_id: "gap", delta: prefix, delta_truncated: true });
  add("agent.message.delta", { item_id: "gap", delta: "tail after the gap" });
  add("agent.message", {
    item_id: "gap",
    message_kind: "final",
    preview: prefix,
    payload: { status: "unavailable", error: "budget exhausted" },
  });
  const incomplete = model.task("t").messages.get("gap");
  assert.equal(incomplete.text, prefix);
  assert.equal(incomplete.partial, true);
  assert.equal(incomplete.captureError, "budget exhausted");
});

test("a retry diagnostic becomes historical when a later attempt makes progress", () => {
  const model = new AgentModel();
  const add = (kind, data = {}) => model.add({ kind, data: { task_id: "t", step_id: "step-1", ...data } });
  const task = model.task("t");
  add("agent.task.diagnostic", { error: "Reconnecting 1/5" });
  assert.equal(task.activeDiagnostic?.data.error, "Reconnecting 1/5");
  add("agent.model.request");
  assert.equal(task.phase, "Waiting for model");
  assert.equal(task.activeDiagnostic, null);
  assert.equal(task.errors.length, 1);
  add("agent.task.diagnostic", { error: "Runtime stopped responding" });
  assert.equal(task.phase, "Agent reported a problem");
  add("agent.tool.call", { tool_call_id: "tool", name: "shell" });
  assert.equal(task.phase, "Running shell");
  assert.equal(task.activeDiagnostic, null);
});

test("normalized message kinds govern final placement without reading raw phase", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data = {}) => model.add({ kind, sequence: ++sequence, data: { task_id: "t", step_id: "step-1", ...data } });
  add("agent.message.delta", { item_id: "answer", delta: "Answer" });
  const message = model.task("t").messages.get("answer");
  assert.equal(isFinalMessage(model.task("t"), message), false);
  add("agent.message", { item_id: "answer", message_kind: "final", phase: "commentary", preview: "Full answer" });
  assert.equal(model.task("t").messages.get("answer"), message, "completion updates the existing entry");
  assert.equal(isFinalMessage(model.task("t"), message), true);
  assert.equal(message.event.data.phase, "commentary", "raw protocol evidence is retained");
  add("agent.message", { item_id: "progress", message_kind: "intermediate", phase: "final_answer", preview: "Progress" });
  add("agent.task.finished", { status: "completed" });
  assert.equal(isFinalMessage(model.task("t"), model.task("t").messages.get("progress")), false);
});

test("unknown message semantics use the completed-task fallback without guessing during execution", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data = {}) => model.add({ kind, sequence: ++sequence, data: { task_id: "t", step_id: "step-1", ...data } });
  add("agent.message", { item_id: "answer", message_kind: "unknown", phase: "final_answer", preview: "Reply" });
  const task = model.task("t"), message = task.messages.get("answer");
  assert.equal(isFinalMessage(task, message), false, "unknown does not read raw phase");
  add("agent.task.finished", { status: "completed" });
  assert.equal(isFinalMessage(task, message), true);
  add("agent.tool.call", { tool_call_id: "later-tool", name: "shell" });
  assert.equal(isFinalMessage(task, message), false, "a later tool means this was not the last answer");
  add("agent.message", { item_id: "later", message_kind: "unknown", preview: "Later reply" });
  add("agent.task.finished", { status: "cancelled" });
  assert.equal(isFinalMessage(task, task.messages.get("later")), false, "interruption cannot imply a final answer");
});

test("chat keeps first-observed message and tool order while later updates reuse their entries", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data = {}) => model.add({ kind, sequence: ++sequence, data: { task_id: "t", step_id: "step-1", ...data } });
  add("agent.message.delta", { item_id: "before", delta: "Checking" });
  add("agent.tool.started", { tool_call_id: "tool", external_call_id: "call_1", name: "shell" });
  add("agent.message.delta", { item_id: "after", delta: "Result" });
  add("agent.tool.call", { tool_call_id: "tool", payload: { status: "complete" } });
  add("agent.tool.result", { tool_call_id: "tool", step_id: "step-2", preview: "done" });
  add("agent.message", { item_id: "before", message_kind: "intermediate", preview: "Checking now" });
  assert.deepEqual(model.task("t").timeline, [{ type: "message", id: "before" }, { type: "tool", id: "tool" }, { type: "message", id: "after" }]);
  assert.equal(model.task("t").messages.get("before").text, "Checking now");
  assert.equal(model.tools.get("tool").external, "call_1");
  assert.equal(model.tools.get("tool").output.data.preview, "done");
});

test("a task exposes source mode, conversation id, step kind, reasoning and usage", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data = {}) => model.add({ kind, sequence: ++sequence, data: { task_id: "t", ...data } });
  add("agent.task.started", { prompt: "Test", source_mode: "http", conversation_id: "conv-1" });
  const task = model.task("t");
  assert.equal(task.sourceMode, "http");
  assert.equal(task.conversationId, "conv-1");
  assert.equal(task.phase, "Connecting to model");
  add("agent.model.request", { step_id: "step-http-1", step_kind: "agent" });
  assert.equal(task.phase, "Waiting for agent");
  assert.equal(task.rounds[0].stepKind, "agent");
  add("agent.reasoning", { step_id: "step-http-1", item_id: "rs-1", preview: "Checking input" });
  assert.equal(task.rounds[0].reasoning.get("rs-1").preview, "Checking input");
  add("agent.model.complete", {
    step_id: "step-http-1",
    status: "completed",
    usage: { input_tokens: 10, output_tokens: 5, total_tokens: 15 },
  });
  assert.deepEqual(task.rounds[0].usage, { input_tokens: 10, output_tokens: 5, total_tokens: 15 });
  add("agent.tool.call", { step_id: "step-http-1", tool_call_id: "tool", name: "exec" });
  assert.equal(task.phase, "Running exec");
  add("agent.message.delta", { step_id: "step-http-2", item_id: "message", delta: "Hello" });
  assert.equal(task.phase, "Receiving reply");
});

test("live runtime errors are retained once and canonical task status drives terminal state", () => {
  const model = new AgentModel();
  model.add({ kind: "agent.task.diagnostic", sequence: 1, data: { task_id: "t", error: "Reconnecting 1/5. HTTP 401 Unauthorized" } });
  assert.equal(model.task("t").errors.length, 1);
  assert.equal(model.task("t").state, "running");
  model.add({ kind: "agent.task.finished", sequence: 2, data: { task_id: "t", status: "failed", error: "Reconnecting 1/5. HTTP 401 Unauthorized" } });
  assert.equal(model.task("t").errors.length, 1);
  assert.equal(model.task("t").state, "failed");
  model.add({ kind: "agent.task.rejected", sequence: 3, data: { task_id: "r", status: "cancelled", error: "stopped" } });
  assert.equal(model.task("r").state, "cancelled");
});

test("one model tool has complete arguments and result while resources retain process binding", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data) => model.add({ kind, sequence: ++sequence, data: { task_id: "t", ...data } });
  add("agent.model.request", { step_id: "step-1", transport_request_id: 1 });
  add("agent.tool.started", { step_id: "step-1", tool_call_id: "tool1", name: "exec" });
  add("agent.tool.call", { step_id: "step-1", tool_call_id: "tool1", payload: { offset: 0, captured_bytes: 100000, status: "complete" } });
  add("process.exec", { pid: 35, process_instance_id: 5, agent: { session_id: "s", task_id: "t", tool_call_id: "tool1", association: "inferred_active_call" } });
  add("agent.model.request", { step_id: "step-2", transport_request_id: 2 });
  add("agent.tool.result", { step_id: "step-2", tool_call_id: "tool1", payload: { offset: 100000, captured_bytes: 200000, status: "complete" } });
  assert.equal(model.tools.size, 1);
  assert.equal(model.tools.get("tool1").arguments.data.payload.captured_bytes, 100000);
  assert.equal(model.tools.get("tool1").output.data.payload.captured_bytes, 200000);
  assert.equal(model.tasks.get("t").rounds[0].tools.size, 1);
  assert.equal(model.tasks.get("t").rounds[1].tools.size, 0);
  assert.equal(model.bindings.get(5).tool_call_id, "tool1");
});

test("out-of-order results and parallel tools keep separate stable nodes", () => {
  const model = new AgentModel();
  for (const [index, id] of ["a", "b"].entries()) {
    model.add({ kind: "agent.tool.result", sequence: index, data: { task_id: "t", tool_call_id: id, preview: id } });
  }
  model.add({ kind: "agent.tool.call", sequence: 3, data: { task_id: "t", step_id: "step-1", tool_call_id: "a", name: "shell" } });
  assert.equal(model.tools.get("a").output.data.preview, "a");
  assert.equal(model.tools.get("a").name, "shell");
  assert.equal(model.tools.size, 2);
});

test("session completion marks unfinished tasks as interrupted", () => {
  const model = new AgentModel();
  model.task("running");
  model.task("completed").state = "completed";
  model.end();
  assert.equal(model.task("running").state, "interrupted");
  assert.equal(model.task("completed").state, "completed");
});

test("explicit step_id isolates overlapping and multi-turn WebSocket steps deterministically", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data) => model.add({ kind, sequence: ++sequence, data: { task_id: "t", transport_request_id: 28, ...data } });
  add("agent.model.request", { step_id: "step-28-1" });
  add("agent.model.started", { step_id: "step-28-1", response_id: "a" });
  add("agent.model.request", { step_id: "step-28-2" });
  add("agent.model.started", { step_id: "step-28-2", response_id: "b" });
  add("agent.tool.call", { step_id: "step-28-1", response_id: "a", tool_call_id: "tool-a", name: "exec" });
  add("agent.tool.call", { step_id: "step-28-2", response_id: "b", tool_call_id: "tool-b", name: "exec" });
  assert.deepEqual([...model.tasks.get("t").rounds[0].tools.keys()], ["tool-a"]);
  assert.deepEqual([...model.tasks.get("t").rounds[1].tools.keys()], ["tool-b"]);
});

test("null timestamps stay unknown and late started events do not revive finished tasks", () => {
  assert.equal(Number.isNaN(capturedTime({ observed_unix_ns: null, data: { captured_unix_ns: null } })), true);
  const model = new AgentModel();
  model.add({ kind: "agent.task.finished", sequence: 2, observed_unix_ns: null, data: { task_id: "t", status: "completed" } });
  model.add({ kind: "agent.task.started", sequence: 1, observed_unix_ns: null, data: { task_id: "t", prompt: "Late start" } });
  const task = model.task("t");
  assert.equal(task.state, "completed");
  assert.equal(task.prompt, "Late start");
  assert.equal(model.runningTasks.size, 0);
  assert.equal(task.clockOffset, undefined);
});

test("canonical agenttomo-http MA-Infra / AgentKit trajectories render with full tool pairing, reasoning, usage, and final answer", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data = {}) => model.add({
    schema_version: 2,
    sequence: ++sequence,
    source: "http_client",
    category: "agent",
    kind,
    observed_unix_ns: sequence * 1_000_000,
    data: {
      session_id: "http-sess-1",
      task_id: "task-1",
      captured_unix_ns: sequence * 1_000_000,
      ...data,
    },
  });

  add("agent.task.started", {
    source_mode: "http",
    prompt: "Check environment",
    conversation_id: "ses_ma_1",
  });
  add("agent.model.request", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    transport_request_id: 1,
    stream: false,
  });
  add("agent.model.started", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    response_id: "step-1",
    status: "running",
    status_code: 200,
  });
  add("agent.reasoning", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    item_id: "ev_1",
    preview: "Inspecting host identity",
  });
  add("agent.tool.started", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    tool_call_id: "tool-1",
    external_call_id: "step-1-tool-1",
    name: "Execute",
    tool_type: "function_call",
    execution: "provider_or_native",
    visibility: "model_output",
  });
  add("agent.tool.call", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    tool_call_id: "tool-1",
    external_call_id: "step-1-tool-1",
    name: "Execute",
    tool_type: "function_call",
    execution: "provider_or_native",
    visibility: "model_output",
    preview: "Structured content",
    payload: { status: "complete", offset: 0, captured_bytes: 18, encoding: "json" },
  });
  add("agent.tool.result", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    tool_call_id: "tool-1",
    external_call_id: "step-1-tool-1",
    name: "Execute",
    tool_type: "function_call",
    execution: "provider_or_native",
    visibility: "model_output",
    preview: "Structured content",
    payload: { status: "complete", offset: 18, captured_bytes: 22, encoding: "json" },
  });
  add("agent.message", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    item_id: "ev_4",
    role: "assistant",
    message_kind: "unknown",
    preview: "Running on Linux.",
    payload: { status: "complete", offset: 40, captured_bytes: 19, encoding: "json" },
  });
  add("agent.model.complete", {
    protocol: "volcengine.ma_infra",
    step_id: "step-1",
    step_kind: "agent",
    status: "completed",
    status_code: 200,
    usage: { input_tokens: 11, output_tokens: 7, total_tokens: 18 },
  });
  add("agent.task.finished", {
    status: "completed",
  });

  const task = model.task("task-1");
  assert.equal(task.sourceMode, "http");
  assert.equal(task.conversationId, "ses_ma_1");
  assert.equal(task.state, "completed");
  assert.equal(task.rounds.length, 1);
  assert.equal(task.rounds[0].stepKind, "agent");
  assert.equal(task.rounds[0].reasoning.get("ev_1").preview, "Inspecting host identity");
  assert.deepEqual(task.rounds[0].usage, { input_tokens: 11, output_tokens: 7, total_tokens: 18 });
  assert.equal(model.tools.size, 1);
  const tool = model.tools.get("tool-1");
  assert.equal(tool.name, "Execute");
  assert.equal(tool.external, "step-1-tool-1");
  assert.equal(tool.arguments.data.payload.captured_bytes, 18);
  assert.equal(tool.output.data.payload.captured_bytes, 22);
  const msg = task.messages.get("ev_4");
  assert.equal(msg.text, "Running on Linux.");
  assert.equal(isFinalMessage(task, msg), true);
  assert.equal(task.sessionId, "http-sess-1");
  assert.deepEqual(model.sessions.get("http-sess-1").taskIds, ["task-1"]);
});

test("three-tier session -> task -> step hierarchy isolates multi-session box and managed-agent runs", () => {
  const model = new AgentModel();
  let seq = 0;
  const emit = (kind, data) => model.add({ schema_version: 2, sequence: ++seq, kind, data });

  // Session A (self-built box agent): 1 session -> 2 tasks -> task 1 has 2 LLM steps
  emit("agent.task.started", { session_id: "sess_a", task_id: "task_a1", source_mode: "box", prompt: "t1" });
  emit("agent.model.request", { session_id: "sess_a", task_id: "task_a1", step_id: "step_a1_1", step_kind: "llm" });
  emit("agent.model.request", { session_id: "sess_a", task_id: "task_a1", step_id: "step_a1_2", step_kind: "llm" });
  emit("agent.task.finished", { session_id: "sess_a", task_id: "task_a1", status: "completed" });
  emit("agent.task.started", { session_id: "sess_a", task_id: "task_a2", source_mode: "box", prompt: "t2" });
  emit("agent.model.request", { session_id: "sess_a", task_id: "task_a2", step_id: "step_a2_1", step_kind: "llm" });
  emit("agent.task.finished", { session_id: "sess_a", task_id: "task_a2", status: "completed" });

  // Session B (managed HTTP agent): 1 session -> 1 task -> 1 distinct agent step (1:1, task_id != step_id)
  emit("agent.task.started", { session_id: "sess_b", task_id: "task_b1", source_mode: "http", prompt: "m1" });
  emit("agent.model.request", { session_id: "sess_b", task_id: "task_b1", step_id: "step_b1_1", step_kind: "agent" });
  emit("agent.task.finished", { session_id: "sess_b", task_id: "task_b1", status: "completed" });

  assert.equal(model.sessions.size, 2);
  assert.deepEqual(model.sessions.get("sess_a").taskIds, ["task_a1", "task_a2"]);
  assert.deepEqual(model.sessions.get("sess_b").taskIds, ["task_b1"]);
  assert.equal(model.task("task_a1").rounds.length, 2);
  assert.equal(model.task("task_a2").rounds.length, 1);
  const managedTask = model.task("task_b1");
  assert.equal(managedTask.sessionId, "sess_b");
  assert.equal(managedTask.rounds.length, 1);
  assert.equal(managedTask.rounds[0].stepKind, "agent");
  assert.notEqual(managedTask.id, managedTask.rounds[0].stepId);
});


test("context notices distinguish the stopped task from the next conversation", () => {
  const model = new AgentModel();
  const add = (task_id, kind, data) => model.add({ kind, data: { session_id: "s", task_id, ...data } });
  add("a", "agent.task.started", { prompt: "hello" });
  add("a", "agent.task.diagnostic", { phase: "finished", context_reset: true });
  add("a", "agent.task.finished", { status: "cancelled" });
  add("isolated", "agent.task.started", { prompt: "separate" });
  add("isolated", "agent.task.finished", { status: "completed" });
  add("b", "agent.task.started", { prompt: "next" });
  add("b", "agent.task.diagnostic", { phase: "started", context_reset: true, conversation_id: "b" });
  assert.equal(model.task("a").resetAfter, true);
  assert.equal(model.task("b").resetBefore, true);
  assert.equal(model.task("b").conversationId, "b");
  assert.equal(model.task("b").errors.length, 0);
  assert.equal(model.task("isolated").resetBefore, false);
  assert.equal(model.task("isolated").resetAfter, false);
});

test("only successful payload reads make a v2 preview complete", async () => {
  const model = new AgentModel();
  const view = Object.assign(Object.create(AgentView.prototype), {
    model, renderChat() {}, updateControls() {},
    load: async () => { throw Error("recording unavailable"); },
  });
  const add = (kind, data) => view.add({kind, data: {task_id: "t", item_id: "m", ...data}});
  const prefix = stored.data.preview.repeat(4096);
  view.add(expand(delta, { delta: prefix + " streamed" }));
  const payload = { ...stored.data.payload, captured_bytes: Buffer.byteLength(JSON.stringify(prefix + " confirmed")) };
  view.add(expand(stored, { preview: prefix, payload }));
  await new Promise(setImmediate);
  const message = model.task("t").messages.get("m");
  assert.equal(message.text, prefix + " streamed");
  assert.equal(message.partial, true);
  assert.match(message.captureError, /recording unavailable/);
  view.load = async () => prefix + " confirmed";
  view.add(expand(stored, { preview: prefix, payload }));
  await new Promise(setImmediate);
  assert.equal(message.text, prefix + " confirmed");
  assert.equal(message.partial, false);
  assert.equal(message.captureError, null);
  add("agent.message", {text: "inline text"});
  assert.equal(message.text, "inline text");
  assert.equal(message.partial, false);
});

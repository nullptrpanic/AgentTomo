import assert from "node:assert/strict";
import { test } from "node:test";
import { AgentModel, capturedTime, elapsedTime, isFinalMessage } from "../src/assets/agent-model.mjs";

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
  const prefix = "文".repeat(4096), answer = prefix + " — the ending";
  const add = (kind, data) => model.add({ kind, data: { task_id: "t", step_id: "step-1", item_id: "m", ...data } });
  add("agent.message.delta", { delta: answer });
  add("agent.message", {
    message_kind: "final",
    preview: prefix,
    text_bytes: new TextEncoder().encode(answer).length,
    payload: { status: "unavailable" },
  });
  assert.equal(model.task("t").messages.get("m").text, answer);
  add("agent.message", { message_kind: "final", preview: "文", text_bytes: 3 });
  assert.equal(model.task("t").messages.get("m").text, "文", "a shorter authoritative answer wins");

  add("agent.message.delta", { item_id: "gap", delta: prefix, delta_truncated: true });
  add("agent.message.delta", { item_id: "gap", delta: "tail after the gap" });
  add("agent.message", {
    item_id: "gap",
    message_kind: "final",
    preview: prefix,
    text_bytes: 65536,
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
  add("agent.message", { item_id: "answer", message_kind: "final", phase: "commentary", preview: "Full answer", text_bytes: 11 });
  assert.equal(model.task("t").messages.get("answer"), message, "completion updates the existing entry");
  assert.equal(isFinalMessage(model.task("t"), message), true);
  assert.equal(message.event.data.phase, "commentary", "raw protocol evidence is retained");
  add("agent.message", { item_id: "progress", message_kind: "intermediate", phase: "final_answer", preview: "Progress", text_bytes: 8 });
  add("agent.task.finished", { status: "completed", exit_code: 0 });
  assert.equal(isFinalMessage(model.task("t"), model.task("t").messages.get("progress")), false);
});

test("unknown message semantics use the completed-task fallback without guessing during execution", () => {
  const model = new AgentModel();
  let sequence = 0;
  const add = (kind, data = {}) => model.add({ kind, sequence: ++sequence, data: { task_id: "t", step_id: "step-1", ...data } });
  add("agent.message", { item_id: "answer", message_kind: "unknown", phase: "final_answer", preview: "Reply", text_bytes: 5 });
  const task = model.task("t"), message = task.messages.get("answer");
  assert.equal(isFinalMessage(task, message), false, "unknown does not read raw phase");
  add("agent.task.finished", { status: "completed" });
  assert.equal(isFinalMessage(task, message), true);
  add("agent.tool.call", { tool_call_id: "later-tool", name: "shell" });
  assert.equal(isFinalMessage(task, message), false, "a later tool means this was not the last answer");
  add("agent.message", { item_id: "later", message_kind: "unknown", preview: "Later reply", text_bytes: 11 });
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
  add("agent.message", { item_id: "before", message_kind: "intermediate", preview: "Checking now", text_bytes: 12 });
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
  model.add({ kind: "agent.task.finished", sequence: 2, data: { task_id: "t", status: "failed", exit_code: 1, error: "Reconnecting 1/5. HTTP 401 Unauthorized" } });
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
  model.add({ kind: "agent.task.finished", sequence: 2, observed_unix_ns: null, data: { task_id: "t", status: "completed", exit_code: 0 } });
  model.add({ kind: "agent.task.started", sequence: 1, observed_unix_ns: null, data: { task_id: "t", prompt: "Late start" } });
  const task = model.task("t");
  assert.equal(task.state, "completed");
  assert.equal(task.prompt, "Late start");
  assert.equal(model.runningTasks.size, 0);
  assert.equal(task.clockOffset, undefined);
});

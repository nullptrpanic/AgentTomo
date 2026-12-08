import test from "node:test";
import assert from "node:assert/strict";
import { ProcessTree } from "../src/assets/process-tree.mjs";

function feed(tree) {
  let sequence = 0;
  return (kind, data, source = "ptrace") =>
    tree.add({
      schema_version: 2,
      source,
      sequence: ++sequence,
      monotonic_ns: sequence * 1e6,
      kind,
      data,
    });
}

test("native process records build lineage and behavior ownership using only PID", () => {
  const tree = new ProcessTree();
  const add = feed(tree);
  tree.start(35);
  add("process.exec", { pid: 35, process_instance_id: 1, argv: ["curl"] });
  add("file.open", { pid: 35, process_instance_id: 1, path: "/etc/resolv.conf" });
  add("process.fork", {
    pid: 35,
    parent_pid: 35,
    process_instance_id: 1,
    child_pid: 39,
    child_process_instance_id: 2,
  });
  add("process.exec", { pid: 39, process_instance_id: 2, argv: ["worker"] });
  add(
    "network.upstream",
    { pid: 39, process_instance_id: 2, destination: "example:443", status: "connected" },
    "tcp_proxy",
  );
  const view = tree.processView();
  const nodes = [...view.nodes.values()];
  assert.equal(nodes.length, 2);
  const root = nodes.find((n) => n.pid === 35);
  const child = nodes.find((n) => n.pid === 39);
  assert.equal(root.root, true);
  assert.equal(child.parentId, root.id);
  assert.equal(root.name, "curl");
  assert.equal(child.events.at(-1).event.kind, "network.upstream");
  assert.equal(
    view.entries.find((e) => e.event.kind === "process.fork").description,
    "PID 35 → PID 39",
  );
});

test("late proxy records keep their PID lifetime when a later process reuses it", () => {
  const tree = new ProcessTree();
  const add = feed(tree);
  add("process.exec", { pid: 35, process_instance_id: 1, argv: ["first"] });
  add("process.exit", { pid: 35, process_instance_id: 1, exit_code: 0 });
  add("process.exec", { pid: 35, process_instance_id: 2, argv: ["second"] });
  add(
    "network.transfer",
    { pid: 35, process_instance_id: 1, bytes_up: 12, bytes_down: 34 },
    "tcp_proxy",
  );
  const nodes = [...tree.processView().nodes.values()];
  assert.equal(nodes.length, 2);
  assert.equal(nodes.find((n) => n.name === "first").state, "exited");
  assert.equal(nodes.find((n) => n.name === "first").events.at(-1).event.kind, "network.transfer");
  assert.equal(nodes.find((n) => n.name === "second").state, "running");
});

test("exec preserves process identity and elapsed duration without resetting on repeated exec", () => {
  const tree = new ProcessTree();
  const add = feed(tree);
  add("process.exec", { pid: 35, process_instance_id: 1, argv: ["before"] });
  add("process.exec", { pid: 35, process_instance_id: 1, argv: ["after"] });
  add("process.exit", { pid: 35, process_instance_id: 1, exit_code: 7 });
  const nodes = [...tree.processView().nodes.values()];
  assert.equal(nodes.length, 1);
  assert.equal(nodes[0].name, "after");
  assert.equal(nodes[0].startedNs, 1e6);
  assert.equal(nodes[0].endedNs, 3e6);
  assert.equal(nodes[0].exit, "exit 7");
  assert.equal(nodes[0].events[1].description, "before → after");
});

test("reparenting prevents cycles and prunes empty exited previous parents", () => {
  const tree = new ProcessTree(2);
  const add = feed(tree);
  add("process.fork", {
    pid: 10,
    parent_pid: 10,
    process_instance_id: 1,
    child_pid: 11,
    child_process_instance_id: 2,
  });
  add("process.exit", { pid: 10, process_instance_id: 1, exit_code: 0 });
  add("process.fork", {
    pid: 11,
    parent_pid: 11,
    process_instance_id: 2,
    child_pid: 10,
    child_process_instance_id: 1,
  });
  assert.equal(tree.byInstance.get(1).parentId, null, "cycle reparenting must be rejected");
  add("process.exec", { pid: 20, process_instance_id: 3, argv: ["new-parent"] });
  add("process.fork", {
    pid: 20,
    parent_pid: 20,
    process_instance_id: 3,
    child_pid: 11,
    child_process_instance_id: 2,
  });
  assert.equal(tree.byInstance.has(1), false);
  assert.equal(tree.byInstance.get(2).parentId, tree.byInstance.get(3).id);
});

test("mmap summaries distinguish anonymous mappings, files, errors and restarts", () => {
  const tree = new ProcessTree();
  const add = feed(tree);
  add("memory.mmap", {
    pid: 10,
    process_instance_id: 1,
    anonymous: true,
    fd: -1,
    length: 12288,
    offset: 0,
    prot: 3,
    flags: 34,
    mapped_address: "0x20000000000001",
    result: 0,
    duration_ns: 125000,
  });
  add("memory.mmap", {
    pid: 10,
    process_instance_id: 1,
    anonymous: false,
    fd: 4,
    resolved_path: "/tmp/mapped.bin",
    length: 4096,
    offset: 4096,
    prot: 1,
    flags: 2,
    mapped_address: "0x7f1234000000",
    result: 1,
    duration_ns: 2000000,
  });
  add("memory.mmap", {
    pid: 10,
    process_instance_id: 1,
    anonymous: false,
    fd: -1,
    length: 4096,
    offset: 0,
    prot: 1,
    flags: 2,
    mapped_address: null,
    result: -9,
    errno: 9,
  });
  add("memory.mmap", {
    pid: 10,
    process_instance_id: 1,
    anonymous: true,
    length: 4096,
    offset: 0,
    prot: 3,
    flags: 34,
    mapped_address: null,
    result: -512,
    restart: true,
  });
  assert.match(tree.entries[0].description, /mmap.*anonymous.*12288 B.*0x20000000000001.*0\.125 ms/);
  assert.doesNotMatch(tree.entries[0].description, /FD/);
  assert.match(tree.entries[1].description, /\/tmp\/mapped\.bin.*4096 B.*offset 4096.*0x7f1234000000.*2\.000 ms/);
  assert.match(tree.entries[2].description, /FD -1.*errno 9/);
  assert.match(tree.entries[3].description, /interrupted; restart pending/);
});

test("observed HTTP/TLS protocol names enrich only their TCP connection", () => {
  const tree = new ProcessTree();
  const add = feed(tree);
  add("process.exec", { pid: 10, process_instance_id: 1, argv: ["curl"] });
  add(
    "network.upstream",
    { pid: 10, process_instance_id: 1, connection_id: 1, destination: "192.0.2.1:443", status: "connected" },
    "tcp_proxy",
  );
  add(
    "network.upstream",
    { pid: 10, process_instance_id: 1, connection_id: 2, destination: "192.0.2.1:443", status: "connected" },
    "tcp_proxy",
  );
  add("process.exit", { pid: 10, process_instance_id: 1, exit_code: 0 });
  add(
    "network.protocol",
    {
      pid: 10,
      process_instance_id: 1,
      connection_id: 1,
      destination: "192.0.2.1:443",
      protocol: "tls",
      domain: "secure.test",
      domain_source: "tls_sni",
    },
    "tcp_proxy",
  );
  assert.match(tree.entries[1].description, /secure\.test.*192\.0\.2\.1:443/);
  assert.doesNotMatch(tree.entries[2].description, /secure\.test/);
  assert.match(tree.entries[4].description, /tls.*secure\.test.*tls_sni/);
  assert.equal(tree.byInstance.get(1).state, "exited");
  add(
    "network.transfer",
    {
      pid: 10,
      process_instance_id: 1,
      connection_id: 1,
      destination: "192.0.2.1:443",
      status: "closed",
      bytes_up: 12,
      bytes_down: 34,
    },
    "tcp_proxy",
  );
  assert.match(tree.entries[5].description, /secure\.test.*12 B.*34 B/);
  add(
    "network.protocol",
    { pid: 20, process_instance_id: 2, connection_id: 3, protocol: "tls", domain: null, domain_source: "tls_sni" },
    "tcp_proxy",
  );
  assert.equal(tree.byInstance.get(2).state, "unknown");
  assert.match(tree.entries.at(-1).description, /domain unavailable/);
});

test("UDP proxy events and unattributed records render cleanly without reviving exited processes", () => {
  const tree = new ProcessTree();
  const add = feed(tree);
  add("process.exec", { pid: 10, process_instance_id: 1, argv: ["dns-client"] });
  add(
    "network.udp.send",
    { pid: 10, process_instance_id: 1, peer: "192.0.2.1:53", bytes: 29, network_backend: "netfilter_tproxy" },
    "udp_proxy",
  );
  add("process.exit", { pid: 10, process_instance_id: 1, exit_code: 0 });
  add(
    "network.udp.receive",
    { pid: 10, process_instance_id: 1, source: "192.0.2.1:53", bytes: 38, result: 38 },
    "udp_proxy",
  );
  add(
    "network.udp.transfer",
    { socket_id: 7, flow_id: 1, destination: "192.0.2.1:53", packets_up: 1, packets_down: 1, bytes_up: 29, bytes_down: 38 },
    "udp_proxy",
  );
  assert.equal(tree.byInstance.get(1).state, "exited");
  assert.match(tree.entries[1].description, /udp.*192\.0\.2\.1:53.*1 datagram.*29 B/);
  assert.match(tree.entries[3].description, /192\.0\.2\.1:53.*38 B/);
  const unattributed = [...tree.nodes.values()].find((n) => n.pid === null);
  assert.equal(unattributed.name, "Unattributed events");
  assert.equal(unattributed.events.length, 1);
  assert.match(unattributed.events[0].description, /socket 7.*1 datagrams.*29 B/);
});

test("event retention preserves necessary ancestors and reclaims finished leaves", () => {
  const tree = new ProcessTree(3);
  const add = feed(tree);
  add("process.exec", { pid: 10, process_instance_id: 1, argv: ["root"] });
  add("process.fork", {
    pid: 10,
    parent_pid: 10,
    process_instance_id: 1,
    child_pid: 11,
    child_process_instance_id: 2,
  });
  add("process.exit", { pid: 10, process_instance_id: 1, exit_code: 0 });
  const parent = tree.byInstance.get(1);
  add("process.exec", { pid: 11, process_instance_id: 2, argv: ["child"] });
  add("file.open", { pid: 11, process_instance_id: 2, path: "/a", result: 3 });
  add("file.open", { pid: 11, process_instance_id: 2, path: "/b", result: 4 });
  assert.equal(parent.events.length, 0);
  assert.equal(parent.omitted, 3);
  assert.equal(tree.nodes.has(parent.id), true);
  add("process.exit", { pid: 11, process_instance_id: 2, exit_code: 0 });
  add("process.exec", { pid: 20, process_instance_id: 3, argv: ["other"] });
  add("file.open", { pid: 20, process_instance_id: 3, path: "/a", result: 3 });
  add("file.open", { pid: 20, process_instance_id: 3, path: "/b", result: 4 });
  assert.equal(tree.nodes.size, 1);
  assert.equal(tree.byInstance.get(3).pid, 20);
  assert.equal(tree.entries.length, 3);
});

"""Offline AgentKit contract tests against a loopback-only synthetic runtime."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


SCRIPT = Path(__file__).resolve().parents[1] / "agentkit-chat.sh"
KEY = "synthetic-api-key-not-for-output"
SID = "private-session-id"
PRIVATE = "synthetic-private-runtime-field"
SESSION_PATH = "/apps/harness_agent/users/demo/sessions"


def sse(*events):
    return "".join("data: " + json.dumps(event) + "\r\n\r\n" for event in events) + "data: [DONE]\r\n\r\n"


def message(text, **fields):
    return {"author": "agent", "content": {"role": "model", "parts": [{"text": text}]}, **fields}


FRAGMENTED = sse(
    message("earlier planning"),
    {"data": message("part ", partial=True)},
    {"content": {"parts": [{"thought": True, "text": "hidden"}]}, "partial": True},
    message("two", partial=True),
    {"finishReason": "STOP"},
)
INCOMPLETE = sse(message("unsafe to report success", finishReason="MAX_TOKENS"))
TOOL_ONLY = sse({"content": {"parts": [{"text": "planning"}, {"functionCall": {"id": "t", "name": "read"}}]}})
CALL = {"content": {"parts": [{"functionCall": {"id": "t", "name": "read"}}]}}
TOOL_REPLAY = sse(
    CALL, {"content": {"role": "user", "parts": [{"function_response": {"id": "t"}}]}},
    CALL, message("handled", finishReason="STOP"),
)
USER_ECHO = sse(message("answer", finishReason="STOP"), message("echo", author="USER", finishReason="OTHER"))


class Runtime(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, status, body, kind="application/json"):
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Session-Id", "synthetic-routing-id")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/openapi.json":
            self.respond(404, "{}")
        elif self.path == SESSION_PATH + "/" + SID:
            self.respond(*self.server.creation)
        else:
            self.respond(404, "{}")

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("Authorization") != "Bearer " + KEY:
            return self.respond(401, "{}")
        if self.path == SESSION_PATH:
            return self.respond(*self.server.creation)
        if (self.path != "/run_sse" or self.headers.get("X-Session-Id") != "synthetic-routing-id"
                or body.get("sessionId") != SID or body.get("streaming") is not True):
            return self.respond(400, "{}")
        self.server.turns += 1
        self.respond(*self.server.reply, "text/event-stream")


@unittest.skipUnless(shutil.which("curl") and shutil.which("jq"), "requires curl and jq")
class AgentKitChat(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="agentkit-contract-")
        self.addCleanup(self.temp.cleanup)
        self.runtime = ThreadingHTTPServer(("127.0.0.1", 0), Runtime)
        self.addCleanup(self.runtime.server_close)
        self.runtime.creation = (200, json.dumps({"id": SID, "state": {"agentId": "demo"}}))
        self.runtime.reply = (200, FRAGMENTED)
        self.runtime.turns = 0
        thread = threading.Thread(target=self.runtime.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.runtime.shutdown)
        self.url = "http://127.0.0.1:" + str(self.runtime.server_port)

    def invoke(self, args):
        return subprocess.run(args, check=False, capture_output=True, text=True, timeout=8,
                              cwd=self.temp.name, env={**os.environ, "TMPDIR": self.temp.name,
                                                      "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})

    def chat(self, *args):
        return self.invoke(["bash", str(SCRIPT), "--url", self.url, "--key", KEY,
                            "--agent", "demo", *args, "hello"])

    def assert_safe_failure(self, result):
        self.assertNotEqual(result.returncode, 0)
        for value in (KEY, SID, PRIVATE):
            self.assertNotIn(value, result.stderr + result.stdout)
        self.assertLess(len(result.stderr), 512)
        self.assertTrue(result.stderr.strip())

    def test_fragmented_last_reply_supersedes_earlier_text(self):
        result = self.chat()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"session_id={SID}\npart two\n")

    def test_full_text_supersedes_its_deltas_and_ignores_user_frames(self):
        self.runtime.reply = (200, sse(
            message("earlier"), message("duplicate", partial=True),
            message("complete", finish_reason="stop"), message("echo", author="USER"),
        ))
        result = self.chat("--session", SID)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"session_id={SID}\ncomplete\n")

    def test_incomplete_and_error_frames_never_return_prior_success(self):
        for reply in (INCOMPLETE, TOOL_ONLY, sse(message("earlier"), {"error_message": PRIVATE}),
                      sse(message("earlier"), {"error": {"message": KEY}}),
                      "data: " + json.dumps(message("earlier")) + "\n\ndata: {broken " + PRIVATE):
            with self.subTest(reply=reply[:36]):
                self.runtime.reply = (200, reply)
                self.assert_safe_failure(self.chat())

    def test_completed_tool_replays_and_user_frames_do_not_reopen_the_turn(self):
        for reply, expected in ((TOOL_REPLAY, "handled"), (USER_ECHO, "answer")):
            with self.subTest(answer=expected):
                self.runtime.reply = (200, reply)
                result = self.chat()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"session_id={SID}\n{expected}\n")

    def test_binding_failure_protects_state_and_sends_no_turn(self):
        self.runtime.creation = (200, json.dumps({"id": SID, "state": {"agentId": "other", "private": PRIVATE}}))
        self.assert_safe_failure(self.chat())
        self.assertEqual(self.runtime.turns, 0)

    def test_http_errors_are_bounded_and_omit_raw_bodies(self):
        error = (503, json.dumps({"error": KEY, "private": PRIVATE * 500}))
        for phase, args in [("turn", ()), ("create", ()), ("reuse", ("--session", SID))]:
            with self.subTest(phase=phase):
                if phase == "turn":
                    self.runtime.reply = error
                else:
                    self.runtime.creation = error
                result = self.chat(*args)
                self.assert_safe_failure(result)
                self.assertIn("503", result.stderr)

    @unittest.skipUnless(os.environ.get("AGENTTOMO_TEST_CLI"), "set AGENTTOMO_TEST_CLI to the agenttomo-http binary")
    def test_rust_driver_and_script_consume_identical_streams(self):
        target = Path(self.temp.name) / "target.json"
        target.write_text(json.dumps({
            "provider": "agentkit", "base_url": self.url, "api_key": KEY,
            "params": {"agent_id": "demo", "user_id": "demo"},
        }))
        cli = str(Path(os.environ["AGENTTOMO_TEST_CLI"]).resolve())
        for stream, answer in [(FRAGMENTED, "part two"), (INCOMPLETE, None), (TOOL_ONLY, None),
                               (TOOL_REPLAY, "handled"), (USER_ECHO, "answer")]:
            self.runtime.reply = (200, stream)
            rust = self.invoke([cli, "run", "--target", str(target), "--prompt", "hello", "--no-proxy", "--json"])
            shell = self.chat()
            self.assertEqual(rust.returncode == 0, answer is not None, rust.stderr)
            self.assertEqual(shell.returncode == 0, answer is not None, shell.stderr)
            if answer:
                self.assertEqual(json.loads(rust.stdout)["turns"][0]["last_message"], answer)
                self.assertEqual(shell.stdout.splitlines()[-1], answer)

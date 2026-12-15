"""Exercise the embedded relay without Linux namespaces or external connections."""

import contextlib
from concurrent.futures import ThreadPoolExecutor
import errno
import io
from pathlib import Path
import queue
import socket
import struct
import threading
import time
import types
import unittest
from unittest import mock


def load_relay():
    script = Path(__file__).resolve().parents[1] / "secguard.sh"
    source = script.read_text().split("<<'SECGUARD_PYTHON' || :\n", 1)[1]
    source = source.split("\nSECGUARD_PYTHON\n", 1)[0]
    module = types.ModuleType("secguard")
    exec(compile(source, str(script), "exec"), module.__dict__)
    return module


class AcceptedSocket(socket.socket):
    """Emulate Linux SO_ORIGINAL_DST on a real Unix socket pair."""

    def getsockopt(self, level, option, length):
        assert (level, option, length) == (socket.IPPROTO_IP, 80, 16)
        return struct.pack("=H", socket.AF_INET) + struct.pack("!H", 8080) + socket.inet_aton("127.0.0.1") + bytes(8)


class TcpRelayTest(unittest.TestCase):
    def setUp(self):
        self.relay = load_relay()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.errors = self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def pair(self):
        client, peer = socket.socketpair()
        client.settimeout(1)
        return self.stack.enter_context(client), self.stack.enter_context(AcceptedSocket(fileno=peer.detach()))

    def start_forwarding(self):
        client, left = self.pair()
        server, right = self.pair()
        self.stack.enter_context(mock.patch.object(socket, "create_connection", return_value=right))
        worker = threading.Thread(
            target=self.relay.forward_tcp, args=(left, (), ("127.0.0.1", 8080)), kwargs={"idle_timeout": 0.18}, daemon=True)
        worker.start()
        return client, server, worker

    def test_half_close_allows_one_way_activity_longer_than_idle_limit(self):
        client, server, worker = self.start_forwarding()
        client.sendall(b"request")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(server.recv(8), b"request")
        self.assertEqual(server.recv(1), b"")
        for _ in range(6):
            time.sleep(0.04)
            server.sendall(b"x")
            self.assertEqual(client.recv(1), b"x")
        server.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1), b"")
        worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.errors.getvalue(), "")

    def test_nonreading_destination_cannot_hold_worker_forever(self):
        client, _server, worker = self.start_forwarding()
        client.settimeout(0.05)
        with self.assertRaises(socket.timeout):
            client.sendall(bytes(4 * 1024 * 1024))
        worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertIn("idle", self.errors.getvalue())

    def test_simultaneous_large_writes_are_drained_before_propagating_fin(self):
        client, server, worker = self.start_forwarding()
        request = bytes(range(256)) * 8192
        response = request[::-1]

        def send(sock, payload):
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)

        def receive(sock):
            return b"".join(iter(lambda: sock.recv(16384), b""))

        with ThreadPoolExecutor(max_workers=4) as pool:
            writes = [pool.submit(send, client, request), pool.submit(send, server, response)]
            replies = [pool.submit(receive, client), pool.submit(receive, server)]
            for write in writes:
                write.result()
            self.assertEqual([reply.result() for reply in replies], [response, request])
        worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.errors.getvalue(), "")

    def test_admission_is_bounded_and_reclaimed_idle_slot_is_reusable(self):
        first, second, third = self.pair(), self.pair(), self.pair()
        _, upstream = self.pair()
        server, next_upstream = self.pair()
        incoming = queue.Queue()
        incoming.put(first)
        incoming.put(second)
        listener = mock.Mock()
        def accept():
            request = incoming.get(timeout=2)
            if request is None:
                raise OSError(errno.EBADF, "listener closed")
            return request[1], ("127.0.0.1", 5678)

        listener.accept.side_effect = accept
        slots = threading.BoundedSemaphore(1)
        self.stack.enter_context(mock.patch.object(threading, "BoundedSemaphore", return_value=slots))
        self.stack.enter_context(mock.patch.object(socket, "create_connection", side_effect=[upstream, next_upstream]))
        worker = threading.Thread(target=self.relay.serve_tcp, args=(listener, None, 0.24, 0.05), daemon=True)
        worker.start()
        try:
            self.assertEqual(second[0].recv(1), b"")
            self.assertIn("limit", self.errors.getvalue())
            self.assertEqual(first[0].recv(1), b"")
            incoming.put(third)
            third[0].sendall(b"new")
            self.assertEqual(server.recv(3), b"new")
            third[0].shutdown(socket.SHUT_WR)
            server.shutdown(socket.SHUT_WR)
            self.assertEqual(third[0].recv(1), b"")
        finally:
            incoming.put(None)
            for client, _ in (first, second, third):
                client.close()
            upstream.close()
            next_upstream.close()
            worker.join(1)
        self.assertFalse(worker.is_alive())

    def test_thread_start_failure_releases_slot_and_keeps_accepting(self):
        first, second = self.pair(), self.pair()
        listener = mock.Mock()
        listener.accept.side_effect = [(first[1], ()), (second[1], ()), OSError(errno.EBADF, "closed")]
        slots = threading.BoundedSemaphore(1)
        with mock.patch.object(threading, "BoundedSemaphore", return_value=slots), \
             mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("thread unavailable")) as start:
            self.relay.serve_tcp(listener, None)
        self.assertEqual(start.call_count, 2)
        self.assertTrue(slots.acquire(blocking=False))
        self.assertEqual(first[0].recv(1), b"")
        self.assertEqual(second[0].recv(1), b"")
        self.assertIn("thread unavailable", self.errors.getvalue())

    def test_listener_shutdown_surfaces_to_main_loop_and_stops_child(self):
        # Replace the namespace setup and child, leaving the actual supervisor loop intact.
        control, peer = self.pair()
        _, udp = self.pair()
        _, reply = self.pair()
        listener = mock.MagicMock()
        listener.__enter__.return_value = listener
        listener.accept.side_effect = OSError(errno.EBADF, "lost listener")
        child = mock.Mock()
        child.poll.side_effect = [None] * 5 + [0, 0]
        child.wait.return_value = 0
        libc = mock.Mock()
        libc.prctl.return_value = 0
        self.stack.enter_context(mock.patch.object(self.relay.ctypes, "CDLL", return_value=libc))
        self.stack.enter_context(mock.patch.object(self.relay.os, "readlink", return_value="fake-namespace"))
        self.stack.enter_context(mock.patch.object(self.relay.subprocess, "Popen", return_value=child))
        self.stack.enter_context(mock.patch.object(socket, "socketpair", return_value=(control, peer.dup())))
        self.stack.enter_context(mock.patch.object(self.relay, "receive_sockets", return_value=(listener, udp, reply)))
        with self.assertRaisesRegex(RuntimeError, "TCP listener"):
            self.relay.run("direct", "unused")
        child.kill.assert_called_once()

    def test_timeouts_are_configurable_and_reject_invalid_limits(self):
        args = self.relay.parse_args(["--tcp-idle-timeout", "3600", "--tcp-admission-timeout", "0.4", "-c", "true"])
        self.assertEqual((args.tcp_idle_timeout, args.tcp_admission_timeout), (3600, 0.4))
        for invalid in ["0", "-1", "inf", "nan"]:
            with self.subTest(limit=invalid), self.assertRaises(SystemExit):
                self.relay.parse_args(["--tcp-idle-timeout", invalid, "-c", "true"])

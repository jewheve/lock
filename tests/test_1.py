"""Test 1: deny direct IP sockets and relay one loopback TCP exchange.

Run as a regular user with IPv4 loopback and Bubblewrap available.
    /usr/bin/python3 -IBS tests/test_1.py -v

This experiment checks socket creation, byte transfer and orderly shutdown.
The test owns both TCP endpoints. Its timer starts after the reply. It does
not install a firewall, authorize grants or test a stalled relay.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import tempfile
import threading
import time
import unittest


SANDBOX = Path(__file__).resolve().parents[1] / 'sandbox'
BOX = runpy.run_path(str(SANDBOX))
TIMEOUT = 5

CHECK_SOCKETS = r"""
import errno, socket
for family in (socket.AF_INET, socket.AF_INET6):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        try:
            with socket.socket(family, kind):
                raise SystemExit(f"unexpected socket: {family.name} {kind.name}")
        except OSError as exc:
            if exc.errno != errno.EPERM:
                raise
"""

CLIENT = CHECK_SOCKETS + r"""
import os
with open('/in/reply', 'rb', buffering=0) as reply:
    os.write(1, b'PING')
    if reply.read(4) != b'PONG':
        raise SystemExit('wrong reply')
    os.write(1, b'OK')
    if reply.read(1) != b'':
        raise SystemExit('expected EOF')
"""


@contextmanager
def start_client(code, reply=None):
    argv, fds = BOX['build'](['/usr/bin/python3', '-IS', '-c', code], [])
    try:
        if reply is not None:
            # Keep stdin on /dev/null. Only this test exposes a reply FIFO.
            i = argv.index('--remount-ro')
            argv[i:i] = ['--ro-bind', str(reply), '/in/reply']
        client = subprocess.Popen(
            argv, cwd='/', env={'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C'},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=fds, preexec_fn=BOX['prepare_child'])
    finally:
        for fd in fds:
            os.close(fd)
    with client:
        try:
            yield client
        finally:
            # A failed assertion must not leave a client blocked on the FIFO.
            if client.poll() is None:
                client.kill()


def relay_once(endpoint, request, writer, revoked, lifetime):
    # One fixed-size exchange. The client supplies bytes and cannot select a peer.
    with writer, socket.create_connection(endpoint, TIMEOUT) as relay:
        relay.sendall(request)
        with relay.makefile('rb') as stream:
            writer.write(stream.read(4))
        return revoked.wait(lifetime)


class Test1(unittest.TestCase):
    def setUp(self):
        self.listener = socket.socket()
        self.addCleanup(self.listener.close)
        self.listener.settimeout(TIMEOUT)
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.endpoint = self.listener.getsockname()

    def test_host_mode_loopback(self):
        # Control: only explicit host mode shares the system IP network.
        code = """
import socket, sys
with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=2) as s:
    s.sendall(b'PING')
"""
        result = subprocess.run([SANDBOX, '--network', 'host', 'python3', '-IS', '-c', code, str(self.endpoint[1])],
                                capture_output=True, timeout=TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        with self.listener.accept()[0] as peer:
            peer.settimeout(TIMEOUT)
            with peer.makefile('rb') as stream:
                self.assertEqual(stream.read(4), b'PING')

    def test_no_direct_ip_sockets(self):
        with start_client(CHECK_SOCKETS) as client:
            out, err = client.communicate(timeout=TIMEOUT)
            self.assertEqual(client.returncode, 0, err)
            self.assertEqual(out, b'')

    def read_client(self, client, size):
        self.assertTrue(select.select([client.stdout], [], [], TIMEOUT)[0], 'client timed out')
        data = os.read(client.stdout.fileno(), size)
        if not data:
            self.fail(client.communicate(timeout=TIMEOUT)[1])
        return data

    def exchange(self, withdraw):
        revoked = threading.Event()
        lifetime = TIMEOUT if withdraw else 0.2
        with tempfile.TemporaryDirectory() as tmp:
            reply = Path(tmp) / 'reply'
            os.mkfifo(reply, 0o600)
            # Linux O_RDWR allows the writer to open before the reader is ready.
            with (
                os.fdopen(os.open(reply, os.O_RDWR), 'wb', buffering=0) as writer,
                start_client(CLIENT, reply) as client,
                ThreadPoolExecutor(1) as pool,
            ):
                request = self.read_client(client, 4)
                self.assertEqual(request, b'PING')
                done = pool.submit(relay_once, self.endpoint, request, writer, revoked, lifetime)
                with self.listener.accept()[0] as peer, peer.makefile('rb') as stream:
                    peer.settimeout(TIMEOUT)
                    self.assertEqual(stream.read(4), b'PING')
                    start = time.monotonic()
                    peer.sendall(b'PONG')
                    self.assertEqual(self.read_client(client, 2), b'OK')
                    if withdraw:
                        self.assertFalse(done.done())
                        revoked.set()
                    self.assertEqual(stream.read(1), b'')  # TCP peer saw EOF.
                    elapsed = time.monotonic() - start
                    self.assertEqual(done.result(timeout=TIMEOUT), withdraw)
                    if withdraw:
                        self.assertLess(elapsed, lifetime)
                    else:
                        self.assertGreaterEqual(elapsed, lifetime)
                out, err = client.communicate(timeout=TIMEOUT)
                self.assertEqual(client.returncode, 0, err)  # Client saw EOF too.
                self.assertEqual(out, b'')

    def test_stream_expiry(self):
        self.exchange(withdraw=False)

    def test_stream_withdrawal(self):
        self.exchange(withdraw=True)


if __name__ == '__main__':
    unittest.main()

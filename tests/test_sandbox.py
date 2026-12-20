"""Real unprivileged launches. Run on a Linux host with user namespaces."""
import os
from pathlib import Path
import resource
import runpy
import signal
import subprocess
import tempfile
import unittest


SANDBOX = Path(__file__).resolve().parents[1] / 'sandbox'


def launch(*args, **options):
    return subprocess.run([SANDBOX, *args], capture_output=True, timeout=10, **options)


class SnapshotTests(unittest.TestCase):
    """Exercise input validation directly, before any Bubblewrap setup."""

    def test_resolvers_keep_only_ipv4(self):
        resolvers = runpy.run_path(str(SANDBOX))['resolvers']
        self.assertEqual(resolvers(b'nameserver ::1\nnameserver ::ffff:192.0.2.1\n'), b'')
        valid = b'nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n'
        data = b'nameserver 2001:db8::1\nnameserver invalid\n' + valid + b'nameserver 192.0.2.4\n'
        self.assertEqual(resolvers(data), valid)

    def test_snapshot_is_a_copy(self):
        snapshot = runpy.run_path(str(SANDBOX))['snapshot']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'chosen'
            path.write_bytes(b'first')
            name, data = snapshot(str(path))
            path.write_bytes(b'second')
            self.assertEqual((name, data), ('chosen', b'first'))

    def test_snapshot_name_and_size_limits(self):
        snapshot = runpy.run_path(str(SANDBOX))['snapshot']
        with tempfile.TemporaryDirectory() as tmp:
            for name in ('.hidden', '-option', 'a' * 129):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'ASCII filename'):
                    snapshot(str(Path(tmp) / name))
            path = Path(tmp) / 'oversized'
            with path.open('wb') as f:
                f.truncate(16 * 1024 * 1024 + 1)
            with self.assertRaisesRegex(ValueError, '16 MiB'):
                snapshot(str(path))


class SandboxTests(unittest.TestCase):
    def assert_refused(self, reason, *args):
        # Setup failures also return 125. Require the intended validation error.
        result = launch(*args)
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertEqual(result.stdout, b'')

    def test_self_check(self):
        result = launch('--check')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'OK subprocess', result.stdout)
        self.assertIn(b'OK CLI filter marker', result.stdout)
        self.assertIn(b'OK deny AF_INET6', result.stdout)

    def test_ipv4_only_in_app_and_child(self):
        result = launch('python3', '-IS', '-c', '''
import errno, os, socket
def check():
    for kind, proto in ((socket.SOCK_STREAM, socket.IPPROTO_TCP),
                        (socket.SOCK_DGRAM, socket.IPPROTO_UDP)):
        for protocol in (0, proto):
            with socket.socket(socket.AF_INET, kind, protocol) as sock:
                sock.bind(('127.0.0.1', 0))
            try:
                socket.socket(socket.AF_INET6, kind, protocol)
            except OSError as exc:
                if exc.errno != errno.EPERM:
                    raise
            else:
                raise SystemExit('unexpected IPv6 socket')
check()
pid = os.fork()
if not pid:
    check()
    os._exit(0)
raise SystemExit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrong_mode_filter_stops_before_exec(self):
        box = runpy.run_path(str(SANDBOX))
        argv, fds = box['build'](['/usr/bin/echo', 'unexpected'], [])
        try:
            gui_filter = box['seccomp'](True)
            fds.append(gui_filter)
            argv[argv.index('--seccomp') + 1] = str(gui_filter)
            result = subprocess.run(argv, pass_fds=fds, stdin=subprocess.DEVNULL,
                                    cwd='/', env={'LANG': 'C'}, capture_output=True,
                                    preexec_fn=box['prepare_child'], timeout=10)
        finally:
            for fd in fds:
                os.close(fd)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'incomplete confinement', result.stderr)
        self.assertEqual(result.stdout, b'')

    def test_tighter_inherited_limit(self):
        def tighten():
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))

        result = launch('python3', '-IS', '-c',
                        'import resource as r; print(r.getrlimit(r.RLIMIT_NOFILE))',
                        preexec_fn=tighten)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b'(64, 64)')

    def test_inherited_sigchld_ignore_preserves_failure(self):
        result = launch('sh', '-c', 'exit 42',
                        preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN))
        self.assertEqual(result.returncode, 42, result.stderr)

    def test_device_directory_and_shared_memory(self):
        result = launch('sh', '-ec', '''
            test ! -w /dev
            test ! -e /dev/tty
            test ! -e /dev/ptmx
            test ! -e /dev/pts
            head -c 4 /dev/urandom > /dev/shm/data
            cat /dev/shm/data > /dev/null
            head -c 4 /dev/zero
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, bytes(4))

    def test_only_the_selected_file_is_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            chosen = Path(tmp) / 'chosen'
            chosen.write_bytes(b'read only\n')
            (Path(tmp) / 'sibling').write_bytes(b'not shared')
            result = launch('--file', chosen, 'sh', '-ec', '''
                test ! -e "$1"
                test ! -e /in/sibling
                test ! -w /in/chosen
                test "$(stat -c %a /in/chosen)" = 400
                cat /in/chosen
            ''', 'sh', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, chosen.read_bytes())

    def test_unsafe_snapshots_stop_before_exec(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / 'plain'
            source.write_text('data')
            (base / 'link').symlink_to(source)
            (base / 'alias').symlink_to(base, target_is_directory=True)
            os.mkfifo(base / 'fifo')
            cases = [
                (b'openat2 (no symlinks)', ('--file', base / 'link')),
                (b'openat2 (no symlinks)', ('--file', base / 'alias/plain')),
                (b'only regular files', ('--file', base / 'fifo')),
                (b'duplicate input name', ('--file', source, '--file', source)),
                (b'unsupported pseudo-filesystem', ('--file', '/proc/version')),
            ]
            for reason, args in cases:
                with self.subTest(args):
                    self.assert_refused(reason, *args, 'echo', 'unexpected')

    def test_executable_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / 'test-command'
            program.write_text('#!/bin/sh\nprintf "%s" "$1"\n')
            program.chmod(0o600)
            self.assert_refused(b'executable input must be executable', '--exec-file', program)
            if os.statvfs(tmp).f_flag & os.ST_NOEXEC:
                program.chmod(0o700)
                self.assert_refused(b'executable input must be executable', '--exec-file', program)
                return
            program.chmod(0o700)
            result = launch('--exec-file', program, 'literal $value')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'literal $value')

    def test_host_input_and_extra_descriptors_are_not_forwarded(self):
        with tempfile.TemporaryFile() as extra:
            result = launch('python3', '-IS', '-c', '''
import errno, os
assert os.read(0, 1) == b''
for fd in range(3, 256):
    try:
        os.fstat(fd)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        raise SystemExit('unexpected descriptor: ' + str(fd))
''', pass_fds=(extra.fileno(),), input=b'not shared')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_raw_redirected_output(self):
        result = launch('python3', '-IS', '-c', r'import os; os.write(1,b"\x1b[2J\x00\xff")')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b'\x1b[2J\x00\xff')

    def test_terminal_output_escapes_control_sequences(self):
        master, slave = os.openpty()
        try:
            result = subprocess.run(
                [SANDBOX, 'python3', '-IS', '-c', r'import os; os.write(1,b"\x1b[2J\x00\xff")'],
                stdout=slave, stderr=subprocess.PIPE, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            os.set_blocking(master, False)
            self.assertEqual(os.read(master, 128), br'\x1b[2J\x00\xff')
        finally:
            os.close(slave)
            os.close(master)

    def test_output_budget(self):
        result = subprocess.run(
            [SANDBOX, 'python3', '-IS', '-c',
             'import os; os.write(1, bytes(16*1024*1024+1))'],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertIn(b'output limit reached', result.stderr)

    def test_deadline_with_full_output_pipe_and_blocked_alarm(self):
        def block_alarm():
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})

        # Keep the pipe open but don't drain it, including the diagnostic.
        args = [SANDBOX, '--seconds', '1', 'python3', '-IS', '-c',
                'import os; os.write(2, b"x" * (2**22))']
        with subprocess.Popen(args, preexec_fn=block_alarm,
                              stderr=subprocess.PIPE) as process:
            try:
                self.assertEqual(process.wait(timeout=5), 124)
            finally:
                if process.poll() is None:
                    process.kill()

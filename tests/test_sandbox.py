"""Real unprivileged launches. Run on a Linux host with user namespaces."""
import os
from pathlib import Path
import resource
import runpy
import signal
import subprocess
import unittest


SANDBOX = Path(__file__).resolve().parents[1] / 'sandbox'


def launch(*args, **options):
    return subprocess.run([SANDBOX, *args], capture_output=True, timeout=10, **options)


class SandboxTests(unittest.TestCase):
    def test_self_check(self):
        result = launch('--check')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'OK subprocess', result.stdout)
        self.assertIn(b'OK CLI filter marker', result.stdout)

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

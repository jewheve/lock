"""Real unprivileged launches. Run on a Linux host with user namespaces."""
from pathlib import Path
import resource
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

    def test_tighter_inherited_limit(self):
        def tighten():
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))

        result = launch('python3', '-IS', '-c',
                        'import resource as r; print(r.getrlimit(r.RLIMIT_NOFILE))',
                        preexec_fn=tighten)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b'(64, 64)')

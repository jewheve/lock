"""Request-only client tests. Live admission runs in the disconnected boot lab."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import pwd
import runpy
import subprocess
import sys
import unittest
from unittest.mock import ANY, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / 'allow-network'
GUARD = '/usr/local/sbin/lock-guard'
BOX = '/usr/local/bin/sandbox'
ENDPOINT = ['--ip', '192.0.2.20', '--port', '8080']
COMMAND = ['/usr/bin/echo', 'two words', '--status', '$HOME']
LIVE = [*ENDPOINT, '--', *COMMAND]


class Requests(unittest.TestCase):
    def setUp(self):
        self.main = runpy.run_path(str(CLIENT))['main']
        self.exec = self.enterContext(patch.object(os, 'execv'))
        self.uid = self.enterContext(patch.object(os, 'getuid', return_value=1000))
        self.euid = self.enterContext(patch.object(os, 'geteuid', return_value=1000))
        self.enterContext(patch.object(pwd, 'getpwuid', return_value=Mock(pw_name='alice')))
        self.access = self.enterContext(patch.object(os, 'access', return_value=True))

    def refuse(self, args, message, *, usage=True):
        with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as caught:
            self.main(args)
        if usage:
            self.assertEqual(caught.exception.code, 2)
        self.assertIn(message, err.getvalue() + str(caught.exception))
        self.exec.assert_not_called()

    def expected(self, command=COMMAND, proto='tcp', seconds='600'):
        return [GUARD, 'run', '--user', 'alice', *ENDPOINT,
                '--proto', proto, '--seconds', seconds, '--cwd', os.getcwd(), '--', *command]

    def test_root_submits_only_run_and_preserves_argv(self):
        self.uid.return_value = self.euid.return_value = 0
        self.main(['--user', 'alice', *LIVE])
        self.exec.assert_called_once_with(GUARD, self.expected())

    def test_doas_invokes_guard_for_calling_user(self):
        self.main(LIVE)
        self.exec.assert_called_once_with('/usr/bin/doas', ['/usr/bin/doas', *self.expected()])

    def test_sudo_preserves_exact_scope(self):
        self.access.side_effect = lambda path, mode: path in (GUARD, '/usr/bin/sudo')
        self.main(['-l', '192.0.2.20', '--only', '--port', '8080', '--ttl', '10',
                   '--protocol', 'udp', *COMMAND])
        self.exec.assert_called_once_with('/usr/bin/sudo', ['/usr/bin/sudo', '-k', '--',
                                          *self.expected(proto='udp', seconds='10')])

    def test_both_sandbox_forms_submit_the_same_command(self):
        for args in (['--boxed', *LIVE], [*ENDPOINT, 'sandbox', '--network', 'host', *COMMAND]):
            self.exec.reset_mock()
            self.main(args)
            self.exec.assert_called_once_with('/usr/bin/doas', ['/usr/bin/doas',
                                               *self.expected([BOX, '--network', 'host', *COMMAND])])

    def test_invalid_sandbox_requests_stop_before_authentication(self):
        for tail, message in [
                ([], 'provide a sandbox program'),
                (['--file', 'input', '--'], 'provide a sandbox program'),
                (['--seconds', '20', 'allow-network', '--help'], 'nested allow-network'),
                (['--', 'allow-network'], 'nested allow-network'),
                (['--file', 'input'] * 8 + ['--file-as', 'more', '/work/doc', 'true'], 'maximum 8'),
                (['--network=offline', 'true'], 'duplicate option --network'),
                (['--seconds', '2', '--seconds=3', 'true'], 'duplicate option --seconds'),
                (['--seconds', '0', 'true'], '1..3600'),
                (['--bundle', '/opt/a', '--bundle', '/opt/b', 'true'], 'duplicate option --bundle'),
                (['--file-as', 'input'], 'expected 2 arguments')]:
            for mode in ([], ['--preview']):
                with self.subTest(tail=tail, mode=mode), redirect_stdout(io.StringIO()):
                    self.refuse([*mode, *ENDPOINT, '--', 'sandbox', '--network', 'host', *tail], message)
        self.refuse(['--boxed', *ENDPOINT, '--', '--network', 'host', 'echo'], 'duplicate option')
        self.access.assert_not_called()

    def test_sandbox_preflight_preserves_program_arguments(self):
        for separator in ([], ['--']):
            command = [BOX, '--network=host', '--seconds', '20', '--file', 'absent',
                       '--file-as', 'other', '/work/doc', *separator, 'echo',
                       '--network', 'offline', '--network=host', '--seconds=0', '--file-as']
            with self.subTest(separator=separator), redirect_stdout(io.StringIO()) as output:
                self.main(['--preview', *ENDPOINT, '--', *command])
                self.assertEqual(json.loads(output.getvalue())['argv'], command)
        command = [BOX, '--network', 'host', '--exec-file', 'allow-network', '--help']
        with redirect_stdout(io.StringIO()) as output:
            self.main(['--preview', *ENDPOINT, '--', *command])
            self.assertEqual(json.loads(output.getvalue())['argv'], command)
        self.exec.assert_not_called()
        self.access.assert_not_called()

    def test_wayland_options_survive_sandbox_preflight(self):
        for flag in ('-w', '--wayland'):
            command = [BOX, '--network', 'host', flag, 'chromium']
            with self.subTest(flag=flag), redirect_stdout(io.StringIO()) as output:
                self.main(['--preview', *ENDPOINT, '--', *command])
                self.assertEqual(json.loads(output.getvalue())['argv'], command)
        self.exec.assert_not_called()
        self.access.assert_not_called()

    def test_explicit_network_and_directory(self):
        for opt in ([], ['--network', 'loopback'], ['--network=offline']):
            self.refuse([*ENDPOINT, 'sandbox', *opt, 'true'], 'sandbox --network host')
        for cwd in ('.', 'relative', '/home/../usr'):
            self.refuse(['--cwd', cwd, *LIVE], 'absolute job directory')
        self.refuse(['--preview', *ENDPOINT, '--', '/usr/bin/true', *['x'] * 128], '128 arguments')
        self.refuse(['--preview', *LIVE, 'x' * 3000], 'arguments exceed terminal frame')
        self.main(['--cwd', '/home/alice/work', *LIVE])
        argv = self.exec.call_args.args[1]
        self.assertEqual(argv[argv.index('--cwd') + 1], '/home/alice/work')

    def test_preview_is_offline(self):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.main(['--preview', *LIVE]), 0)
        self.assertEqual(json.loads(output.getvalue()),
                         dict(user='alice', ip='192.0.2.20', port=8080,
                              proto='tcp', seconds=600, cwd=os.getcwd(), argv=COMMAND))
        self.exec.assert_not_called()
        self.access.assert_not_called()

    def test_oversized_unicode_request_stops_before_authentication(self):
        command = ['sandbox', '--network', 'host']
        for i in range(6):
            command.extend(['--file', 'تقرير' * 15 + str(i) + '.pdf'])
        command.append('true')
        args = ['--cwd', '/home/alice', *ENDPOINT, '--', *command]
        for options in (['--preview'], []):
            with self.subTest(options=options):
                self.refuse([*options, *args], 'arguments exceed terminal frame')
        self.access.assert_not_called()

    def test_frame_lower_bound_matches_guard_at_limit(self):
        self.enterContext(patch.object(sys, 'path', sys.path.copy()))
        policy = runpy.run_path(str(ROOT/'guard/lock-guard'))['p']
        fields = dict(ip='192.0.2.20', port=8080, proto='tcp', seconds=600,
                      cwd='/tmp', argv=['/usr/bin/true', ''])
        minimal = dict(fields, domain=policy.JOB, host='a'*32, boot='b'*32, policy='c'*64,
                       tag='lg'+'d'*32, cgroup=1, uid=1, gid=1, path='/', executable='e'*64, issued=1)
        fields['argv'][1] = 'x' * (3000 - len(policy.pack(minimal)))
        policy.check_job(minimal, now=1)
        args = ['--preview', '--cwd', fields['cwd'], *ENDPOINT, '--', *fields['argv']]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.main(args), 0)
        self.refuse([*args[:-1], args[-1] + 'x'], 'arguments exceed terminal frame')

    def test_missing_guard_or_local_authorization_stops(self):
        self.access.return_value = False
        self.refuse(LIVE, 'lock-guard unavailable', usage=False)
        self.access.side_effect = lambda path, mode: path == GUARD
        self.refuse(LIVE, 'doas or sudo required', usage=False)

    def test_no_fallback_when_guard_exec_fails(self):
        self.uid.return_value = self.euid.return_value = 0
        self.exec.side_effect = FileNotFoundError(GUARD)
        with self.assertRaises(FileNotFoundError):
            self.main(['--user', 'alice', *LIVE])
        self.exec.assert_called_once_with(GUARD, self.expected())

    def test_no_administrative_or_signer_operations(self):
        for flag in ('--lock', '--unlock', '--trial', '--boot', '--expire', '--probe',
                     '--status', '--sign', '--reap', '--root', '--stage', '--disable'):
            with self.subTest(flag=flag):
                self.refuse([*ENDPOINT, flag, '--', *COMMAND], 'unrecognized arguments')

    def test_invalid_or_ambiguous_scope(self):
        for ip in ('::1', '::ffff:192.0.2.1', '2001:db8::1', 'example.org', '10.0.0.0/24'):
            self.refuse(['--ip', ip, '--port', '80', *COMMAND], 'invalid IPv4Address')
        for ip in ('127.0.0.1', '224.0.0.1', '0.0.0.0', '169.254.0.1'):
            self.refuse(['--ip', ip, '--port', '80', *COMMAND], 'unicast IPv4')
        for port in ('0', '65536'):
            self.refuse(['--ip', '192.0.2.20', '--port', port, *COMMAND], 'expected port')
        for seconds in ('9', '7201'):
            self.refuse(['--seconds', seconds, *LIVE], 'duration')
        for args in (['-l', '10.0.0.1'], ['--port', '80'], ['--ttl', '20', '--seconds', '30'],
                     ['--proto', 'udp', '--protocol', 'tcp']):
            self.refuse([*args, *LIVE], 'duplicate option')
        self.refuse(['--proto', 'both', *LIVE], 'invalid choice')
        self.refuse(['--ip', '192.0.2.20', *COMMAND], '--port')
        self.refuse(ENDPOINT, 'provide a program')
        self.refuse([*ENDPOINT, './local'], 'absolute path')

    def test_account_selection(self):
        self.refuse(['--user', 'bob', *LIVE], 'own account')
        self.euid.return_value = 0
        self.refuse(LIVE, 'setuid')
        self.uid.return_value = 0
        for opt in ([], ['--user', 'root'], ['--user', '0']):
            self.refuse([*opt, *LIVE], 'non-root job account')

    def test_guard_parses_the_request_and_propagates_refusal(self):
        # Use the real guard CLI and status path, stopping at its worker boundary.
        self.uid.return_value = self.euid.return_value = 0
        self.main(['--user', 'alice', *LIVE])
        argv = self.exec.call_args.args[1]
        self.enterContext(patch.object(sys, 'path', sys.path.copy()))
        cli = runpy.run_path(str(ROOT/'guard/lock-guard'))['cli']
        runtime = cli.__globals__['r']
        with patch.object(runtime, 'prepare'), patch.object(runtime, 'submit',
                side_effect=ValueError('no verified guard')) as submit, \
                patch.object(subprocess, 'Popen') as launch, self.assertRaisesRegex(ValueError, 'no verified guard'):
            cli(argv[1:])
        submit.assert_called_once_with('status', check=ANY)
        self.assertTrue(callable(submit.call_args.kwargs['check']))
        launch.assert_not_called()


class CommandLine(unittest.TestCase):
    def test_real_preview_and_command_resolution(self):
        user = ['--user', 'alice'] if os.getuid() == 0 else []
        result = subprocess.run([CLIENT, '--preview', *user, *ENDPOINT, '--', 'echo', '--lock'],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['argv'], ['/usr/bin/echo', '--lock'])

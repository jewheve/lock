"""Unified jail CLI tests. Live admission runs in the disconnected boot lab."""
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
CLIENT = ROOT / 'jail'
HELPER = '/usr/local/lib/jail/helper'
BOX = '/usr/local/bin/jail'
ENDPOINT = ['--ip', '192.0.2.20', '--port', '8080']
COMMAND = ['/usr/bin/echo', 'two words', '--status', '$HOME']
LIVE = [*ENDPOINT, '--', *COMMAND]


class Requests(unittest.TestCase):
    def setUp(self):
        self.dispatch = runpy.run_path(str(CLIENT))['main']
        self.main = lambda args: self.dispatch(['-a', *args])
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
        return [HELPER, 'run', '--user', 'alice', *ENDPOINT,
                '--proto', proto, '--seconds', seconds, '--cwd', os.getcwd(), '--', *command]

    def test_endpoint_and_alias_request_only_the_program(self):
        for option in ('-a', '--allow-only'):
            with self.subTest(option=option), redirect_stdout(io.StringIO()) as output:
                self.dispatch([option, '192.0.2.20:8080', '--preview', '--seconds', '60',
                               '--', *COMMAND, 'install', '-a', '--network', 'host'])
                job = json.loads(output.getvalue())
                self.assertEqual((job['ip'], job['port'], job['seconds']), ('192.0.2.20', 8080, 60))
                self.assertEqual(job['argv'], [*COMMAND, 'install', '-a', '--network', 'host'])
        self.exec.assert_not_called()
        self.access.assert_not_called()

    def test_no_ambiguous_grants(self):
        for bad in ('192.0.2.20', '192.0.2.20:', '192.0.2.20:8:3', '::1:80', 'example.org:80',
                    '127.0.0.1:80', '192.0.2.20:0', '192.0.2.20:65536', '192.0.2.20:+1'):
            with self.subTest(bad=bad):
                self.refuse([bad, '--', *COMMAND], 'error:')
        self.refuse(['192.0.2.20:8080', *LIVE], 'duplicate option')
        self.refuse(['192.0.2.20:8080', '--file', 'doc', '--', *COMMAND], 'unrecognized')
        self.refuse(['--', *COMMAND], 'required')
        self.access.assert_not_called()

    def test_check_only_queries_network_and_has_no_arguments(self):
        self.dispatch(['check'])
        self.exec.assert_called_once_with(HELPER, [HELPER, 'status'])
        self.exec.reset_mock()
        for args in (['check', 'file'], ['check', '--network', 'host'], ['--check'],
                     ['install', 'curl'], ['uninstall', '-a'], ['policy', '_start'], ['policy', 'run']):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.dispatch(args)
        self.access.return_value = False
        with self.assertRaisesRegex(SystemExit, 'not installed'):
            self.dispatch(['check'])
        self.exec.assert_not_called()

    def test_reserved_words_only_select_the_mode_at_the_start(self):
        with patch.dict(self.dispatch.__globals__, run=Mock(return_value=42)):
            launch = self.dispatch.__globals__['run']
            for cmd in ('install', 'uninstall', 'check', 'policy', '-a'):
                self.assertEqual(self.dispatch(['--', cmd, '-a', 'check']), 42)
                launch.assert_called_with([cmd, '-a', 'check'], [], False, None, False, 'offline')
            self.dispatch(['-w', 'some-app', '-a', 'check'])
            launch.assert_called_with(['some-app', '-a', 'check'], [], True, None, False, 'offline')
        self.exec.assert_not_called()
        self.access.assert_not_called()

    def test_policy_dispatch_uses_only_approved_operations(self):
        self.dispatch(['policy', 'check', 'signed.json'])
        self.exec.assert_called_once_with(HELPER, [HELPER, 'check', 'signed.json'])
        self.exec.reset_mock()
        self.dispatch(['policy', 'sign', '--help'])
        signer = str(ROOT / 'network' / 'helper')
        self.exec.assert_called_once_with(signer, [signer, 'sign', '--help'])

    def test_root_submits_only_run_and_preserves_argv(self):
        self.uid.return_value = self.euid.return_value = 0
        self.main(['--user', 'alice', *LIVE])
        self.exec.assert_called_once_with(HELPER, self.expected())

    def test_doas_invokes_helper_for_calling_user(self):
        self.main(LIVE)
        self.exec.assert_called_once_with('/usr/bin/doas', ['/usr/bin/doas', *self.expected()])

    def test_sudo_preserves_exact_scope(self):
        self.access.side_effect = lambda path, mode: path in (HELPER, '/usr/bin/sudo')
        self.main(['-l', '192.0.2.20', '--only', '--port', '8080', '--ttl', '10',
                   '--protocol', 'udp', *COMMAND])
        self.exec.assert_called_once_with('/usr/bin/sudo', ['/usr/bin/sudo', '-k', '--',
                                          *self.expected(proto='udp', seconds='10')])

    def test_both_jail_forms_submit_the_same_command(self):
        for args in (['192.0.2.20:8080', '--', 'jail', '--network', 'host', *COMMAND],
                     [*ENDPOINT, '--', BOX, '--network', 'host', *COMMAND]):
            self.exec.reset_mock()
            self.main(args)
            self.exec.assert_called_once_with('/usr/bin/doas', ['/usr/bin/doas',
                                               *self.expected([BOX, '--network', 'host', *COMMAND])])

    def test_invalid_jail_requests_stop_before_authentication(self):
        for tail, message in [
                ([], 'provide a program after the jail options'),
                (['--file', 'input', '--'], 'provide a program after the jail options'),
                (['-a', '192.0.2.1:80', 'true'], 'unrecognized arguments'),
                (['--file', 'input'] * 8 + ['--file-as', 'more', '/work/doc', 'true'], 'maximum 8'),
                (['--network=offline', 'true'], 'duplicate option --network'),
                (['--seconds', '20', 'true'], 'unrecognized arguments: --seconds'),
                (['--seconds=20', 'true'], 'unrecognized arguments: --seconds'),
                (['--bundle', '/opt/a', '--bundle', '/opt/b', 'true'], 'duplicate option --bundle'),
                (['--file-as', 'input'], 'expected 2 arguments')]:
            for mode in ([], ['--preview']):
                with self.subTest(tail=tail, mode=mode), redirect_stdout(io.StringIO()):
                    self.refuse([*mode, *ENDPOINT, '--', 'jail', '--network', 'host', *tail], message)
        self.refuse(['--boxed', *LIVE], 'unrecognized arguments')
        self.access.assert_not_called()

    def test_jail_preflight_preserves_program_arguments(self):
        for separator in ([], ['--']):
            command = [BOX, '--network=host', '--file', 'absent',
                       '--file-as', 'other', '/work/doc', *separator, 'echo',
                       '--network', 'offline', '--network=host', '--seconds=0', '--file-as']
            with self.subTest(separator=separator), redirect_stdout(io.StringIO()) as output:
                self.main(['--preview', *ENDPOINT, '--seconds', '20', '--', *command])
                job = json.loads(output.getvalue())
                self.assertEqual(job['seconds'], 20)
                self.assertEqual(job['argv'], command)
        command = [BOX, '--network', 'host', '--exec-file', 'install', '--help']
        with redirect_stdout(io.StringIO()) as output:
            self.main(['--preview', *ENDPOINT, '--', *command])
            self.assertEqual(json.loads(output.getvalue())['argv'], command)
        self.exec.assert_not_called()
        self.access.assert_not_called()

    def test_wayland_options_survive_jail_preflight(self):
        for flag in ('-w', '--wayland'):
            command = [BOX, '--network', 'host', flag, 'chromium']
            with self.subTest(flag=flag), redirect_stdout(io.StringIO()) as output:
                self.main(['--preview', *ENDPOINT, '--', *command])
                self.assertEqual(json.loads(output.getvalue())['argv'], command)
        self.exec.assert_not_called()
        self.access.assert_not_called()

    def test_explicit_network_and_directory(self):
        for opt in ([], ['--network', 'loopback'], ['--network=offline']):
            self.refuse([*ENDPOINT, 'jail', *opt, 'true'], 'jail --network host')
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
        command = ['jail', '--network', 'host']
        for i in range(6):
            command.extend(['--file', 'تقرير' * 15 + str(i) + '.pdf'])
        command.append('true')
        args = ['--cwd', '/home/alice', *ENDPOINT, '--', *command]
        for options in (['--preview'], []):
            with self.subTest(options=options):
                self.refuse([*options, *args], 'arguments exceed terminal frame')
        self.access.assert_not_called()

    def test_frame_lower_bound_matches_helper_at_limit(self):
        self.enterContext(patch.object(sys, 'path', sys.path.copy()))
        policy = runpy.run_path(str(ROOT/'network/helper'))['p']
        fields = dict(ip='192.0.2.20', port=8080, proto='tcp', seconds=600,
                      cwd='/tmp', argv=['/usr/bin/true', ''])
        minimal = dict(fields, domain=policy.JOB, host='a'*32, boot='b'*32, policy='c'*64,
                       tag='jn'+'d'*32, cgroup=1, uid=1, gid=1, path='/', executable='e'*64, issued=1)
        fields['argv'][1] = 'x' * (3000 - len(policy.pack(minimal)))
        policy.check_job(minimal, now=1)
        args = ['--preview', '--cwd', fields['cwd'], *ENDPOINT, '--', *fields['argv']]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.main(args), 0)
        self.refuse([*args[:-1], args[-1] + 'x'], 'arguments exceed terminal frame')

    def test_missing_helper_or_local_authorization_stops(self):
        self.access.return_value = False
        self.refuse(LIVE, 'network helper unavailable', usage=False)
        self.access.side_effect = lambda path, mode: path == HELPER
        self.refuse(LIVE, 'doas or sudo required', usage=False)

    def test_no_fallback_when_helper_exec_fails(self):
        self.uid.return_value = self.euid.return_value = 0
        self.exec.side_effect = FileNotFoundError(HELPER)
        with self.assertRaises(FileNotFoundError):
            self.main(['--user', 'alice', *LIVE])
        self.exec.assert_called_once_with(HELPER, self.expected())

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
        self.refuse(LIVE, 'setuid', usage=False)
        self.uid.return_value = 0
        for opt in ([], ['--user', 'root'], ['--user', '0']):
            self.refuse([*opt, *LIVE], 'non-root job account')

    def test_helper_parses_the_request_and_propagates_refusal(self):
        # Use the real network helper and status path, stopping at its worker boundary.
        self.uid.return_value = self.euid.return_value = 0
        self.main(['--user', 'alice', *LIVE])
        argv = self.exec.call_args.args[1]
        self.enterContext(patch.object(sys, 'path', sys.path.copy()))
        cli = runpy.run_path(str(ROOT/'network/helper'))['cli']
        runtime = cli.__globals__['r']
        with patch.object(runtime, 'prepare'), patch.object(runtime, 'submit',
                side_effect=ValueError('no verified network policy')) as submit, \
                patch.object(subprocess, 'Popen') as launch, self.assertRaisesRegex(ValueError, 'no verified network policy'):
            cli(argv[1:])
        submit.assert_called_once_with('status', check=ANY)
        self.assertTrue(callable(submit.call_args.kwargs['check']))
        launch.assert_not_called()


class CommandLine(unittest.TestCase):
    def test_real_preview_and_command_resolution(self):
        user = ['--user', 'alice'] if os.getuid() == 0 else []
        result = subprocess.run([CLIENT, '-a', '--preview', *user, *ENDPOINT, '--', 'echo', '--lock'],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['argv'], ['/usr/bin/echo', '--lock'])

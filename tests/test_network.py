"""Unprivileged tests. Never run a firewall or start a service."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


PROGRAM = Path(__file__).resolve().parents[1] / 'allow-network'
net = runpy.run_path(str(PROGRAM))['main'].__globals__


class SignerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.key = self.base / 'owner'
        subprocess.run([net['KEYGEN'], '-q', '-t', 'ed25519', '-N', '',
                        '-f', self.key], check=True)
        self.public = self.key.with_suffix('.pub').read_text()

    def test_openssh_parses_and_verifies_the_same_key(self):
        net['check_signer'](self.public, self.base)
        message = request(protocol='tcp')
        signature = subprocess.check_output(
            [net['KEYGEN'], '-q', '-Y', 'sign', '-n', net['DOMAIN'], '-f', self.key],
            input=message)
        net['verify'](message, signature, self.public, self.base)
        for modified in (request(protocol='udp'), request(), request(protocol='tcp', lan_port=80)):
            with self.assertRaises(subprocess.CalledProcessError):
                net['verify'](modified, signature, self.public, self.base)

    def test_reject_multiple_owner_keys(self):
        with self.assertRaises(ValueError):
            net['keyline'](self.public + self.public)

    def test_fido_options_are_mandatory(self):
        line = net['keyline']('sk-ssh-ed25519@openssh.com AAAA')
        self.assertIn(',touch-required,verify-required ', line)

    def test_malformed_key_stops_probe_before_nft(self):
        self.key.with_suffix('.pub').write_text('ssh-ed25519 AAAA\n')
        nft = mock.Mock()
        with mock.patch.dict(net, CFG=self.base, RUN=self.base, preflight=mock.Mock(), nft=nft):
            with self.assertRaisesRegex(ValueError, 'OpenSSH rejected'):
                net['probe']({})
        nft.assert_not_called()


CONFIG = dict(owner='alice', interface='eth0', gateway='10.0.0.1',
              local=['10.0.0.0/24'], dns='1.1.1.1')
TAG = 'an' + 'a' * 24
TOKEN = 'b' * 32


def request(**options):
    doc = dict(domain=net['DOMAIN'], nonce='c' * 64, issued=100, host='lab',
               argv=['/usr/bin/ssh', '10.0.0.20'], root=False, owner='alice',
               uid=1000, network=CONFIG, lan='10.0.0.20', lan_port=22, internet=False,
               seconds=30, display='wayland-0', guard='d' * 64, generation=TOKEN,
               trial=True, executable_sha256='e' * 64)
    return net['pack'](dict(doc, **options))


def grant(*values, expires=26):
    elements = [{'elem': dict(val=v, timeout=30, expires=expires)} for v in values]
    return [{'set': dict(name=TAG, type='inet_proto', flags=['timeout'], elem=elements)},
            {'rule': dict(chain='tickets', comment=TAG, handle=23)}]


class TransportTests(unittest.TestCase):
    def test_restricted_grant(self):
        for selected, excluded in [('tcp', 'udp'), ('udp', 'tcp')]:
            with self.subTest(selected):
                script = net['permit'](TAG, '10.0.0.20', False, 22, 30, selected)
                self.assertIn(selected + ' timeout 30s', script)
                self.assertNotIn(excluded, script)
                self.assertEqual(script.count('meta l4proto @' + TAG), 2)
                self.assertIn('ip daddr 10.0.0.20 th dport 22 accept', script)
                self.assertIn('jump wan4', script)
                doc = net['challenge'](request(protocol=selected), now=100)
                self.assertEqual(doc['protocol'], selected)

    def test_existing_dual_protocol_grant(self):
        self.assertNotIn('protocol', net['challenge'](request(), now=100))
        script = net['permit'](TAG, None, False, None)
        self.assertIn('tcp timeout 600s, udp timeout 600s', script)
        self.assertNotIn('protocol', net['describe'](grant(6, 17), 1, 30))

    def test_invalid_protocol_is_never_defaulted(self):
        for invalid in (None, 'TCP', 'both', '', 6, ['tcp']):
            with self.subTest(invalid), self.assertRaises(ValueError):
                net['challenge'](request(protocol=invalid), now=100)
        with self.assertRaises(ValueError):
            net['permit'](TAG, None, False, None, protocol='anything')

    def test_verify_exact_transport_and_expiry(self):
        for values in [(), (17,), (6, 17), ('tcp', 'tcp')]:
            with self.subTest(values), self.assertRaises(ValueError):
                net['describe'](grant(*values), 1, 30, 'tcp')
        for expires in (0, -1, 31, True):
            with self.subTest(expires), self.assertRaises(ValueError):
                net['describe'](grant(6, expires=expires), 1, 30, 'tcp')
        for value in (6, 'tcp'):
            group = grant(value)
            group[0]['set']['elem'] = group[0]['set']['elem'][0]
            self.assertEqual(net['describe'](group, 1, 30, 'tcp')['protocol'], 'tcp')

    def test_recheck_ignores_only_the_countdown(self):
        fixed = [{'table': dict(name=net['TABLE'], family='inet', handle=5)},
                 {'chain': dict(name='own' + TOKEN)}]
        state = dict(token=TOKEN, handle=5, digest=net['fingerprint'](fixed),
                     grants={TAG: net['describe'](grant(6), 1, 30, 'tcp')})
        net['inspect'](state, fixed + grant(6, expires=2))
        for changed in (grant(17), grant(6, 17), grant(6, expires=0)):
            with self.assertRaises(ValueError):
                net['inspect'](state, fixed + changed)


class PreviewTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config = Path(directory.name) / 'host.json'
        self.config.write_bytes(net['pack'](CONFIG))

    def preview(self, *args):
        return subprocess.run([PROGRAM, '--preview', self.config, *args],
                              text=True, capture_output=True, timeout=5)

    def test_baseline_only(self):
        result = self.preview()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, net['baseline'](CONFIG))

    def test_only_ipv4_can_reach_grants_or_replies(self):
        result = self.preview('-l', '10.0.0.20', '--port', '443')
        self.assertEqual(result.returncode, 0, result.stderr)
        for chain, hook in (('incoming', 'input'), ('outgoing', 'output')):
            self.assertIn(f'hook {hook} priority 250; policy drop;', result.stdout)
            prefix = f"add rule inet {net['TABLE']} {chain} "
            rules = [line for line in result.stdout.splitlines() if line.startswith(prefix)]
            self.assertEqual(len(rules), 1)
            self.assertTrue(rules[0].startswith(prefix + 'meta nfproto ipv4 '))

    def test_duplicate_policy_fields_are_rejected(self):
        self.config.write_bytes(b'{"interface":"eth1",' + net['pack'](CONFIG)[1:])
        result = self.preview()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('duplicate JSON field', result.stderr)
        self.assertEqual(result.stdout, '')
        with self.assertRaises(ValueError):
            net['parse_json'](br'{"grants":{"tag":1,"t\u0061g":2}}')

    def test_lan_preview(self):
        result = self.preview('-l', '10.0.0.20', '--only', '--port', '22',
                              '--protocol', 'tcp', '--ttl', '20')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('tcp timeout 20s', result.stdout)
        self.assertIn('ip daddr 10.0.0.20 th dport 22 accept', result.stdout)
        self.assertNotIn('udp timeout', result.stdout)
        self.assertNotIn('jump wan4', result.stdout)

    def test_preview_rejects_ambiguous_requests_before_output(self):
        for args in [('--only',), ('--port', '22'), ('--ttl', '9'), ('--root',),
                     ('-l', '::1'), ('-l', '::ffff:10.0.0.20'), ('-l', '2001:db8::1'),
                     ('-l', '10.0.0.255'), ('-l', '10.1.0.20'), ('--display', 'wayland-0'),
                     ('--protocol', 'udp', '--protocol', 'tcp'), ('echo', 'hello')]:
            with self.subTest(args):
                result = self.preview(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')

    def test_preview_cannot_launch_a_subprocess(self):
        argv = ['allow-network', '--preview', str(self.config), '--ttl', '600']
        with mock.patch.object(sys, 'argv', argv), mock.patch('builtins.print') as output, \
                mock.patch.object(subprocess, 'Popen', side_effect=AssertionError):
            self.assertEqual(net['main'](), 0)
            self.assertIn('jump wan4', output.call_args.args[0])


class ServiceGroupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.cg = self.base / (TAG + '.service')
        self.cg.mkdir()
        self.events = self.cg / 'cgroup.events'
        self.events.write_text('populated 1\nfrozen 0\n')
        self.process = mock.Mock()
        self.process.poll.return_value = None

    def test_wait_for_population(self):
        self.events.write_text('populated 0\n')
        with mock.patch('time.sleep', side_effect=lambda _: self.events.write_text('populated 1\n')):
            with net['service_group'](self.cg, self.process) as fd:
                self.assertTrue(net['populated'](self.cg, fd))
        self.assertEqual(self.process.poll.call_count, 2)

    def test_reject_unknown_population(self):
        for data in ('', 'populated 1\npopulated 0\n', 'populated 2\n'):
            self.events.write_text(data)
            with self.subTest(data), self.assertRaises(ValueError):
                with net['service_group'](self.cg, self.process):
                    self.fail('invalid cgroup accepted')

    def simulate_job(self, install):
        from contextlib import nullcontext
        from types import SimpleNamespace

        account = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_name='alice', pw_dir='/home/alice')
        gate = self.base / TAG
        self.process.wait.side_effect = lambda **kw: 0 if gate.exists() else 1
        with mock.patch.dict(net, RUN=self.base, SLICE=self.base, locked=nullcontext,
                             live=lambda *args: {'trial': False}, executable_hash=lambda _: 'hash',
                             install=install, revoke=self.revoke, call=mock.Mock()), \
                mock.patch('subprocess.Popen', return_value=self.process), \
                mock.patch('secrets.token_hex', return_value=TAG[2:]):
            return net['launch'](CONFIG, account, [net['BOX'], 'true'], '10.0.0.20',
                                 True, 22, 30, False, 'wayland-0', TOKEN, 'hash', 'tcp')

    def test_gate_opens_only_after_install(self):
        self.revoke = mock.Mock()

        def install(cfg, token, tag, ticket, seconds, protocol):
            self.assertFalse((self.base / tag).exists())
            self.assertEqual(protocol, 'tcp')
            self.assertIn('tcp timeout 30s', ticket)
            self.assertNotIn('udp timeout', ticket)

        self.assertEqual(self.simulate_job(install), 0)
        self.revoke.assert_called_once_with(TAG, TOKEN)
        self.assertFalse((self.base / TAG).exists())

    def test_replaced_or_empty_group_never_gets_gate(self):
        self.revoke = mock.Mock()

        def replace(*args):
            self.cg.rename(self.base / 'old')
            self.cg.mkdir()
            self.events.write_text('populated 1\n')

        def empty(*args):
            self.events.write_text('populated 0\n')

        for change in (replace, empty):
            with self.subTest(change), mock.patch.object(Path, 'touch') as touch:
                with self.assertRaises(ValueError):
                    self.simulate_job(change)
                touch.assert_not_called()
                self.revoke.assert_called_once_with(TAG, TOKEN)
                self.revoke.reset_mock()
                self.assertFalse((self.base / (TAG + '.resolv')).exists())


class RecoveryTests(unittest.TestCase):
    """Exercise the real state file and replace only host-specific checks and nft."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.fixed = [{'table': dict(name=net['TABLE'], family='inet', handle=5)},
                      {'chain': dict(name='own' + TOKEN)}]
        self.state = dict(version=3, token=TOKEN, handle=5, config=CONFIG, trial=False,
                          digest=net['fingerprint'](self.fixed), grants={})
        self.rules = []
        self.nft = mock.Mock(side_effect=self.transaction)
        patch = mock.patch.dict(net, RUN=self.base, SLICE=self.base, rootfile=mock.Mock(),
                                table=lambda: self.fixed + self.rules, nft=self.nft)
        patch.start()
        self.addCleanup(patch.stop)
        net['save'](self.state)

    def transaction(self, script):
        if script.startswith('add set'):
            self.assertEqual(net['load']()['pending'], TAG)
            self.rules = grant(6)
        else:
            self.assertEqual(script, 'delete rule inet owner_egress tickets handle 23\n'
                             f'delete set inet owner_egress {TAG}\n')
            self.rules = []

    def install(self):
        ticket = net['permit'](TAG, '10.0.0.20', True, 22, 30, 'tcp')
        net['install'](CONFIG, TOKEN, TAG, ticket, 30, 'tcp')

    def test_normal_transaction(self):
        self.install()
        self.assertNotIn('pending', net['load']())
        self.assertIn(TAG, net['live'](CONFIG)['grants'])
        net['revoke'](TAG, TOKEN)
        self.assertEqual(net['load'](), self.state)

    def test_timeout_after_kernel_commit(self):
        def timeout(script):
            self.transaction(script)
            if script.startswith('add set'):
                raise subprocess.TimeoutExpired('nft', 15)

        self.nft.side_effect = timeout
        with self.assertRaises(subprocess.TimeoutExpired):
            self.install()
        self.assertEqual(net['load'](), self.state)
        self.assertFalse(self.rules)

    def test_failed_registration_uses_last_saved_state(self):
        save = net['save']

        def fail_registration(state):
            if state['grants']:
                raise OSError('simulated write failure')
            save(state)

        with mock.patch.dict(net, save=fail_registration), self.assertRaises(OSError):
            self.install()
        self.assertEqual(net['load'](), self.state)
        self.assertFalse(self.rules)

    def test_interrupted_install_blocks_new_work_until_reaped(self):
        net['save'](dict(self.state, pending=TAG))
        self.rules = grant(6, expires=0)
        group = self.base / (TAG + '.service')
        group.mkdir()
        with self.assertRaises(ValueError):
            net['live'](CONFIG)
        with self.assertRaises(ValueError):
            net['reap']()
        self.nft.assert_not_called()
        group.rmdir()
        net['reap']()
        self.assertEqual(net['load'](), self.state)
        self.assertFalse(self.rules)

    def test_interrupted_delete_is_idempotent(self):
        self.install()
        self.rules = []
        self.nft.reset_mock()
        net['reap']()
        net['reap']()
        self.nft.assert_not_called()
        self.assertEqual(net['load'](), self.state)

    def test_unregistered_grant_is_never_removed(self):
        self.rules = grant(6)
        with self.assertRaises(ValueError):
            net['reap']()
        self.nft.assert_not_called()

    def test_replaced_table_is_never_modified(self):
        net['save'](dict(self.state, pending=TAG))
        self.rules = grant(6)
        self.fixed[0]['table']['handle'] += 1
        with self.assertRaises(ValueError):
            net['reap']()
        self.nft.assert_not_called()
        self.assertIn('pending', net['load']())

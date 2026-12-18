"""Unprivileged tests. Never run a firewall or start a service."""
from pathlib import Path
import runpy
import subprocess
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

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
        message = b'temporary approval'
        signature = subprocess.check_output(
            [net['KEYGEN'], '-q', '-Y', 'sign', '-n', net['DOMAIN'], '-f', self.key],
            input=message)
        net['verify'](message, signature, self.public, self.base)
        with self.assertRaises(subprocess.CalledProcessError):
            net['verify'](message + b'!', signature, self.public, self.base)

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

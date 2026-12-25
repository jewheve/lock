"""Test the public deployment interface without touching a live firewall."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


BASE = Path(__file__).resolve().parents[1]
JAIL = BASE.parent / 'jail'
DEPLOY = runpy.run_path(str(BASE / 'deploy.py'))


class Deployment(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=BASE, suffix=' stage')))
        self.launcher = self.root / DEPLOY['CLIENT']
        self.guard = self.root / DEPLOY['LIB'] / 'lock-guard'
        self.units = self.root / DEPLOY['UNITS']

    def command(self, action, *, refuse=None):
        result = subprocess.run([JAIL, action, '--destdir', self.root],
                                capture_output=True, text=True, timeout=10)
        if refuse:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(refuse, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_install_remove_reinstall_keeps_launcher_and_history(self):
        self.command('install')
        state = [self.root / name for name in ('etc/lock-guard/identity.json',
                 'etc/lock-guard/next.json', 'var/lib/lock-guard/head.json',
                 'usr/local/lib/lock-guard/unrelated')]
        for path in state:
            path.write_bytes(b'keep')
        self.command('uninstall')
        self.assertFalse(self.guard.exists())
        self.assertFalse(list(self.units.iterdir()))
        self.assertIn(b'--network', subprocess.check_output([self.launcher, '--help']))
        self.command('install')
        self.assertTrue(os.access(self.guard, os.X_OK))
        for path in state:
            self.assertEqual(path.read_bytes(), b'keep')

    def test_active_guard_and_network_dependencies_prevent_removal(self):
        self.command('install')
        for name in ('run/lock-guard/state.json', 'run/lock-guard/request',
                     'etc/systemd/system/NetworkManager.service.d/60-lock-guard.conf',
                     'etc/systemd/system/multi-user.target.wants/lock-guard-boot.service'):
            with self.subTest(name=name):
                marker = self.root / name
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.touch()
                self.command('uninstall', refuse='active' if name.startswith('run/') else 'dependency')
                self.assertTrue(self.guard.exists())
                marker.unlink()

    def test_managed_files_are_checked_before_either_operation(self):
        self.command('install')
        target = self.units / 'lock-guard.service'
        target.write_bytes(b'changed')
        for action in ('install', 'uninstall'):
            self.command(action, refuse='modified file')
            self.assertEqual(target.read_bytes(), b'changed')
            self.assertTrue(self.guard.exists())

    def test_no_unmanaged_program_or_directory_link_is_replaced(self):
        self.launcher.parent.mkdir(parents=True)
        self.launcher.write_text('another jail')
        self.command('install', refuse='unmanaged file')
        self.assertFalse(self.guard.exists())
        self.assertEqual(self.launcher.read_text(), 'another jail')
        (self.root / 'etc').symlink_to(self.root / 'usr')
        self.command('install', refuse='unsafe installation directory')
        self.assertFalse((self.root / 'usr/lock-guard').exists())

    def test_live_removal_requires_proven_inactivity(self):
        inactive = 'ActiveState=inactive\nUnitFileState=static\n'
        active = 'ActiveState=active\nUnitFileState=static\n'
        empty = '{"nftables":[]}'
        table = '{"nftables":[{"table":{"name":"lock_guard"}}]}'
        with patch('os.path.lexists', return_value=True), patch.object(os, 'stat') as stat:
            stat.return_value.st_ino = 1
            for replies, reason in [(['{"action":"apply"}'], 'disable revision'),
                                    (['{"action":"disable"}', active], 'inactive'),
                                    (['{"action":"disable"}', inactive, inactive, inactive, table], 'table')]:
                with self.subTest(reason=reason), patch.object(subprocess, 'check_output', side_effect=replies):
                    with self.assertRaisesRegex(ValueError, reason):
                        DEPLOY['verify_inactive']()
            with patch.object(subprocess, 'check_output', side_effect=[
                    '{"action":"disable"}', inactive, inactive, inactive, empty]):
                DEPLOY['verify_inactive']()

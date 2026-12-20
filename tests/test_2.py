"""Test 2: verify the standalone guard's direct-administration controls.

The default unittest suite is offline. Each live lab needs an explicit switch
and a disposable machine. See guard/README.md for the lab requirements.
"""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

GUARD = Path(__file__).resolve().parents[1] / 'guard'
LABS = GUARD / 'tests'
sys.path.insert(0, str(LABS))
import netns_lab as lab


class OwnershipLab(unittest.TestCase):
    def test_unprivileged_control_is_incomplete(self):
        for uid, caps, mapping in [(1000, '1000', '0 0 4294967295'),
                                   (0, '0', '0 0 4294967295'), (0, '1000', '0 1000 1')]:
            with self.subTest(uid=uid, caps=caps, mapping=mapping), \
                    patch.object(lab.os, 'getuid', return_value=uid), \
                    patch.object(lab.os, 'geteuid', return_value=uid), \
                    patch.object(Path, 'read_text', side_effect=['CapEff: ' + caps, mapping]), \
                    self.assertRaises(PermissionError):
                lab.require_admin()

    def test_no_command_if_namespace_changed(self):
        with patch.object(lab, 'ns', return_value=1), patch.object(lab.p, 'nft') as nft:
            with self.assertRaisesRegex(ValueError, 'isolation'):
                lab.check_direct_changes(2, 'lock_guard', Mock())
            nft.assert_not_called()

    def test_reject_false_positive_results(self):
        for replies, error in [
                ([b'', b'before', b'', b'before'], 'control unchanged'),
                ([b'', b'before', b'', b'after', b'', ValueError('syntax error')], 'unexpected'),
                ([b'', b'before', b'', b'after', b'', b''], 'modification succeeded')]:
            with self.subTest(error=error), patch.object(lab, 'ns', side_effect=[2, 1]), \
                    patch.object(lab.p, 'nft', side_effect=replies):
                with self.assertRaisesRegex(ValueError, error):
                    lab.check_direct_changes(2, 'lock_guard', Mock())


if __name__ == '__main__':
    # Keep unittest discovery and ordinary invocations free of live changes.
    # exec preserves each lab's exit code, including 77 for missing prerequisites.
    if sys.argv[1:] == ['--ownership']:
        os.execv('/usr/bin/python3', ['python3', '-IBS', str(LABS / 'netns_lab.py')])
    if sys.argv[1:] == ['--traffic']:
        os.execv('/usr/bin/python3', ['python3', '-IBS', str(LABS / 'traffic_lab.py')])
    if sys.argv[1:] == ['--boot']:
        os.chdir(GUARD)
        os.execv('/bin/bash', ['bash', 'tests/boot_lab.sh'])
    unittest.main()

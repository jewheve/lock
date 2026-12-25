"""Goal 2, offline. Exercise the real worker decision path with temporary SSH keys.

No root, systemd, network or firewall changes. Kernel observations are simulated.
See tests/GOAL2.md for the separate packet and ownership experiments.
"""
import fcntl
import os
from pathlib import Path
import select
import signal
import subprocess as sp
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import Mock, call, patch

NETWORK = Path(__file__).resolve().parents[1] / 'network'
sys.path.insert(0, str(NETWORK))
sys.path.insert(0, str(NETWORK/'tests'))
import nf
import policy as p
import runtime as r
import traffic_lab as lab


class Goal2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = tempfile.TemporaryDirectory()
        cls.addClassCleanup(keys.cleanup)
        cls.admin = Path(keys.name) / 'policy'
        cls.jobs = Path(keys.name) / 'jobs'
        for key in (cls.admin, cls.jobs):
            sp.run([p.SSH, '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                   env=p.ENV, timeout=15, check=True)
        cls.public = p.keyline(cls.admin.with_suffix('.pub').read_text())
        policy = dict(domain=p.POLICY, host='a'*32, revision=1, previous=p.ZERO,
                      action='apply', rules=(NETWORK/'policy.nft').read_text(),
                      engine=p.sha(p.ENGINE.read_bytes()),
                      grant_key=p.keyline(cls.jobs.with_suffix('.pub').read_text()))
        cls.envelope = p.sign(policy, cls.admin, p.POLICY)
        cls.digest = p.sha(p.pack(policy))

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ('CONFIG', 'RUN', 'STORE'):
            (root / name).mkdir()
            self.enterContext(patch.object(r, name, root / name))
        # Test files are owned by the ordinary caller. Use the real JSON,
        # signatures, state comparisons, lease keys and on-disk replay markers.
        self.enterContext(patch.object(r, 'read', side_effect=Path.read_bytes))
        self.enterContext(patch.object(p, 'nft', side_effect=AssertionError('offline test')))
        self.boot = 'b'*32
        self.enterContext(patch.object(r, 'boot_id', return_value=self.boot))
        self.rows = [{'chain': {'name': 'outbound'}}]
        self.enterContext(patch.object(r, 'live_rows', return_value=self.rows))
        self.groups = {}
        self.enterContext(patch.object(r, 'group', side_effect=self.groups.__getitem__))
        self.owner = nf.Table(7, nf.OWNER | nf.PERSIST, 42)
        self.net = Mock(spec=nf.Netfilter, port=42, cookie='test-socket')
        self.net.info.return_value = self.owner
        self.net.grant.return_value = 19_000
        (r.CONFIG/'identity.json').write_bytes(p.pack(dict(host='a'*32, owner=self.public)))
        state = dict(boot=self.boot, envelope=self.envelope, digest=self.digest,
                     handle=7, port=42, cookie=self.net.cookie, rules=p.sha(p.pack(self.rows)))
        (r.RUN/'state.json').write_bytes(p.pack(state))
        self.baseline = r.dispatch(self.net, {'op': 'status'})
        self.assertEqual(self.baseline['status'], 'owned')

    def challenge(self, index=1, **changes):
        tag = 'jn' + format(index, '032x')
        self.groups[tag] = (5000 + index, True)
        job = dict(domain=p.JOB, host='a'*32, boot=self.boot, policy=self.digest, tag=tag,
                   cgroup=5000 + index, uid=1200, gid=1200, cwd='/', path='/usr/bin/true',
                   argv=['/usr/bin/true'], executable=p.sha(Path('/usr/bin/true').read_bytes()),
                   ip='192.0.2.2', port=18081, proto='udp', seconds=20, issued=int(time.time()))
        return dict(job, **changes)

    def request(self, envelope, op='grant'):
        return r.dispatch(self.net, dict(op=op, approval=envelope))

    def approve(self, job):
        return p.sign(job, self.jobs, p.JOB)

    def assert_no_edit(self):
        self.net.grant.assert_not_called()
        self.net.revoke.assert_not_called()
        self.net.adopt.assert_not_called()
        self.assertEqual(list(r.RUN.glob('spent-*')), [])

    def signer(self, args, answers, *, ignore_sigchld=False):
        # The real CLI reads /dev/tty. Keep the scripted terminal private and
        # keep the operator's review separate from redirected command output.
        def attach_terminal():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            if ignore_sigchld:
                signal.signal(signal.SIGCHLD, signal.SIG_IGN)

        master, slave = os.openpty()
        try:
            packet = ('\n'.join(answers) + '\n').encode('ascii')
            self.assertEqual(os.write(master, packet), len(packet))
            result = sp.run([str(NETWORK/'helper'), *args], stdin=slave, capture_output=True,
                            preexec_fn=attach_terminal, env=p.ENV, timeout=15)
            os.set_blocking(master, False)
            with os.fdopen(master, 'rb', buffering=0, closefd=False) as terminal:
                self.review = terminal.read() or b''
            return result
        finally:
            os.close(slave)
            os.close(master)

    @unittest.skipIf(os.geteuid() == 0, 'the signer requires an ordinary account')
    def test_cli_policy_and_job_round_trip(self):
        dest = r.RUN/'signed.json'
        result = self.signer(['sign', '--host', 'a'*32, '--revision', '1',
                              '--rules', NETWORK/'policy.nft', '--key', self.admin,
                              '--grants', self.jobs.with_suffix('.pub'), '--out', dest], ['SIGN'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b'Policy digest ' + self.digest.encode() + b'\n')
        review, prompt, _ = self.review.partition(b'Type SIGN')
        self.assertTrue(prompt)
        self.assertIn(b'chain outbound', review)
        self.assertIn(b'jail_output', review)
        policy = p.verify(p.parse(dest.read_bytes()), self.public, p.POLICY, r.RUN)
        self.assertEqual(p.sha(p.pack(policy)), self.digest)
        job = self.challenge()
        result = self.signer(['approve', '--host', job['host'], '--policy', self.digest,
                              '--key', self.jobs], [p.b64(p.pack(job)), 'GRANT'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        review, prompt, _ = self.review.partition(b'Type GRANT')
        self.assertTrue(prompt)
        self.assertIn(b'UDP 192.0.2.2:18081 for 20 seconds', review)
        self.assertIn(b'initial executable', review)
        for field in ('path', 'ip', 'policy', 'host'):
            self.assertIn(job[field].encode(), review)
        approval = dict(message=job, signature=result.stdout.strip().decode('ascii'))
        self.assertEqual(self.request(approval)['status'], 'granted')
        self.net.grant.assert_called_once_with('udp', nf.lease_key(5001, '192.0.2.2', 18081), 20000)

    @unittest.skipIf(os.geteuid() == 0, 'the signer requires an ordinary account')
    def test_cli_ctrl_c_at_signer_prompt(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        command = [NETWORK/'helper', 'approve', '--host', 'a'*32, '--policy', self.digest,
                   '--key', self.jobs]
        with sp.Popen(command, stdin=slave, stdout=sp.PIPE, stderr=sp.PIPE, env=p.ENV,
                      start_new_session=True,
                      preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0)) as proc:
            try:
                # Only the prompt goes to the terminal. Wait for it before sending Ctrl+C.
                poll = select.poll()
                poll.register(master, select.POLLIN)
                self.assertTrue(poll.poll(5000), 'missing challenge prompt')
                os.write(master, b'\x03')
                out, err = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertEqual(proc.returncode, 130, err)
        self.assertEqual(out, b'')
        self.assertIn(b'cancelled', err)
        self.assertNotIn(b'Traceback', err)

    @unittest.skipIf(os.geteuid() == 0, 'the signer requires an ordinary account')
    def test_cli_preserves_signer_failure_with_inherited_sigchld_ignore(self):
        job = self.challenge()
        result = self.signer(['approve', '--host', job['host'], '--policy', self.digest,
                              '--key', r.RUN/'missing-key'], [p.b64(p.pack(job)), 'GRANT'],
                             ignore_sigchld=True)
        self.assertIn(b'Type GRANT', self.review)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b'')

    @unittest.skipIf(os.geteuid() == 0, 'the signer requires an ordinary account')
    def test_cli_signer_refuses_root_stale_or_unrelated_request(self):
        for changes, reason in [({'uid': 0}, b'invalid uid'),
                                ({'policy': '0'*64}, b'policy mismatch'),
                                ({'issued': int(time.time()) - 180}, b'expired or future')]:
            with self.subTest(reason=reason):
                job = self.challenge(**changes)
                result = self.signer(['approve', '--host', job['host'], '--policy', self.digest,
                                      '--key', self.jobs], [p.b64(p.pack(job)), 'GRANT'])
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)
                self.assertEqual(result.stdout, b'')

    def test_signed_root_job_is_refused_even_with_the_right_key(self):
        for field in ('uid', 'gid'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'invalid ' + field):
                self.request(self.approve(self.challenge(**{field: 0})))
        self.assert_no_edit()
        self.assertEqual(self.request(self.approve(self.challenge()))['status'], 'granted')

    def test_policy_key_cannot_issue_jobs_and_job_key_cannot_replace_policy(self):
        job = self.challenge()
        with self.assertRaisesRegex(ValueError, 'signature rejected'):
            self.request(p.sign(job, self.admin, p.JOB))
        state = p.parse((r.RUN/'state.json').read_bytes())
        state['envelope'] = p.sign(self.envelope['message'], self.jobs, p.POLICY)
        (r.RUN/'state.json').write_bytes(p.pack(state))
        with self.assertRaisesRegex(ValueError, 'signature rejected'):
            self.request(self.approve(job))
        self.assert_no_edit()

    def test_signed_fields_cannot_change_after_approval(self):
        job = self.challenge()
        approved = self.approve(job)
        for field, value in dict(uid=0, gid=0, cgroup=5002, ip='192.0.2.3', port=18082,
                                 host='f'*32, boot='c'*32, policy='d'*64, tag='jn'+'2'*32,
                                 issued=job['issued'] - 1,
                                 proto='tcp', seconds=40, cwd='/tmp', argv=['/usr/bin/false'],
                                 path='/usr/bin/false', executable='0'*64).items():
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'signature rejected'):
                self.request(dict(approved, message=dict(job, **{field: value})))
        self.assert_no_edit()
        self.assertEqual(self.request(approved)['status'], 'granted')

    def test_owner_or_policy_drift_blocks_writes_until_restored(self):
        signed = self.approve(self.challenge())
        for label, table in [('missing', None), ('orphan', nf.Table(7, nf.PERSIST, 0)),
                             ('replaced', nf.Table(8, self.owner.flags, 42)),
                             ('new owner', nf.Table(7, self.owner.flags, 43))]:
            with self.subTest(label), patch.object(self.net, 'info', return_value=table), \
                    self.assertRaisesRegex(ValueError, 'owner, table handle or flags lost'):
                self.request(signed)
        with patch.object(self.net, 'cookie', 'different'), \
                self.assertRaisesRegex(ValueError, 'owner socket changed'):
            self.request(signed)
        with patch.object(r, 'live_rows', return_value=[]), \
                self.assertRaisesRegex(ValueError, 'installed rules differ'):
            self.request(signed)
        with patch.object(self.net, 'info', side_effect=[self.owner, None]), \
                self.assertRaisesRegex(ValueError, 'ownership changed during verification'):
            self.request(signed)
        self.assert_no_edit()
        self.assertEqual(r.dispatch(self.net, {'op': 'status'}), self.baseline)
        self.assertEqual(self.request(signed)['status'], 'granted')

    def test_same_uid_jobs_release_independently_and_cannot_replay(self):
        a, b = self.challenge(1), self.challenge(2)
        first, second = self.approve(a), self.approve(b)
        keys = [nf.lease_key(j['cgroup'], j['ip'], j['port']) for j in (a, b)]
        self.assertNotEqual(*keys)
        for request in (first, second):
            receipt = self.request(request)
            self.assertEqual(receipt['status'], 'granted')
            self.assertEqual(receipt['tag'], request['message']['tag'])
        with self.assertRaisesRegex(ValueError, 'populated'):
            self.request(second, 'release')
        self.net.revoke.assert_not_called()
        for job, signed, key in ((b, second, keys[1]), (a, first, keys[0])):
            self.groups[job['tag']] = (job['cgroup'], False)
            self.assertEqual(self.request(signed, 'release'), {'status': 'released'})
            self.net.revoke.assert_called_with('udp', key)
            self.groups[job['tag']] = (job['cgroup'], True)
            with self.assertRaisesRegex(ValueError, 'already consumed'):
                self.request(signed)
        self.assertEqual(self.net.grant.call_args_list, [call('udp', k, 20000) for k in keys])
        self.assertEqual(self.net.revoke.call_args_list, [call('udp', k) for k in reversed(keys)])
        self.assertEqual(r.dispatch(self.net, {'op': 'status'}), self.baseline)

    def test_post_insert_mismatch_withholds_receipt_and_consumes_approval(self):
        job = self.challenge()
        signed = self.approve(job)
        with patch.object(r, 'live_rows', side_effect=[self.rows, []]), \
                self.assertRaisesRegex(ValueError, 'installed rules differ'):
            self.request(signed)
        with self.assertRaisesRegex(ValueError, 'already consumed'):
            self.request(signed)
        self.net.grant.assert_called_once()
        self.groups[job['tag']] = (job['cgroup'], False)
        self.assertEqual(self.request(signed, 'release'), {'status': 'released'})
        self.net.revoke.assert_called_once_with('udp', nf.lease_key(5001, '192.0.2.2', 18081))


class ProbeControls(unittest.TestCase):
    """Check the live lab's verdicts offline. Never change UID or create an IP socket."""
    def simulate(self, replies):
        channel = Mock()
        channel.recv.side_effect = replies
        with patch.object(lab, 'os') as ids, patch.object(lab, 'socket') as sockets:
            ids.getresuid.side_effect = [(1200, 1200, 0), (0, 0, 0)]
            lab.uid_round(channel, 1, (18081,))
            self.assertEqual(sockets.socket.call_count, 2)
            self.assertEqual(channel.recv.call_count, 6)

    def test_correct_scope_survives_identity_change(self):
        self.simulate([b'\x09', b'none', b'\x0b', b'none', b'\x0d', b'none'])

    def test_detect_expansion_or_loss_after_identity_change(self):
        for index, wrong in [(2, b'none'), (3, b'\x0c'), (4, b'none'), (5, b'\x0e')]:
            replies = [b'\x09', b'none', b'\x0b', b'none', b'\x0d', b'none']
            replies[index] = wrong
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'root/'):
                self.simulate(replies)

    def test_stale_datagram_or_dead_observer_cannot_pass(self):
        for stale in (b'\x09', b''):
            with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, 'root/reused'):
                self.simulate([b'\x09', b'none', stale])


if __name__ == '__main__':
    unittest.main()

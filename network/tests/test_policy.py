"""Offline tests. Real Ed25519 signatures. No firewall or service calls."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import configparser
import errno
import fcntl
import io
import os
from pathlib import Path
import resource
import runpy
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
import nf
import policy as p
import runtime as r

cli = runpy.run_path(str(BASE / 'helper'))['cli']
RULES = (BASE / 'policy.nft').read_text()
HOST = 'b' * 32
TAG = 'jn' + 'c' * 32


def dump():
    def obj(kind, **fields):
        return {kind: dict(family='inet', table=nf.NAME, handle=7, **fields)}
    def deny6(chain):
        return obj('rule', chain=chain, expr=[
            {'match': {'op': '==', 'left': {'meta': {'key': 'nfproto'}}, 'right': 'ipv6'}},
            {'drop': None}])
    rows = [{'metainfo': {'json_schema_version': 1}},
            {'table': dict(family='inet', name=nf.NAME, handle=1)},
            obj('chain', name='jail_output', hook='output', type='filter', prio=250, policy='drop'),
            obj('chain', name='outbound'),
            obj('chain', name='jail_input', hook='input', type='filter', prio=250, policy='accept'),
            deny6('jail_input'), deny6('jail_output'),
            obj('rule', chain='jail_output', expr=[{'jump': {'target': 'outbound'}}])]
    for proto in ('tcp4', 'udp4'):
        rows.append(obj('set', name=proto, flags=['timeout'],
                        type=['cgroupsv2', 'ipv4_addr', 'inet_service']))
    return {'nftables': rows}


def job():
    return dict(domain=p.JOB, host=HOST, boot='e'*32, policy='a'*64, tag=TAG,
                cgroup=1025, uid=1001, gid=1001, cwd='/home/alice/project', path='/usr/bin/true',
                argv=['/usr/bin/alias'], executable='d'*64,
                ip='192.0.2.1', port=443, proto='tcp', seconds=60, issued=int(time.time()))


class LaunchGate(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory(dir=BASE))
        self.enterContext(patch.object(r, 'READY', Path(folder)))
        self.job = job()
        self.payload = p.b64(p.pack(self.job))
        for name in ('getuid', 'geteuid', 'getgid', 'getegid'):
            self.enterContext(patch.object(os, name, return_value=1001))
        user = Mock(pw_dir='/home/alice', pw_name='alice')
        self.enterContext(patch.object(r.pwd, 'getpwuid', return_value=user))
        self.cg = self.enterContext(patch.object(Path, 'read_text',
            return_value='0::/system.slice/' + TAG + '.service\n'))
        self.stream = self.enterContext(open('/usr/bin/true', 'rb'))
        self.fd = self.stream.fileno()
        self.opened = self.enterContext(patch.object(r, 'open_executable', return_value=self.stream))
        self.enterContext(patch.object(r, 'read', return_value=b'1000000000'))
        self.clock = self.enterContext(patch.object(r, 'boot_ns', return_value=500000000))
        self.digest = self.enterContext(patch.object(r, 'executable_hash',
            return_value=self.job['executable']))
        self.chdir = self.enterContext(patch.object(os, 'chdir'))
        self.execute = self.enterContext(patch.object(os, 'execve'))
        (r.READY / TAG).touch()

    def test_approved_exec_uses_only_job_environment(self):
        with patch.dict(os.environ, JAIL_TEST_SECRET='caller-only'):
            r.wait_for_gate(self.payload)
        self.opened.assert_called_once_with(Path(self.job['path']))
        self.digest.assert_called_once_with(self.stream)
        self.chdir.assert_called_once_with(self.job['cwd'])
        self.execute.assert_called_once_with(self.fd, self.job['argv'],
            dict(p.ENV, HOME='/home/alice', USER='alice', LOGNAME='alice'))
        self.assertEqual(p.ENV['HOME'], '/')

    def test_expiry_before_gate_and_during_hash(self):
        self.clock.return_value = 1000000000
        with self.assertRaisesRegex(ValueError, 'expired before launch'):
            r.wait_for_gate(self.payload)
        self.opened.assert_not_called()
        self.clock.side_effect = [999999999, 1000000001]
        with self.assertRaisesRegex(ValueError, 'expired before launch'):
            r.wait_for_gate(self.payload)
        self.digest.assert_called_once()
        self.execute.assert_not_called()

    def test_wrong_group_or_changed_binary_never_executes(self):
        self.cg.return_value = '0::/system.slice/other.service\n'
        with self.assertRaisesRegex(ValueError, 'wrong job cgroup'):
            r.wait_for_gate(self.payload)
        self.digest.assert_not_called()
        self.cg.return_value = '0::/system.slice/' + TAG + '.service\n'
        self.digest.return_value = '0' * 64
        with self.assertRaisesRegex(ValueError, 'binary changed'):
            r.wait_for_gate(self.payload)
        self.execute.assert_not_called()


class ClientLock(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(r, 'RUN', Path(folder)))
        (r.RUN / 'state.json').touch()
        self.systemctl = self.enterContext(patch.object(sp, 'run', return_value=Mock(returncode=3)))
        self.write = self.enterContext(patch.object(r, 'write'))
        self.holder = self.enterContext((r.RUN / 'client.lock').open('w'))
        fcntl.flock(self.holder, fcntl.LOCK_EX)
        flock = fcntl.flock

        def acquire(fd, flags):
            # A blocking regression must fail the test without hanging the suite.
            self.assertTrue(flags & fcntl.LOCK_NB)
            return flock(fd, flags)

        self.enterContext(patch.object(fcntl, 'flock', side_effect=acquire))

    def test_cancel_wait_without_starting_a_worker(self):
        with patch.object(time, 'sleep', side_effect=lambda _: signal.raise_signal(signal.SIGTERM)):
            with self.assertRaises(r.JobCancelled) as cancelled:
                r.run_job(None)
        self.assertEqual(cancelled.exception.args, (signal.SIGTERM,))
        self.systemctl.assert_not_called()
        self.write.assert_not_called()

    def test_retry_waits_for_release(self):
        with patch.object(time, 'sleep', side_effect=lambda _: self.holder.close()) as sleep, \
                self.assertRaisesRegex(ValueError, 'owner socket inactive'):
            r.submit('status', check=Mock())
        sleep.assert_called_once()
        self.systemctl.assert_called_once()

    def test_bounded_wait_including_cleanup(self):
        for op in ('grant', 'release'):
            with self.subTest(op=op), patch.object(time, 'monotonic', side_effect=[0, 0, 31]), \
                    patch.object(time, 'sleep'), self.assertRaisesRegex(r.LockTimeout, 'client.lock'):
                r.submit(op, check=Mock() if op == 'grant' else None)
            self.systemctl.assert_not_called()
            self.write.assert_not_called()

    def test_cancel_during_socket_check_does_not_publish_grant(self):
        self.holder.close()

        def active(*args, **kwargs):
            signal.raise_signal(signal.SIGHUP)
            return Mock(returncode=0)

        self.systemctl.side_effect = active
        with r.job_signals() as (check, _), self.assertRaises(r.JobCancelled):
            r.submit('grant', {}, check=check)
        self.systemctl.assert_called_once()
        self.write.assert_not_called()


class JobCleanup(unittest.TestCase):
    def test_cancellation_keeps_first_signal_and_restores_handlers(self):
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        original = {sig: signal.getsignal(sig) for sig in signals}
        for sig in signals:
            with self.subTest(sig=sig), r.job_signals() as (check, wait):
                check()
                signal.raise_signal(sig)
                with self.assertRaises(r.JobCancelled) as caught:
                    check()
                # Another signal during cleanup must not raise asynchronously.
                signal.raise_signal(signal.SIGINT)
                self.assertEqual(caught.exception.args, (sig,))
                with self.assertRaises(r.JobCancelled) as repeated:
                    check()
                self.assertEqual(repeated.exception.args, (sig,))
            self.assertEqual({s: signal.getsignal(s) for s in signals}, original)

    def test_wait_wakes_on_termination(self):
        # Simulate a parent that blocked SIGTERM before exec.
        code = """
import os, signal, sys, threading
sys.path.insert(0, sys.argv[1])
import runtime as r
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
with r.job_signals() as (check, wait):
    threading.Timer(.1, os.kill, (os.getpid(), signal.SIGTERM)).start()
    try:
        wait(os.pidfd_open(os.getpid()), 2)
    except r.JobCancelled as exc:
        if exc.args != (signal.SIGTERM,):
            sys.exit(1)
    else:
        sys.exit(2)
if signal.SIGTERM not in signal.pthread_sigmask(signal.SIG_BLOCK, set()):
    sys.exit(3)
"""
        sp.run(['/usr/bin/python3', '-IBS', '-c', code, BASE], timeout=4, check=True)

    @unittest.skipUnless(resource.getrlimit(resource.RLIMIT_NOFILE)[0] > 1024, 'low fd limit')
    def test_wait_accepts_high_descriptors(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        high = fcntl.fcntl(reader, fcntl.F_DUPFD_CLOEXEC, 1024)
        self.addCleanup(os.close, high)
        with r.job_signals() as (_, wait):
            self.assertFalse(wait(high, 0))
            os.write(writer, b'x')
            self.assertTrue(wait(high, 0.5))

    def test_signature_fragments_share_one_deadline(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        os.write(writer, b'YW')
        wait = Mock(side_effect=[True, False])
        with patch.object(time, 'monotonic', side_effect=[1, 4]), \
                self.assertRaisesRegex(ValueError, 'approval timeout'):
            r.read_signature(reader, wait, 10)
        self.assertEqual([c.args for c in wait.call_args_list], [(reader, 9), (reader, 6)])

    def test_signature_requires_one_complete_bounded_line(self):
        for data, expected in [(b'YWJj\n', 'YWJj'), (b'YWJj', None), (b'YWJj\nabc\n', None),
                               (b'x' * 4096, None)]:
            with self.subTest(size=len(data)), r.job_signals() as (_, wait):
                reader, writer = os.pipe()
                self.addCleanup(os.close, reader)
                with os.fdopen(writer, 'wb') as stream:
                    stream.write(data)
                deadline = time.monotonic() + 1
                if expected:
                    self.assertEqual(r.read_signature(reader, wait, deadline), expected)
                else:
                    with self.assertRaises(ValueError):
                        r.read_signature(reader, wait, deadline)

    def test_exited_helper_does_not_prove_job_stopped(self):
        proc = Mock()
        proc.poll.return_value = -signal.SIGTERM
        gate = Mock()
        gate.name = TAG
        with patch.object(r, 'group', return_value=(123, True)), patch.object(sp, 'run') as stop, \
                patch.object(r, 'submit') as release:
            r.finish_job(proc, gate, 'approval')
            stop.assert_called_once_with([r.CTL, 'stop', TAG + '.service'], env=p.ENV, timeout=10, check=True)
            release.assert_called_once_with('release', 'approval')

    def test_lost_terminal_does_not_interrupt_cleanup(self):
        proc, gate = Mock(), Mock()
        proc.poll.return_value = None
        gate.name = TAG
        gate.unlink.side_effect = OSError('busy')
        with patch.object(sys, 'stderr') as err, patch.object(sp, 'run') as stop, \
                patch.object(r, 'submit') as release:
            err.write.side_effect = OSError('terminal closed')
            stop.side_effect = sp.TimeoutExpired('systemctl', 10)
            r.finish_job(proc, gate, 'approval')
            stop.assert_called_once()
            release.assert_called_once_with('release', 'approval')

    def test_release_after_stop_error(self):
        proc = Mock()
        proc.poll.return_value = None
        gate = Mock()
        gate.name = TAG
        approval = object()
        for error in (sp.TimeoutExpired('systemctl', 10), sp.CalledProcessError(1, 'systemctl'),
                      FileNotFoundError('systemctl')):
            with self.subTest(error=error), patch.object(sp, 'run', side_effect=error), \
                    patch.object(r, 'submit') as submit, redirect_stderr(io.StringIO()) as err:
                r.finish_job(proc, gate, approval)
                submit.assert_called_once_with('release', approval)
                self.assertIn('stop', err.getvalue())

    def test_gate_error_still_stops_waiter_without_approval(self):
        proc = Mock()
        proc.poll.return_value = None
        gate = Mock()
        gate.name = TAG
        gate.unlink.side_effect = OSError('gate busy')
        with patch.object(sp, 'run') as stop, patch.object(r, 'submit') as submit, \
                redirect_stderr(io.StringIO()) as err:
            r.finish_job(proc, gate, None)
        self.assertIn('gate busy', err.getvalue())
        stop.assert_called_once_with([r.CTL, 'stop', TAG + '.service'], env=p.ENV, timeout=10, check=True)
        submit.assert_not_called()


class DescriptorExecution(unittest.TestCase):
    def launch(self, path, argv):
        code = """
import os, sys
sys.path.insert(0, sys.argv[1])
import runtime as r
with open(sys.argv[2], 'rb') as stream:
    r.executable_hash(stream)
    r.execute(stream.fileno(), sys.argv[3:], r.p.ENV, r.boot_ns() + 5_000_000_000)
"""
        return sp.check_output(['/usr/bin/python3', '-IBS', '-c', code, BASE, path, *argv],
                               env=p.ENV, timeout=10)

    def test_native_preserves_invocation_name(self):
        out = self.launch('/usr/bin/sh', ['chosen-name', '-c', 'printf "%s" "$0"'])
        self.assertEqual(out, b'chosen-name')

    def test_jail_shebang_runs_by_descriptor(self):
        out = self.launch(BASE.parent/'jail', ['/usr/local/bin/jail', '--help'])
        self.assertIn(b'--network', out)


class Scope(unittest.TestCase):
    def test_ambiguous_options_stop_before_signing_or_preparation(self):
        run = ['run', '--user', 'alice', '--ip', '192.0.2.1', '--port', '80', '--seconds', '10']
        approve = ['approve', '--key', 'jobs', '--policy', 'a'*64, '--host', HOST]
        sign = ['sign', '--key', 'admin', '--grants', 'jobs.pub', '--out', 'policy',
                '--host', HOST, '--revision', '1', '--rules', 'rules']
        signer = Mock()
        with patch.object(r, 'prepare') as prepare, patch.object(r, 'run_job') as launch, \
                patch.dict(cli.__globals__, policy_sign=signer, job_sign=signer):
            for args in ([*run, '--seconds=7200'], [*run, '--proto', 'tcp', '--proto', 'udp'],
                         [*approve, '--host', 'e'*32], [*sign, '--key', 'jobs'],
                         [*sign, '--rules', 'other'], [*sign[:-2], '--disable', '--disable']):
                with self.subTest(args=args), redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as exc:
                        cli(args)
                    self.assertEqual(exc.exception.code, 2)
                    self.assertIn('duplicate option', err.getvalue())
            prepare.assert_not_called()
            signer.assert_not_called()
            cli([*sign[:-2], '--disable'])
            self.assertIs(signer.call_args.args[0].disable, True)
            cli([*run, '--', '/usr/bin/echo', '--seconds', '20', '--seconds', '30'])
            args = launch.call_args.args[0]
            self.assertEqual((args.proto, args.seconds, args.cwd), ('tcp', 10, None))
            self.assertEqual(args.argv, ['--', '/usr/bin/echo', '--seconds', '20', '--seconds', '30'])

    def test_unit_contract(self):
        def unit(name):
            cfg = configparser.ConfigParser(interpolation=None)
            self.assertTrue(cfg.read(BASE / 'systemd' / name))
            return cfg
        sock = unit('jail-network.socket')
        writer = unit('jail-network.service')
        boot = unit('jail-network-boot.service')
        self.assertEqual(sock['Socket']['ListenNetlink'], 'netfilter 0')
        self.assertEqual(sock['Socket']['FileDescriptorName'], 'jail-owner')
        self.assertEqual(sock['Socket']['Service'], 'jail-network.service')
        self.assertEqual(writer['Service']['Type'], 'oneshot')
        # Two quick admissions and releases plus a status probe must fit.
        self.assertGreaterEqual(writer['Unit'].getint('StartLimitBurst'), 7)
        self.assertEqual(writer['Service']['RemainAfterExit'], 'no')
        self.assertEqual(writer['Service']['ExecStart'], '/usr/local/lib/jail/helper _worker')
        self.assertEqual(boot['Service']['ExecStart'], '/usr/local/lib/jail/helper _start')
        self.assertNotIn('Install', writer)
        self.assertNotIn('Install', sock)

    def test_stage_install(self):
        with tempfile.TemporaryDirectory(dir=BASE, suffix=' stage') as d:
            dest = Path(d)
            for _ in range(2):
                sp.run(['/usr/bin/make', '-C', BASE, 'DESTDIR='+d, 'install'],
                       capture_output=True, check=True, env=dict(p.ENV, TMPDIR=d))
                self.assertEqual(list((dest/'usr/local/bin').iterdir()), [dest/'usr/local/bin/jail'])
                self.assertFalse(os.path.lexists(dest/'usr/local/sbin'))
            installed = dest / 'usr/local/lib/jail/helper'
            self.assertEqual(installed.stat().st_mode & 0o777, 0o755)
            self.assertEqual((dest/'etc/jail').stat().st_mode & 0o777, 0o700)
            self.assertFalse(list((dest/'etc/systemd/system').glob('*.wants')))
            self.assertFalse(list((dest/'etc/jail').iterdir()))
            self.assertIn(b'enroll', sp.check_output([str(installed), '--help'], env=p.ENV))
            client = dest/'usr/local/bin/jail'
            self.assertEqual(client.read_bytes(), (BASE.parent/'jail').read_bytes())
            self.assertIn(b'--preview', sp.check_output([str(client), '-a', '--help'], env=p.ENV))

    def test_install_preserves_unrelated_dangling_symlink(self):
        with tempfile.TemporaryDirectory(dir=BASE) as d:
            link = Path(d)/'usr/local/bin/jail'
            link.parent.mkdir(parents=True)
            link.symlink_to('missing-program')
            result = sp.run(['/usr/bin/make', '-C', BASE, 'DESTDIR='+d, 'install'],
                            capture_output=True, env=dict(p.ENV, TMPDIR=d))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'Refusing to replace', result.stderr)
            self.assertEqual(os.readlink(link), 'missing-program')
            self.assertFalse((Path(d)/'usr/local/lib/jail/helper').exists())

    def test_install_preserves_client_needed_by_old_running_installation(self):
        with tempfile.TemporaryDirectory(dir=BASE) as d:
            old = Path(d)/'run/allow-network/active'
            old.parent.mkdir(parents=True)
            old.touch()
            result = sp.run(['/usr/bin/make', '-C', BASE, 'DESTDIR='+d, 'install'],
                            capture_output=True, env=dict(p.ENV, TMPDIR=d))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'Retire the previous', result.stderr)
            self.assertFalse((Path(d)/'usr/local/lib/jail/helper').exists())

    def test_untrusted_admin_action_not_dispatched(self):
        with patch.object(r, 'check_live', return_value={}), patch.object(r,'activate') as activate:
            with self.assertRaises(ValueError):
                r.dispatch(Mock(), {'op':'unlock'})
            activate.assert_not_called()

    def test_worker_refuses_foreign_parent(self):
        with patch.object(r.os, 'getppid', return_value=33), patch.object(socket,'socket') as sock:
            with self.assertRaisesRegex(ValueError,'systemd'):
                r.worker()
            sock.assert_not_called()

    def test_native_files(self):
        for path in (BASE/'policy.nft', BASE/'examples/forward.nft'):
            text = p.installation(path.read_text()).decode()
            self.assertIn('create table inet jail {', text)
            self.assertEqual(text.count('flags owner,persist;'), 1)
            self.assertIn('hook input priority 250; policy accept;', text)
            for chain in ('jail_input', 'jail_output'):
                prefix = 'add rule inet jail ' + chain + ' '
                first = next(line for line in text.splitlines() if line.startswith(prefix))
                self.assertEqual(first, prefix + 'meta nfproto ipv6 drop')
            self.assertIn('hook output priority 250; policy drop;', text)
            self.assertIn('ct direction reply ct state established accept', text)
            self.assertEqual(text.count('socket cgroupv2 level 2'), 2)
            self.assertEqual('hook forward' in text, path.parent.name == 'examples')
            self.assertNotIn('flush ruleset', text)

    def test_native_boundary(self):
        for text in ('flush ruleset', 'table inet jail { } table inet wrong { }',
                     RULES.replace('table inet jail', 'table inet previous'),
                     RULES + 'delete table inet unrelated', RULES + 'include "x"',
                     RULES.replace('outbound', 'outbound \\'), RULES + '"', RULES + '\0',
                     'table inet jail { chain outbound {', 'table inet bad {}',
                     'table inet jail { include "x" }', 'table inet jail { } # {\n }'):
            with self.subTest(text=text[-60:]), self.assertRaises(ValueError):
                p.installation(text)

    def test_duplicate_json(self):
        with self.assertRaises(ValueError):
            p.parse(b'{"policy":{"port":80,"port":443}}')

    def test_malformed_json(self):
        for value in (b'NaN', b'-Infinity', b'Infinity', b'1e5000'):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'JSON number'):
                p.parse(b'{"at":' + value + b'}')
        self.assertEqual(p.parse(b'{"at":1.25}'), {'at': 1.25})
        # The decoder's recursion limit depends on the interpreter and stack.
        with patch.object(p.json, 'loads', side_effect=RecursionError), \
                self.assertRaisesRegex(ValueError, 'nesting'):
            p.parse(b'[]')

    def test_refuse_non_owner_hooks(self):
        for hook in ('input', 'prerouting', 'postrouting', 'ingress', 'output'):
            doc = dump()
            doc['nftables'].append({'chain': dict(family='inet', table=nf.NAME,
                name='forward', type='filter', hook=hook, policy='accept', prio=20)})
            with self.assertRaises(ValueError):
                p.normalize(doc)

    def test_forward_owner_preserved(self):
        doc = dump()
        fwd = {'chain': dict(family='inet', table=nf.NAME, name='forward',
                            type='filter', hook='forward', policy='accept', prio=-3)}
        doc['nftables'].append(fwd)
        self.assertIn(fwd, p.normalize(doc))

    def test_ipv6_drop_is_mandatory_and_first(self):
        for chain in ('jail_input', 'jail_output'):
            for change in ('omit', 'accept first', 'wrong family', 'wrong verdict'):
                doc = dump()
                rows = doc['nftables']
                idx = next(i for i, row in enumerate(rows) if row.get('rule', {}).get('chain') == chain)
                expr = rows[idx]['rule']['expr']
                if change == 'omit':
                    del rows[idx]
                elif change == 'accept first':
                    rows.insert(idx, {'rule': dict(rows[idx]['rule'], expr=[{'accept': None}])})
                elif change == 'wrong family':
                    expr[0]['match']['right'] = 'ipv4'
                else:
                    expr[1] = {'accept': None}
                with self.subTest(chain=chain, change=change), self.assertRaises(ValueError):
                    p.normalize(doc)

    def test_bad_dump(self):
        for idx, changes in [(1, {'name':'other'}), (2, {'policy':'accept'}), (2, {'prio':1}),
                             (3, {'table':'other'}), (4, {'family':'ip'}),
                             (4, {'policy':'drop'}), (4, {'name':'custom_input'}),
                             (8, {'flags':[]}), (9, {'elem':[3]}), (9, {'type':'inet_service'})]:
            doc = dump()
            next(iter(doc['nftables'][idx].values())).update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                p.normalize(doc)

    def test_no_grant_reference_in_forward(self):
        doc = dump()
        doc['nftables'][7]['rule'].update(chain='forward', expr=[{'set':'@tcp4'}])
        with self.assertRaises(ValueError):
            p.normalize(doc)

    def test_static_fingerprint(self):
        doc = dump()
        before = p.normalize(doc)
        doc['nftables'][1]['table'].update(flags=['owner', 'persist'], handle=33)
        doc['nftables'][8]['set']['elem'] = ['dynamic']
        self.assertEqual(before, p.normalize(doc, True))
        doc['nftables'][7]['rule']['expr'] = [{'accept':None}]
        self.assertNotEqual(before, p.normalize(doc, True))

    def test_job_bounds(self):
        for field, value in [('uid', 0), ('gid', 0), ('seconds', True), ('seconds', 9), ('port', 0),
                             ('seconds', 7201), ('ip','127.0.0.1'), ('ip','::1'), ('ip','::ffff:192.0.2.1'), ('ip','224.0.0.1'),
                             ('port', 65536), ('proto','icmp'), ('argv', ['relative']), ('tag','../a'), ('tag', None),
                             ('cwd', 'relative'), ('cwd', '/a/../b'), ('path', 'relative'),
                             ('path', '/usr/bin/x\0'), ('domain', 'lock-job-v1'),
                             ('domain', 'lock-job-v2'), ('tag', 'lg' + 'a' * 32),
                             ('cgroup',0), ('issued',int(time.time())+90)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                p.check_job(dict(job(), **{field:value}))

    def test_expiry(self):
        msg = job()
        p.check_job(msg, msg['issued'] + 149)
        with self.assertRaises(ValueError):
            p.check_job(msg, msg['issued'] + 150)

    def test_namespace_gate(self):
        with patch.object(p.os, 'stat', return_value=Mock(st_ino=1)), patch.object(p, 'nft') as nft:
            with self.assertRaisesRegex(ValueError, 'host network'):
                p.compile_native(RULES, 1)
            nft.assert_not_called()

    def test_no_worker_auto_start(self):
        with patch.object(r, 'RUN', BASE), patch.object(r, 'locked', return_value=ExitStack()), \
                patch.object(sp, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'no verified network policy'):
                r.submit('grant')
            run.assert_not_called()

    def test_inactive_socket_never_starts_a_worker(self):
        with tempfile.TemporaryDirectory(dir=BASE) as d, patch.object(r, 'RUN', Path(d)), \
                patch.object(sp, 'run', return_value=Mock(returncode=3)) as run:
            (r.RUN / 'state.json').touch()
            for op in ('status', 'grant', 'release'):
                with self.subTest(op=op), self.assertRaisesRegex(ValueError, 'owner socket inactive'):
                    r.submit(op)
                run.assert_called_once_with([r.CTL, 'is-active', '--quiet', 'jail-network.socket'],
                                            timeout=5, env=p.ENV)
                self.assertFalse((r.RUN / 'request').exists())
                run.reset_mock()


class Keys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(dir=BASE)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.d = Path(cls.temp.name)
        cls.pubs = {}
        for label in ['admin', 'grant']:
            path = cls.d / label
            sp.run([p.SSH, '-q', '-t', 'ed25519', '-N', '', '-f', str(path)],
                   check=True, env=p.ENV)
            cls.pubs[label] = p.keyline(path.with_suffix('.pub').read_text())
        cls.msg = dict(domain=p.POLICY, host=HOST, action='apply', previous=p.ZERO,
                       revision=1, grant_key=cls.pubs['grant'], rules=RULES,
                       engine=p.sha(p.ENGINE.read_bytes()))
        cls.signed = p.sign(cls.msg, cls.d/'admin', p.POLICY)

    def test_real_approval(self):
        self.assertEqual(p.verify(self.signed, self.pubs['admin'], p.POLICY, self.d), self.msg)
        p.successor(None, self.msg, HOST, self.pubs['admin'])

    def test_legacy_policy_namespace_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'wrong policy identity'):
            p.check_record(dict(self.msg, domain='lock-policy-v1'))

    def setup_storage(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.d)))
        for name in ('CONFIG', 'STORE', 'RUN'):
            part = folder / name
            part.mkdir()
            self.enterContext(patch.object(r, name, part))
        # Use real signatures and files. Substitute root ownership and the namespace compiler.
        self.enterContext(patch.object(r, 'safe'))
        self.enterContext(patch.object(r, 'read', side_effect=lambda path: path.read_bytes()))

    def setup_ledger(self):
        self.setup_storage()
        plan = self.enterContext(patch.object(r, 'plan', return_value=p.normalize(dump())))
        r.write(r.CONFIG / 'identity.json', p.pack(dict(host=HOST, owner=self.pubs['admin'])))
        head = dict(host=HOST, revision=0, digest=p.ZERO, compiled=p.ZERO)
        r.write(r.STORE / 'head.json', p.pack(head))
        return plan

    def test_enrollment_retries_only_pending_identity(self):
        self.setup_storage()
        head = r.STORE / 'head.json'
        dest = r.CONFIG / 'identity.json'
        replace = os.replace

        for failed in (head, dest):
            def interrupt(src, path):
                if path == failed:
                    raise OSError('disk full')
                replace(src, path)

            with patch.object(os, 'replace', side_effect=interrupt), self.assertRaisesRegex(OSError, 'disk full'):
                r.enroll(self.pubs['admin'])
            self.assertFalse(dest.exists())
            pending = (r.CONFIG / 'enrolling.json').read_bytes()
            with self.assertRaises(ValueError):
                r.enroll(self.pubs['grant'])
            self.assertEqual((r.CONFIG / 'enrolling.json').read_bytes(), pending)

        initial = head.read_bytes()
        head.write_bytes(p.pack(dict(p.parse(initial), revision=1)))
        with self.assertRaises(ValueError):
            r.enroll(self.pubs['admin'])
        self.assertEqual(p.parse(head.read_bytes())['revision'], 1)
        head.write_bytes(initial)
        self.assertEqual(r.enroll(self.pubs['admin']), p.parse(pending))
        self.assertFalse((r.CONFIG / 'enrolling.json').exists())
        self.assertIsNone(r.committed())
        with self.assertRaisesRegex(ValueError, 'already enrolled'):
            r.enroll(self.pubs['admin'])

    def test_missing_ledger_does_not_reset_enrollment(self):
        self.setup_ledger()
        (r.STORE / 'head.json').unlink()
        with self.assertRaisesRegex(ValueError, 'already enrolled'):
            r.enroll(self.pubs['admin'])
        self.assertFalse((r.STORE / 'head.json').exists())

    def test_stage_ledger(self):
        self.setup_ledger()
        body = p.pack(self.signed)
        self.assertFalse(r.stage(body, False)['staged'])
        self.assertIsNone(r.committed())
        r.stage(body, True)
        self.assertEqual(r.committed(), self.signed)
        with self.assertRaises(ValueError):
            r.stage(body, True)
        nxt = dict(self.msg, revision=2, previous=p.sha(p.pack(self.msg)))
        second = p.sign(nxt, self.d / 'admin', p.POLICY)
        r.stage(p.pack(second), True)
        self.assertEqual(r.committed(), second)
        r.write(r.CONFIG / 'next.json', body)
        with self.assertRaisesRegex(ValueError, 'rollback'):
            r.committed()

    def test_identity_waits_for_stage_to_publish_head(self):
        self.setup_ledger()
        head = r.STORE / 'head.json'
        initial = head.read_bytes()
        staged = r.stage(p.pack(self.signed), True)
        committed = head.read_bytes()
        # Stage has replaced next.json but has not yet committed head.json.
        holder = self.enterContext((r.RUN / 'client.lock').open('w'))
        fcntl.flock(holder, fcntl.LOCK_EX)
        r.write(head, initial)

        def finish_stage(_):
            r.write(head, committed)
            holder.close()

        with patch.object(r, 'time', wraps=time) as clock, \
                patch.object(r, 'prepare'), redirect_stdout(io.StringIO()) as output:
            clock.sleep.side_effect = finish_stage
            cli(['identity'])
        clock.sleep.assert_called_once()
        self.assertEqual(p.parse(output.getvalue()), dict(host=HOST, owner=self.pubs['admin'],
                         revision=1, digest=staged['digest'], action='apply'))

    def change_engine(self):
        engine = r.CONFIG / 'engine.nft'
        engine.write_bytes(p.ENGINE.read_bytes() + b'# updated engine\n')
        self.enterContext(patch.object(p, 'ENGINE', engine))
        return dict(self.msg, revision=2, previous=p.sha(p.pack(self.msg)),
                    engine=p.sha(engine.read_bytes()))

    def test_signed_engine_upgrade(self):
        self.setup_ledger()
        r.stage(p.pack(self.signed), True)
        candidate = self.change_engine()
        second = p.sign(candidate, self.d / 'admin', p.POLICY)
        body = p.pack(second)
        self.assertFalse(r.stage(body, False)['staged'])
        self.assertEqual(p.parse((r.CONFIG / 'next.json').read_bytes()), self.signed)
        self.assertEqual(p.parse((r.STORE / 'head.json').read_bytes())['revision'], 1)

        # The old record proves history only. Neither boot nor live status may use it.
        with self.assertRaisesRegex(ValueError, 'different engine'):
            r.activate(Mock())
        state = dict(boot='e' * 32, envelope=self.signed, digest=p.sha(p.pack(self.msg)),
                     handle=5, port=44, cookie='socket-a', rules=p.ZERO)
        r.write(r.RUN / 'state.json', p.pack(state))
        with patch.object(r, 'boot_id', return_value=state['boot']):
            with self.assertRaisesRegex(ValueError, 'different engine'):
                r.check_live(Mock())
        self.assertTrue(r.stage(body, True)['staged'])
        self.assertEqual(r.committed(), second)
        with self.assertRaisesRegex(ValueError, 'nonconsecutive'):
            r.stage(body, True)

    def test_engine_upgrade_requires_verified_history(self):
        plan = self.setup_ledger()
        r.stage(p.pack(self.signed), True)
        plan.reset_mock()
        candidate = self.change_engine()
        for change, error in [({'engine': self.msg['engine']}, 'different engine'),
                              ({'previous': 'a' * 64}, 'nonconsecutive'),
                              ({'revision': 3}, 'nonconsecutive')]:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, error):
                doc = p.sign(dict(candidate, **change), self.d / 'admin', p.POLICY)
                r.stage(p.pack(doc), True)

        body = p.pack(p.sign(candidate, self.d / 'admin', p.POLICY))
        other = p.sign(dict(self.msg, rules=RULES + ' '), self.d / 'admin', p.POLICY)
        for prior, error in [(dict(other, message=self.msg), 'signature rejected'),
                             (other, 'rollback')]:
            r.write(r.CONFIG / 'next.json', p.pack(prior))
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                r.stage(body, True)
        plan.assert_not_called()
        self.assertEqual(p.parse((r.STORE / 'head.json').read_bytes())['revision'], 1)

    def test_interrupted_write(self):
        dest = self.d / 'atomic-write'
        dest.write_bytes(b'old')
        with patch.object(r,'safe'), patch.object(os,'replace',side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                r.write(dest,b'new')
        self.assertEqual(dest.read_bytes(), b'old')

    def test_interrupted_first_stage_requires_exact_signed_retry(self):
        self.setup_ledger()
        body = p.pack(self.signed)
        (r.CONFIG / 'next.json').write_bytes(body)
        other = p.sign(dict(self.msg, rules=RULES+' '), self.d/'admin', p.POLICY)
        with self.assertRaisesRegex(ValueError, 'interrupted first stage'):
            r.committed()
        with self.assertRaisesRegex(ValueError, 'interrupted first stage'):
            r.stage(p.pack(other), True)
        self.assertFalse(r.stage(body, False)['staged'])
        self.assertTrue(r.stage(body, True)['staged'])
        self.assertEqual(r.committed(), self.signed)

    def test_interrupted_pair_requires_exact_signed_retry(self):
        self.setup_ledger()
        original = p.pack(self.signed)
        r.stage(original, True)
        candidate = self.change_engine()
        successor = p.sign(candidate, self.d/'admin', p.POLICY)
        body = p.pack(successor)
        head = r.STORE / 'head.json'
        previous = r.CONFIG / 'previous.json'
        old_head = head.read_bytes()
        write = r.write

        def interrupt(path, data):
            if path == head:
                raise OSError('interrupted head')
            write(path, data)

        with patch.object(r, 'write', side_effect=interrupt), self.assertRaisesRegex(OSError, 'head'):
            r.stage(body, True)
        self.assertEqual(previous.read_bytes(), original)
        self.assertEqual((r.CONFIG / 'next.json').read_bytes(), body)
        with self.assertRaisesRegex(ValueError, 'interrupted'):
            r.committed()
        other = p.sign(dict(candidate, rules=RULES+' '), self.d/'admin', p.POLICY)
        with self.assertRaisesRegex(ValueError, 'interrupted'):
            r.stage(p.pack(other), True)
        previous.write_bytes(p.pack(other))
        with self.assertRaisesRegex(ValueError, 'interrupted'):
            r.stage(body, True)
        previous.write_bytes(original)
        self.assertFalse(r.stage(body, False)['staged'])
        self.assertEqual(head.read_bytes(), old_head)
        self.assertTrue(r.stage(body, True)['staged'])
        self.assertEqual(r.committed(), successor)
        with self.assertRaisesRegex(ValueError, 'nonconsecutive'):
            r.stage(body, True)

    def test_readback_before_success(self):
        net = Mock(port=22,cookie='cookie')
        net.info.side_effect = [None,nf.Table(4,4,0)]
        with patch.object(r,'RUN',self.d), patch.object(r,'committed',return_value=self.signed), \
             patch.object(r,'read',return_value=p.pack(dict(compiled=p.sha(p.pack(p.normalize(dump()))),digest=p.sha(p.pack(self.msg))))), \
             patch.object(r,'plan',return_value=p.normalize(dump())), patch.object(p,'nft',return_value=b'{"nftables":[]}') as nft, \
             patch.object(r,'live_rows',return_value=[]), patch.object(r,'write') as record:
            with self.assertRaisesRegex(ValueError,'mismatch'):
                r.activate(net)
            record.assert_not_called()
            self.assertEqual(nft.call_count, 3)
            self.assertEqual([call.args[0] for call in nft.call_args_list],
                             [['-j', 'list', 'tables'], ['-c', '-f', '-'], ['-f', '-']])
            net.adopt.assert_called_once_with(4)

    def test_bad_orphan_no_state(self):
        net = Mock()
        net.info.side_effect = [None,nf.Table(4,0,0)]
        with patch.object(r,'RUN',self.d), patch.object(r,'committed',return_value=self.signed), \
             patch.object(r,'read',return_value=p.pack(dict(compiled=p.sha(p.pack(p.normalize(dump()))),digest=p.sha(p.pack(self.msg))))), \
             patch.object(r,'plan',return_value=p.normalize(dump())), patch.object(p,'nft',return_value=b'{"nftables":[]}'), \
             patch.object(r,'write') as record:
            with self.assertRaisesRegex(ValueError,'orphan'):
                r.activate(net)
            record.assert_not_called()
            net.adopt.assert_not_called()

    def test_tamper(self):
        for delta in ({'revision':2}, {'rules':RULES + ' '}, {'action':'disable'}, {'host':'0'*32}):
            envelope = dict(self.signed, message=dict(self.msg, **delta))
            with self.assertRaises(ValueError):
                p.verify(envelope, self.pubs['admin'], p.POLICY, self.d)

    def test_mismatched_keys(self):
        with self.assertRaises(ValueError):
            p.verify(self.signed, self.pubs['grant'], p.POLICY, self.d)
        with self.assertRaises(ValueError):
            p.successor(None, self.msg, HOST, self.pubs['grant'])

    def test_namespace_binding(self):
        forged = p.sign(self.msg, self.d/'admin', p.JOB)
        with self.assertRaises(ValueError):
            p.verify(forged, self.pubs['admin'], p.POLICY, self.d)

    def test_signer_input(self):
        for value in (None, 123, 'dummy', self.pubs['admin'] + '\n' + self.pubs['grant'],
                      'ssh-ed25519 AAAA', 'sk-ssh-ed25519@openssh.com AAAA'):
            with self.assertRaises(ValueError):
                p.keyline(value)

    def test_successor(self):
        next_msg = dict(self.msg, revision=2, previous=p.sha(p.pack(self.msg)))
        p.successor(self.msg, next_msg, HOST, self.pubs['admin'])
        p.successor(self.msg, dict(next_msg, action='disable', rules=''), HOST, self.pubs['admin'])
        for delta in ({'revision':3}, {'previous':'1'*64}, {'host':'2'*32}, {'engine':'9'*64},
                      {'action':'disable'}, {'revision':True}, {'extra':0}):
            with self.assertRaises(ValueError):
                p.successor(self.msg, dict(next_msg, **delta), HOST, self.pubs['admin'])
        with self.assertRaises(ValueError):
            p.successor(next_msg, self.msg, HOST, self.pubs['admin'])

    def test_job_replay_and_binding(self):
        stub = Mock()
        stub.grant.return_value = 59500
        state = dict(envelope=self.signed, boot='e'*32, digest='a'*64)
        with tempfile.TemporaryDirectory(dir=self.d) as folder, patch.object(r, 'RUN', Path(folder)), \
             patch.object(r, 'check_live', return_value=state), patch.object(r, 'group', return_value=(1025, True)):
            for field in ('boot','host','policy'):
                msg = dict(job(), **{field:'0'*len(job()[field])})
                with self.assertRaises(ValueError):
                    r.authorize(stub, state, p.sign(msg, self.d/'grant', p.JOB), False)
            stub.grant.assert_not_called()
            env = p.sign(job(), self.d/'grant', p.JOB)
            with patch.object(r, 'boot_ns', return_value=1000000000):
                receipt = r.authorize(stub, state, env, False)
            self.assertEqual(receipt, dict(status='granted', tag=TAG, deadline_ns=60500000000))
            with self.assertRaisesRegex(ValueError, 'consumed'):
                r.authorize(stub, state, env, False)
            with self.assertRaisesRegex(ValueError, 'populated'):
                r.authorize(stub, state, env, True)
            stub.grant.assert_called_once()
            stub.revoke.assert_not_called()

    def test_no_retry_after_uncertain_commit(self):
        stub = Mock()
        stub.grant.side_effect = TimeoutError('acknowledgment lost')
        state = dict(envelope=self.signed, boot='e'*32, digest='a'*64)
        env = p.sign(job(), self.d/'grant', p.JOB)
        with tempfile.TemporaryDirectory(dir=self.d) as folder, patch.object(r, 'RUN', Path(folder)), \
             patch.object(r, 'group', return_value=(1025, True)):
            with self.assertRaises(TimeoutError):
                r.authorize(stub, state, env, False)
            with self.assertRaisesRegex(ValueError, 'consumed'):
                r.authorize(stub, state, env, False)
            stub.grant.assert_called_once()

    def test_delayed_readback_is_refused(self):
        net = Mock()
        net.grant.return_value = 9000
        state = dict(envelope=self.signed, boot='e'*32, digest='a'*64)
        env = p.sign(job(), self.d/'grant', p.JOB)
        with tempfile.TemporaryDirectory(dir=self.d) as folder, patch.object(r, 'RUN', Path(folder)), \
                patch.object(r, 'group', return_value=(1025, True)), patch.object(r, 'check_live'), \
                patch.object(r, 'boot_ns', side_effect=[1, 9_000_000_001]):
            with self.assertRaisesRegex(ValueError, 'expired before launch'):
                r.authorize(net, state, env, False)
            net.grant.assert_called_once()

    def test_approval_cli(self):
        with tempfile.TemporaryDirectory(dir=self.d) as folder, patch.object(os, 'geteuid', return_value=1000), \
             patch.dict(cli.__globals__, ask=lambda _: 'SIGN'), redirect_stdout(io.StringIO()):
            dest = Path(folder)/'out'
            cli(['sign', '--host', HOST, '--revision','1', '--rules',str(BASE/'policy.nft'),
                 '--grants',str(self.d/'grant.pub'), '--key',str(self.d/'admin'), '--out',str(dest)])
            self.assertEqual(p.verify(p.parse(dest.read_bytes()), self.pubs['admin'], p.POLICY, self.d), self.msg)

    def test_no_grant_without_cgroup(self):
        stub = Mock()
        with patch.object(r, 'RUN', self.d), patch.object(r, 'group', return_value=(1025,False)):
            with self.assertRaisesRegex(ValueError, 'gate'):
                r.authorize(stub, dict(envelope=self.signed, boot='e'*32, digest='a'*64),
                            p.sign(job(), self.d/'grant', p.JOB), False)
            stub.grant.assert_not_called()

    def test_active_checks(self):
        net = Mock(port=44, cookie='socket-a')
        net.info.return_value = nf.Table(5, 6, 44)
        rows = p.normalize(dump())
        state = dict(boot='e'*32, envelope=self.signed, digest=p.sha(p.pack(self.msg)),
                     handle=5, port=44, cookie='socket-a', rules=p.sha(p.pack(rows)))
        with patch.object(r,'read',return_value=p.pack(state)), patch.object(r,'approved',return_value=self.msg), \
             patch.object(r,'boot_id',return_value='e'*32), patch.object(r,'live_rows',return_value=rows):
            self.assertEqual(r.check_live(net), dict(state, forward_in_table=False))
            for wrong in (None, nf.Table(5,4,0), nf.Table(6,6,44), nf.Table(5,6,77)):
                net.info.return_value = wrong
                with self.assertRaises(ValueError):
                    r.check_live(net)
            net.info.return_value = nf.Table(5,6,44)
            net.cookie = 'other'
            with self.assertRaises(ValueError):
                r.check_live(net)
            net.cookie = 'socket-a'
            rows.clear()
            with self.assertRaises(ValueError):
                r.check_live(net)

    def test_no_takeover(self):
        net = Mock()
        with patch.object(r, 'RUN', self.d), patch.object(r,'committed',return_value=self.signed), \
             patch.object(p, 'nft') as nft:
            with self.assertRaisesRegex(ValueError, 'existing table'):
                r.activate(net)
            net.adopt.assert_not_called()
            nft.assert_not_called()

    def test_disable_never_deletes(self):
        net = Mock()
        net.info.return_value = None
        with patch.object(r, 'RUN', self.d), patch.object(r,'committed',
             return_value=dict(self.signed,message=dict(self.msg,action='disable'))), patch.object(p,'nft') as nft:
            self.assertIn('disabled',r.activate(net)['status'])
            nft.assert_not_called()

    def test_legacy_table_blocks_activation_before_any_write(self):
        net = Mock()
        net.info.return_value = None
        tables = p.pack({'nftables': [{'table': {'name': 'lock_old', 'family': 'inet', 'flags': ['persist']}}]})
        with patch.object(r, 'RUN', self.d), patch.object(r, 'committed', return_value=self.signed), \
             patch.object(p, 'nft', return_value=tables) as nft:
            with self.assertRaisesRegex(ValueError, 'legacy firewall table'):
                r.activate(net)
            nft.assert_called_once_with(['-j', 'list', 'tables'])
            net.adopt.assert_not_called()


class Wire(unittest.TestCase):
    def test_table_fields(self):
        raw = nf.attr(1,b'jail\0') + nf.attr(2,struct.pack('!I',6))
        raw += nf.attr(4,struct.pack('!Q',10)) + nf.attr(7,struct.pack('!I',81))
        self.assertEqual(nf.table_info(raw), nf.Table(10,6,81))
        with self.assertRaises(ValueError):
            nf.table_info(raw[:-1])

    def test_bad_attributes(self):
        for raw in (b'a', bytes(4), nf.attr(4,b'ab')*2, b'\x08\0\x01\0'):
            with self.assertRaises(ValueError):
                nf.attrs(raw)

    def test_bad_frames(self):
        for raw in (b'a', bytes(17), nf.packet(16,32)[:-1]):
            with self.assertRaises(ValueError):
                list(nf.frames(raw))

    def test_tuple(self):
        key = nf.lease_key(1, '192.0.2.1', 443)
        self.assertEqual(key, (1).to_bytes(8,sys.byteorder) + bytes.fromhex('c000020101bb0000'))
        element = nf.element('udp',key,10000)
        attrs = nf.attrs(element)
        self.assertEqual(attrs[2], b'udp4\0')
        item = nf.attrs(nf.attrs(attrs[3])[1])
        self.assertEqual(nf.attrs(item[1])[1],key)
        self.assertEqual(nf.number(item[4],8),10000)

    def test_expiry(self):
        key = nf.lease_key(12,'192.0.2.10',443)
        item = (nf.attr(0x8001, nf.attr(1,key)) + nf.attr(8,b'') +
                nf.attr(4, struct.pack('!Q', 10000)) + nf.attr(8,b'') + nf.attr(5, struct.pack('!Q', 8930)))
        data = nf.attr(1,b'jail\0') + nf.attr(2,b'tcp4\0') + nf.attr(0x8003,nf.attr(0x8001,item))
        self.assertEqual(nf.expiration(data, 'tcp', key),8930)
        with self.assertRaises(ValueError):
            nf.expiration(data,'udp',key)
        with self.assertRaises(ValueError):
            nf.expiration(data,'tcp',bytes(16))

    def test_adoption_requires_orphan(self):
        for info in (None, nf.Table(1,0,0),nf.Table(1,6,108),nf.Table(5,4,0)):
            net = Mock()
            net.info.return_value = info
            with self.assertRaises(ValueError):
                nf.Netfilter.adopt(net,1)
            net.exchange.assert_not_called()

    def test_wrong_owner_after_ack(self):
        net = Mock(port=77)
        net.info.side_effect = [nf.Table(1,4,0), nf.Table(1,6,45)]
        with self.assertRaises(ValueError):
            nf.Netfilter.adopt(net,1)

    def test_netlink_transactions(self):
        sock = Mock(family=socket.AF_NETLINK)
        sock.getsockopt.side_effect = [12, b'1'*8]
        sock.getsockname.return_value = (99,0)
        sock.sendto.side_effect = lambda data, peer: len(data)
        n = nf.Netfilter(sock)
        def ack(error=0, peer=(0,0), flags=0):
            def get(size):
                batch = sock.sendto.call_args[0][0]
                parts = list(nf.frames(batch))
                self.assertEqual([x[0] for x in parts], [16, 0xa0c, 17])
                self.assertEqual(parts[1][1], nf.REQUEST|nf.ACK|nf.EXCL|nf.CREATE)
                frame = nf.HEADER.pack(36,2,0,parts[1][2],99)+struct.pack('=i',error)+batch[20:36]
                return frame, [], flags, peer
            return get
        for receive, failure in [(ack(),None), (ack(-errno.EPERM),PermissionError),
                                 (ack(peer=(44,0)),ValueError), (ack(flags=socket.MSG_TRUNC),ValueError)]:
            sock.recvmsg.side_effect = receive
            if failure:
                with self.assertRaises(failure):
                    n.exchange(12,b'',flags=nf.CREATE|nf.EXCL)
            else:
                n.exchange(12,b'',flags=nf.CREATE|nf.EXCL)

    def test_reject_invalid_milliseconds(self):
        for ms in (0,-1,True,7200001):
            with self.assertRaises(ValueError):
                nf.element('tcp',bytes(16),ms)

    def test_timeout_readback_required(self):
        for remaining in (0, 20000):
            net = Mock()
            net.remaining.return_value = remaining
            with self.assertRaises(ValueError):
                nf.Netfilter.grant(net,'tcp',bytes(16),10000)


if __name__ == '__main__':
    unittest.main()

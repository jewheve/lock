"""Real unprivileged launches. Run on a Linux host with user namespaces."""
import fcntl
import os
from pathlib import Path
import platform
import resource
import runpy
import signal
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


SANDBOX = Path(__file__).resolve().parents[1] / 'jail'


PROBE = r"""
import os,socket,ctypes,errno,resource
def test(condition,name):
    if not condition:
        raise SystemExit('FAILED: '+name)
    print('OK',name)
test(os.getuid()!=0 and os.environ['HOME']=='/home/box' and os.getcwd()=='/home/box','identity and private home')
test(not any(os.path.exists(p) for p in ('/sys','/proc','/root','/var/run','/etc/shadow','/dev/kvm','/dev/net/tun','/usr/local','/opt')), 'hidden paths')
test(not any(v in os.environ for v in ('SSH_AUTH_SOCK','DBUS_SESSION_BUS_ADDRESS','DISPLAY','WAYLAND_DISPLAY','SANDBOX_CANARY')),'environment')
test(not os.path.exists('/etc/ssl') and not os.path.exists('/etc/pki') and
     not os.path.getsize('/etc/resolv.conf'), 'private offline configuration')
lib=ctypes.CDLL(None,use_errno=True)
test(lib.prctl(39,0,0,0,0)==1 and lib.prctl(21,0,0,0,0)==2,'no-new-privileges and seccomp')
test(lib.prctl(0x4c4f434b,0,0,0,0)==-1 and ctypes.get_errno()==errno.ENOMSG,'CLI filter marker')
test(lib.unshare(0x10000000)==-1 and ctypes.get_errno()==errno.EPERM,'nested namespaces refused')
test(os.getppid()==1 and os.getpid()==2,'private PID namespace')
buf = (ctypes.c_uint32*2)(0x20080522,0)
caps = (ctypes.c_uint32*6)()
test(lib.capget(buf,caps)==0 and not any(caps),'empty effective, permitted and inherited capabilities')
test(resource.getrlimit(resource.RLIMIT_CORE)==(0,0),'core dump limit')
for family in (socket.AF_UNIX, socket.AF_NETLINK, socket.AF_INET, socket.AF_INET6):
    try: x=socket.socket(family,socket.SOCK_STREAM)
    except OSError as e: test(e.errno==errno.EPERM,'deny '+family.name)
    else: raise SystemExit('FAILED: sockets available')
try:
    socket.socketpair(type=socket.SOCK_DGRAM)
except OSError as e:
    test(e.errno==errno.EPERM,'deny UNIX datagram socket pairs')
else:
    raise SystemExit('FAILED: unexpected datagram pair')
test(os.statvfs('/').f_flag & os.ST_RDONLY,'read-only root')
test(os.statvfs('/dev').f_flag & os.ST_RDONLY and
     set(os.listdir('/dev'))=={'null','zero','full','random','urandom','shm'},'minimal devices')
import threading
out=[]
t=threading.Thread(target=lambda:out.append(1))
t.start()
t.join()
test(out==[1],'thread creation under filtered clone')
with open('/tmp/check','w') as handle: handle.write('ok')
test(os.listdir('/in')==[] and os.listdir('/home')==['box'],'fresh input and home')
import sys
sys.stdout.flush()
pid = os.fork()
if pid==0:
    os._exit(0)
test(os.waitpid(pid,0)[1]==0,'subprocess')
"""

def launch(*args, **options):
    return subprocess.run([SANDBOX, *args], capture_output=True, timeout=10, **options)


class SnapshotTests(unittest.TestCase):
    """Exercise input validation directly, before any Bubblewrap setup."""

    def test_usr_alias_requires_matching_directory_and_mount_flags(self):
        check_alias = runpy.run_path(str(SANDBOX))['check_usr_alias']
        with tempfile.TemporaryDirectory() as tmp:
            source, alias = Path(tmp) / 'bin', Path(tmp) / 'alias'
            source.mkdir()
            alias.symlink_to(source)
            check_alias(alias, source)
            with self.assertRaisesRegex(ValueError, 'merged /usr'):
                check_alias(alias, tmp)
        # Bind mounts can have different paths and flags for the same inode.
        with patch('os.path.samefile', return_value=True), patch('os.statvfs') as statfs:
            normal = Mock(f_flag=0)
            noexec = Mock(f_flag=os.ST_NOEXEC)
            statfs.side_effect = [normal, normal, noexec, normal]
            check_alias('/bin', '/usr/bin')
            with self.assertRaisesRegex(ValueError, 'mount flags'):
                check_alias('/bin', '/usr/bin')

    def test_resolvers_keep_only_ipv4(self):
        resolvers = runpy.run_path(str(SANDBOX))['resolvers']
        self.assertEqual(resolvers(b'nameserver ::1\nnameserver ::ffff:192.0.2.1\n'), b'')
        valid = b'nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n'
        data = b'nameserver 2001:db8::1\nnameserver invalid\n' + valid + b'nameserver 192.0.2.4\n'
        self.assertEqual(resolvers(data), valid)

    def test_snapshot_is_a_copy(self):
        snapshot = runpy.run_path(str(SANDBOX))['snapshot']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'chosen'
            path.write_bytes(b'first')
            data = snapshot(str(path))
            path.write_bytes(b'second')
            self.assertEqual(data, b'first')

    def test_snapshot_name_and_size_limits(self):
        box = runpy.run_path(str(SANDBOX))
        with tempfile.TemporaryDirectory() as tmp:
            for name in ('-option', 'a' * 129):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'invalid destination'):
                    box['input_layout']([box['default_input'](str(Path(tmp) / name))])
            hidden = launch('--file', Path(tmp) / '.hidden', 'true')
            self.assertEqual(hidden.returncode, 2)
            self.assertIn(b'use --file-as', hidden.stderr)
            path = Path(tmp) / 'oversized'
            with path.open('wb') as f:
                f.truncate(16 * 1024 * 1024 + 1)
            with self.assertRaisesRegex(ValueError, '16 MiB'):
                box['snapshot'](str(path))

    def test_snapshot_unicode_and_spaces(self):
        box = runpy.run_path(str(SANDBOX))
        for name in ('تقرير المراجعة.pdf', 'مُراجعة ٢.txt', 'Budget (2026).txt', 'cafe\u0301.txt'):
            with self.subTest(name=name):
                src = '/source/' + name
                self.assertEqual(box['input_layout']([box['default_input'](src)]),
                                 [(src, '/in/' + name, False)])
        with self.assertRaisesRegex(ValueError, 'ASCII executable'):
            box['input_layout']([], 'تقرير')

    def test_snapshot_budget_before_read(self):
        snapshot = runpy.run_path(str(SANDBOX))['snapshot']
        with patch('builtins.open') as reader:
            with self.assertRaisesRegex(ValueError, 'aggregate input'):
                snapshot(str(SANDBOX), remaining=1)
            reader.assert_not_called()

    def test_destination_boundaries(self):
        layout = runpy.run_path(str(SANDBOX))['input_layout']
        for dest in ('/work/src/main.c', '/data/model.bin', '/input/x', '/file', '/tmp/a',
                     '/home/box/.config/app/settings', '/home/box/.env', '/var/data/x',
                     '/etc2/x', '/usr-data/x', '/opt/vendor/app2/x'):
            with self.subTest(dest=dest):
                self.assertEqual(layout([('src', dest)], bundle='/opt/vendor/app'),
                                 [('src', dest, False)])
        for dest in ('/usr/bin/tool', '/bin/tool', '/sbin/x', '/lib/x', '/lib64/x',
                     '/etc/hosts', '/sys/x', '/dev/null', '/proc/x', '/run/user/wayland-0',
                     '/var/tmp/a', '/var/run/x', '/in', '/home', '/home/box', '/tmp', '/var',
                     '/opt', '/opt/vendor', '/opt/vendor/app', '/opt/vendor/app/config'):
            with self.subTest(dest=dest), self.assertRaisesRegex(ValueError, 'reserved'):
                layout([('src', dest)], bundle='/opt/vendor/app')


class SandboxTests(unittest.TestCase):
    def assert_refused(self, reason, *args):
        # Setup failures also return 125. Require the intended validation error.
        result = launch(*args)
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertEqual(result.stdout, b'')

    def test_self_check(self):
        result = launch('/usr/bin/python3', '-IS', '-c', PROBE,
                        env=dict(os.environ, SANDBOX_CANARY='must not appear inside'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'OK subprocess', result.stdout)
        self.assertIn(b'OK CLI filter marker', result.stdout)
        self.assertIn(b'OK deny AF_INET\n', result.stdout)
        self.assertIn(b'OK deny AF_INET6', result.stdout)

    def test_network_modes_in_app_and_child(self):
        code = '''
import errno, os, socket, sys
mode, expected_ca = sys.argv[1:]
def check():
    with open('/etc/resolv.conf', 'rb') as resolvers:
        if mode != 'host' and resolvers.read():
            raise SystemExit('host DNS exposed')
    with open('/etc/nsswitch.conf') as config:
        if ('hosts: files dns' in config.read()) != (mode == 'host'):
            raise SystemExit('unexpected DNS lookup policy')
    ca = '/etc/ssl/certs/ca-certificates.crt'
    if os.path.isfile(ca) != bool(expected_ca):
        raise SystemExit('unexpected CA bundle visibility')
    for var in ('SSL_CERT_FILE', 'CURL_CA_BUNDLE'):
        if os.getenv(var) != (expected_ca or None):
            raise SystemExit('unexpected CA environment')
    a, b = socket.socketpair()
    with a, b:
        a.sendall(b'X')
        if b.recv(1) != b'X':
            raise SystemExit('IPC failed')
    for kind, proto in ((socket.SOCK_STREAM, socket.IPPROTO_TCP),
                        (socket.SOCK_DGRAM, socket.IPPROTO_UDP)):
        for protocol in (0, proto):
            for family in (socket.AF_INET, socket.AF_INET6):
                allow = family == socket.AF_INET and mode != 'offline'
                try:
                    sock = socket.socket(family, kind, protocol)
                except OSError as exc:
                    if allow or exc.errno != errno.EPERM:
                        raise
                else:
                    with sock:
                        if not allow:
                            raise SystemExit('unexpected IP socket')
                        sock.bind(('127.0.0.1', 0))
check()
pid = os.fork()
if not pid:
    check()
    os._exit(0)
raise SystemExit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
'''
        ca = '/etc/ssl/certs/ca-certificates.crt'
        available = any(os.path.isfile(p) for p in (ca, '/etc/pki/tls/certs/ca-bundle.crt'))
        for mode in ('offline', 'loopback', 'host'):
            with self.subTest(mode=mode):
                options = [] if mode == 'offline' else ['--network', mode]
                expected_ca = ca if mode == 'host' and available else ''
                result = launch(*options, 'python3', '-IS', '-c', code, mode, expected_ca)
                self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(platform.machine() == 'x86_64', 'SHSTK requires x86-64')
    def test_shadow_stack_when_enabled(self):
        # Query the actual thread state. An ELF note or CPU flag alone is insufficient.
        probe = """
import ctypes, errno, threading
libc = ctypes.CDLL(None, use_errno=True)
def enabled():
    mask = ctypes.c_ulong()
    if libc.arch_prctl(0x5005, ctypes.byref(mask)) != 0:  # ARCH_SHSTK_STATUS
        err = ctypes.get_errno()
        if err in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
            return False
        raise OSError(err, 'SHSTK status')
    return bool(mask.value & 1)
states = [enabled()]
thread = threading.Thread(target=lambda: states.append(enabled()))
thread.start()
thread.join()
print(states)
"""
        baseline = subprocess.check_output(['/usr/bin/python3', '-IS', '-c', probe],
                                           env={'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/usr/sbin'},
                                           timeout=10)
        if baseline == b'[False, False]\n':
            self.skipTest('host Python is not running with an active shadow stack')
        self.assertEqual(baseline, b'[True, True]\n')
        result = launch('/usr/bin/python3', '-IS', '-c', probe)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, baseline)

    def test_private_loopback_is_separate(self):
        # The same listener address is available only in a different netns.
        with socket.socket() as host:
            host.bind(('127.0.0.1', 0))
            host.listen(1)
            result = launch('--network', 'loopback', 'python3', '-IS', '-c', '''
import socket, sys
with socket.socket() as server:
    server.bind(('127.0.0.1', int(sys.argv[1])))
    server.listen(1)
    server.settimeout(2)
    with socket.create_connection(server.getsockname(), timeout=2) as client, server.accept()[0] as peer:
        client.sendall(b'X')
        peer.settimeout(2)
        if peer.recv(1) != b'X':
            raise SystemExit(1)
''', str(host.getsockname()[1]))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_conflicting_options_fail_before_launch(self):
        for option, first, second in [('--network', 'offline', 'host'),
                                      ('--seconds', '5', '120'),
                                      ('--bundle', '/opt/a', '/opt/b')]:
            with self.subTest(option=option):
                result = launch(option, first, option + '=' + second, '--file', 'missing', 'true')
                self.assertEqual(result.returncode, 2)
                self.assertIn(f'duplicate option {option}'.encode(), result.stderr)
        self.assertIn(b'time must be', launch('--seconds=0', 'true').stderr)
        for args in (['--check'], ['--bundle=', '--check'], ['--file-as', SANDBOX, '/in/x', '--check']):
            self.assertEqual(launch(*args).returncode, 2)

    def test_program_arguments_can_repeat_launcher_options(self):
        result = launch('--seconds', '10', '--', 'echo', '--seconds', '1', '--seconds=2')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b'--seconds 1 --seconds=2\n')

    def test_wayland_access_requires_a_launcher_option(self):
        with patch.dict(os.environ, WAYLAND_DISPLAY='invalid'):
            for flag in ('-w', '--wayland'):
                with self.subTest(flag=flag):
                    self.assert_refused(b'expected wayland-N', flag, 'true')
                    self.assertEqual(launch('--check', flag).returncode, 2)
            result = launch('echo', '-w', '--wayland')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'-w --wayland\n')

    def assert_filter_refused(self, gui, network):
        box = runpy.run_path(str(SANDBOX))
        argv, fds = box['build'](['/usr/bin/echo', 'unexpected'], [])
        try:
            self.assertIn('--unshare-net', argv)
            fds.append(box['seccomp'](gui, network))
            argv[argv.index('--seccomp') + 1] = str(fds[-1])
            result = subprocess.run(argv, pass_fds=fds, stdin=subprocess.DEVNULL,
                                    cwd='/', env={'LANG': 'C'}, capture_output=True,
                                    preexec_fn=box['prepare_child'], timeout=10)
        finally:
            for fd in fds:
                os.close(fd)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'incomplete confinement', result.stderr)
        self.assertEqual(result.stdout, b'')

    def test_offline_boot_rejects_online_filter(self):
        self.assert_filter_refused(False, 'host')

    def test_wrong_mode_filter_stops_before_exec(self):
        self.assert_filter_refused(True, 'offline')

    def test_tighter_inherited_limit(self):
        def tighten():
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))

        result = launch('python3', '-IS', '-c',
                        'import resource as r; print(r.getrlimit(r.RLIMIT_NOFILE))',
                        preexec_fn=tighten)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b'(64, 64)')

    def test_inherited_sigchld_ignore_preserves_failure(self):
        result = launch('sh', '-c', 'exit 42',
                        preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN))
        self.assertEqual(result.returncode, 42, result.stderr)

    def test_device_directory_and_shared_memory(self):
        result = launch('sh', '-ec', '''
            test ! -w /dev
            test ! -e /dev/tty
            test ! -e /dev/ptmx
            test ! -e /dev/pts
            head -c 4 /dev/urandom > /dev/shm/data
            cat /dev/shm/data > /dev/null
            head -c 4 /dev/zero
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, bytes(4))

    def test_only_the_selected_file_is_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            chosen = Path(tmp) / 'chosen'
            chosen.write_bytes(b'read only\n')
            (Path(tmp) / 'sibling').write_bytes(b'not shared')
            result = launch('--file', chosen, 'sh', '-ec', '''
                test ! -e "$1"
                test ! -e /in/sibling
                test ! -w /in/chosen
                test "$(stat -c %a /in/chosen)" = 400
                cat /in/chosen
            ''', 'sh', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, chosen.read_bytes())

    def test_input_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'تقرير 2026.txt'
            source.write_bytes(b'one')
            second = Path(tmp) / 'private'
            second.mkdir()
            (second / source.name).write_bytes(b'two')
            (second / 'notes').write_bytes(b'private')
            result = launch('--file', source, '--file-as', second / source.name,
                            '/in/docs/report.txt', 'sh', '-ec', '''
                test ! -e "$1"
                test ! -e /in/docs/notes
                test ! -w /in/docs
                test ! -w /in/docs/report.txt
                cat "/in/تقرير 2026.txt" /in/docs/report.txt
            ''', 'sh', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'onetwo')

    def test_custom_destinations_are_private_read_only_copies(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'original'
            source.write_bytes(b'one')
            private = Path(tmp) / 'new' / 'copy'
            destinations = ['/work/docs/report', '/home/box/.config/app/settings',
                            '/tmp/تقرير.txt', str(private)]
            options = [arg for dest in destinations for arg in ('--file-as', source, dest)]
            result = launch(*options, 'sh', '-ec', '''
                test ! -e "$1"
                shift
                for path do
                    test ! -w "$path"
                    test "$(stat -c %a "$path")" = 400
                    cat "$path"
                done
                test ! -e /in/original
            ''', 'sh', source, *destinations)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'one' * len(destinations))
            self.assertFalse(private.parent.exists())
            self.assertEqual(source.read_bytes(), b'one')

    def test_invalid_input_paths_stop_before_exec(self):
        for dst in ('report', '/', '//etc/passwd', '/etc/passwd', '/in', '/work/', '/work//x',
                    '/in/./x', '/work/../etc/x', '/home/box/..', '/in/-option',
                    '/in/name ', '/in/a\nb', '/in/a\u202eb', '/in/' + 'ع' * 128):
            with self.subTest(dst=dst):
                self.assert_refused(b'destination', '--file-as', 'missing', dst, 'true')
        self.assert_refused(b'reserved', '--bundle', '/opt/vendor/app', '--file-as',
                            'missing', '/opt/vendor/app/data', 'true')
        for first, second in (('doc', 'doc'), ('doc', 'doc/a'), ('doc/a', 'doc')):
            with self.subTest(first=first, second=second):
                self.assert_refused(b'duplicate input name', '--file-as', 'missing', '/work/'+first,
                                    '--file-as', SANDBOX, '/work/'+second, 'true')
        self.assert_refused(b'duplicate input name', '--file-as', SANDBOX, '/in/jail',
                            '--exec-file', SANDBOX)
        self.assert_refused(b'maximum 8', *(['--file', SANDBOX] * 8),
                            '--file-as', SANDBOX, '/in/ninth', 'true')

    def test_unsafe_snapshots_stop_before_exec(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / 'plain'
            source.write_text('data')
            (base / 'link').symlink_to(source)
            (base / 'alias').symlink_to(base, target_is_directory=True)
            os.mkfifo(base / 'fifo')
            cases = [
                (b'openat2 (no symlinks)', ('--file', base / 'link')),
                (b'openat2 (no symlinks)', ('--file-as', base / 'link', '/in/ok')),
                (b'openat2 (no symlinks)', ('--file', base / 'alias/plain')),
                (b'only regular files', ('--file', base / 'fifo')),
                (b'duplicate input name', ('--file', source, '--file', source)),
                (b'unsupported pseudo-filesystem', ('--file', '/proc/version')),
            ]
            for reason, args in cases:
                with self.subTest(args):
                    self.assert_refused(reason, *args, 'echo', 'unexpected')

    def test_executable_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / 'install'
            program.write_text('#!/bin/sh\nprintf "%s" "$1"\n')
            program.chmod(0o600)
            self.assert_refused(b'executable input must be executable', '--exec-file', program)
            if os.statvfs(tmp).f_flag & os.ST_NOEXEC:
                program.chmod(0o700)
                self.assert_refused(b'executable input must be executable', '--exec-file', program)
                return
            program.chmod(0o700)
            # A bare filename must select the same snapshot as an explicit path.
            for name in (program, './install', 'install'):
                with self.subTest(name=name):
                    result = launch('--exec-file', name, 'literal $value', cwd=tmp)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, b'literal $value')

    def test_exec_errors(self):
        for name, status in [('missing\ncommand\x1b[2J', 127), ('/etc/passwd', 126)]:
            with self.subTest(name=name):
                result = launch(name, 'private argument')
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(result.stdout, b'')
                self.assertEqual(len(result.stderr.splitlines()), 1)
                self.assertIn(ascii(name).encode(), result.stderr)
                self.assertNotIn(b'private argument', result.stderr)
        result = launch('--', '')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn(b'Traceback', result.stderr)

    def test_program_can_return_exec_error_codes(self):
        for status in (126, 127):
            with self.subTest(status=status):
                result = launch('sh', '-c', f'exit {status}')
                self.assertEqual(result.returncode, status)
                self.assertEqual(result.stderr, b'')

    def test_host_input_and_extra_descriptors_are_not_forwarded(self):
        with tempfile.TemporaryFile() as extra:
            result = launch('python3', '-IS', '-c', '''
import errno, os
assert os.read(0, 1) == b''
for fd in range(3, 256):
    try:
        os.fstat(fd)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        raise SystemExit('unexpected descriptor: ' + str(fd))
''', pass_fds=(extra.fileno(),), input=b'not shared')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_raw_redirected_output(self):
        result = launch('python3', '-IS', '-c', r'import os; os.write(1,b"\x1b[2J\x00\xff")')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b'\x1b[2J\x00\xff')

    def test_nonblocking_output_preserves_partial_writes(self):
        def small_pipe():
            fcntl.fcntl(1, fcntl.F_SETPIPE_SZ, 4096)
            os.set_blocking(1, False)

        result = launch('python3', '-IS', '-c', 'import os; os.write(1, bytes(range(251))*4096)',
                        preexec_fn=small_pipe)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, bytes(range(251))*4096)

    def test_terminal_output_escapes_control_sequences(self):
        master, slave = os.openpty()
        try:
            result = subprocess.run(
                [SANDBOX, 'python3', '-IS', '-c', r'import os; os.write(1,b"\x1b[2J\x00\xff")'],
                stdout=slave, stderr=subprocess.PIPE, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            os.set_blocking(master, False)
            self.assertEqual(os.read(master, 128), br'\x1b[2J\x00\xff')
        finally:
            os.close(slave)
            os.close(master)

    def test_output_budget(self):
        result = subprocess.run(
            [SANDBOX, 'python3', '-IS', '-c',
             'import os; os.write(1, bytes(16*1024*1024+1))'],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertIn(b'output limit reached', result.stderr)

    def test_deadline_with_full_output_pipe_and_blocked_alarm(self):
        def prepare_pipe():
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
            os.set_blocking(2, blocking)

        # Keep the pipe open but don't drain it, including the diagnostic.
        args = [SANDBOX, '--seconds', '1', 'python3', '-IS', '-c',
                'import os; os.write(2, b"x" * (2**22))']
        for blocking in (True, False):
            with self.subTest(blocking=blocking), subprocess.Popen(
                    args, preexec_fn=prepare_pipe, stderr=subprocess.PIPE) as process:
                try:
                    self.assertEqual(process.wait(timeout=5), 124)
                finally:
                    if process.poll() is None:
                        process.kill()

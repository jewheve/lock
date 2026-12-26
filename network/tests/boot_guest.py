"""Test 2 guest only. Four boots on a disposable disk, no external NIC or real keys."""
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import pty
import secrets
import select
import shutil
import signal
import socket
import subprocess as sp
import sys
import time

sys.path.insert(0, '/usr/local/lib/jail')
sys.path.insert(0, '/root/test2/netlab/tests')
import policy as p
from nf import need
from packet_evidence import capture

JAIL = '/usr/local/bin/jail'
NETWORK = 'systemd-networkd.service'
BOOT = 'jail-network-boot.service'
NEXT = Path('/etc/jail/next.json')
PHASE = Path('phase')
TARGET = '198.51.100.20'


def run(*args):
    return sp.check_output(args, timeout=65, env=p.ENV)


def network_command(*args):
    if args == ('status',):
        return p.parse(run(JAIL, 'check'))
    return p.parse(run(JAIL, 'policy', *args))


def active(unit):
    return sp.run(['systemctl', 'is-active', '--quiet', unit], timeout=10).returncode == 0


def prepare():
    print('TEST 2 guest packages', run('dpkg-query', '-W', 'nftables', 'tcpdump', 'iproute2',
          'systemd', 'openssh-client', 'python3', 'bubblewrap', 'libseccomp2').decode().splitlines())
    need(Path('/sys/fs/cgroup/cgroup.controllers').is_file(), 'requires cgroup v2')
    # Repeat the UID matrix before enrollment, entirely in nested test namespaces.
    unit = 'jn' + secrets.token_hex(16) + '.service'
    sp.run(['systemd-run', '--unit=' + unit, '--slice=system.slice', '--service-type=exec',
            '--wait', '--pipe', '--collect', '-p', 'RuntimeMaxSec=150s', '--',
            '/usr/bin/python3', '-IBSu', '/root/test2/netlab/tests/traffic_lab.py', '--capture'],
           env=p.ENV, timeout=165, check=True)
    need(socket.if_nameindex() == [(1, 'lo')] and b'jail' not in run('nft', 'list', 'tables'),
         'guest network changed by namespace lab')
    # Local disposable test keys exercise verification, not signer isolation.
    for key in ('admin', 'jobs'):
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key)
    ident = network_command('enroll', 'admin.pub')
    policy = dict(domain=p.POLICY, host=ident['host'], action='apply', revision=1,
                  previous=p.ZERO, rules=Path('forward.nft').read_text(),
                  engine=p.sha(p.ENGINE.read_bytes()), grant_key=p.keyline(Path('jobs.pub').read_text()))
    digest = p.sha(p.pack(policy))
    disable = dict(policy, action='disable', rules='', revision=2, previous=digest)
    for name, doc in [('apply', policy), ('disable', disable)]:
        Path(name).write_bytes(p.pack(p.sign(doc, Path('admin'), p.POLICY)))
    Path('admin').unlink()
    need(network_command('check', 'apply')['digest'] == digest, 'check failed')
    need(network_command('stage', 'apply')['digest'] == digest, 'stage failed')
    need(b'jail' not in run('nft', 'list', 'tables'), 'stage modified live rules')
    drop = Path('/etc/systemd/system/systemd-networkd.service.d')
    drop.mkdir(exist_ok=True)
    shutil.copyfile('network-manager.conf', drop/'60-jail-network.conf')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', BOOT, NETWORK)
    print('PASS staged signed revision 1 without activating it', digest)


def network():
    # Two private peers, with the guest as the only router.
    for peer, prefix, end in [('client', '192.0.2', '10'), ('server', '198.51.100', '20')]:
        run('ip', 'netns', 'add', peer)
        run('ip', 'link', 'add', peer, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', peer)
        run('ip', 'addr', 'add', prefix + '.1/24', 'dev', peer)
        run('ip', 'link', 'set', peer, 'up')
        run('ip', '-n', peer, 'addr', 'add', prefix + '.' + end + '/24', 'dev', 'eth0')
        run('ip', '-n', peer, 'link', 'set', 'eth0', 'up')
        run('ip', '-n', peer, 'route', 'add', 'default', 'via', prefix + '.1')
    run('ip', '-n', 'server', 'addr', 'add', '198.51.100.21/32', 'dev', 'eth0')
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')
    server = """
import select, socket
ports, streams = [], []
for port in (80, 443, 8080, 8081):
    sock = socket.socket()
    sock.bind(('198.51.100.20', port))
    sock.listen()
    ports.append(sock)
for address, port in [('198.51.100.20', 8080), ('198.51.100.20', 443), ('198.51.100.21', 8080)]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))
    ports.append(sock)
print('ready', flush=True)
while True:
    for s in select.select(ports + streams, [], [])[0]:
        if s in streams:
            marker = s.recv(1)
            if marker:
                s.sendall(marker)
            else:
                streams.remove(s)
                s.close()
            continue
        if s.getsockname()[1] == 8081:
            streams.append(s.accept()[0])
            continue
        if s.type == socket.SOCK_DGRAM:
            data, source = s.recvfrom(32)
            s.sendto(data, source)
            continue
        with s.accept()[0] as conn:
            conn.sendall(b'REACHED')
"""
    proc = sp.Popen(['ip', 'netns', 'exec', 'server', '/usr/bin/python3', '-IS', '-c', server],
                    stdout=sp.PIPE, env=p.ENV)
    need(proc.stdout.readline() == b'ready\n', 'server not ready')
    return proc


CLIENT = """
import errno, socket, sys
try:
    sock = socket.create_connection(('198.51.100.20', int(sys.argv[1])), timeout=2)
except OSError as exc:
    if exc.errno not in (errno.EPERM, errno.EACCES, errno.ETIMEDOUT) and not isinstance(exc, TimeoutError):
        raise
    print('DENIED')
else:
    with sock, sock.makefile('rb') as f:
        if f.read(7) != b'REACHED':
            sys.exit(1)
        print('REACHED')
"""


CHILD_PROBE = """
import subprocess, sys
def probe(port):
    return subprocess.check_output([sys.executable, '-IS', '-c', sys.argv[1], str(port)],
                                   timeout=10).strip()
"""


def probe(port, expected, peer=False, uid=0):
    prefix = ['ip', 'netns', 'exec', 'client'] if peer else []
    result = sp.check_output([*prefix, '/usr/bin/python3', '-IS', '-c', CLIENT, str(port)],
                             user=uid, group=uid, extra_groups=[], timeout=12, env=p.ENV)
    need(result.strip() == expected, 'unexpected TCP result ' + str((port, peer, uid, result)))


def check_paths():
    probe(8080, b'REACHED', peer=True)
    probe(443, b'REACHED', peer=True)
    probe(80, b'DENIED', peer=True)
    probe(8080, b'DENIED')
    probe(8080, b'DENIED', uid=1200)
    print('PASS FORWARD 443 allowed / 80 denied, local TCP 8080 denied for root and UID 1200')


@contextmanager
def challenge(status, port, argv, *, target=TARGET, proto='tcp', seconds=90):
    # Each installed client gets a distinct controlling terminal and cgroup.
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(JAIL, [JAIL, '-a', f'{target}:{port}', '--user', 'labuser',
                         '--proto', proto, '--seconds', str(seconds), '--cwd', '/tmp', '--', *argv], p.ENV)
    try:
        output = b''
        while b'Paste signature only > ' not in output:
            need(select.select([fd], [], [], 50)[0], 'no approval prompt')
            chunk = os.read(fd, 4096)
            need(chunk and len(output) + len(chunk) <= 16384, 'invalid prompt')
            output += chunk
        msg = p.check_job(p.parse(p.decode(output.splitlines()[-2].decode())))
        need(msg['argv'] == argv and msg['path'] == os.path.realpath(argv[0])
             and msg['cwd'] == '/tmp' and msg['executable'] == p.sha(Path(msg['path']).read_bytes())
             and (msg['uid'], msg['gid'], msg['ip'], msg['port'], msg['proto'], msg['seconds'])
             == (1200, 1200, target, port, proto, seconds)
             and all(msg[k] == status[k] for k in ('boot', 'host', 'policy')), 'unexpected challenge')
        yield pid, fd, msg
    finally:
        os.close(fd)


def finish(pid, fd, on_active=None):
    output = b''
    while True:
        need(select.select([fd], [], [], 60)[0], 'job failed to exit')
        try:
            chunk = os.read(fd, 4096)
        except OSError as exc:
            if exc.errno != errno.EIO:
                raise
            break
        if not chunk:
            break
        output += chunk
        need(len(output) <= 32768, 'unexpected job output')
        if on_active and b'LEASE ACTIVE' in output.splitlines():
            on_active()
            on_active = None
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), output


def approve(fd, msg):
    signature = p.sign(msg, Path('jobs'), p.JOB)['signature']
    os.write(fd, (signature + '\n').encode())


def check_cancelled(status, msg, sig, code, output):
    need(code == 128 + sig and b'cancelled' in output, f'{sig.name} did not cancel the request')
    need(b'unconfirmed' not in output, 'job cleanup unconfirmed')
    unit = msg['tag'] + '.service'
    need(not active(unit), 'job still active')
    events = Path('/sys/fs/cgroup/system.slice') / unit / 'cgroup.events'
    try:
        need('populated 0' in events.read_text().splitlines(), 'job cgroup still populated')
    except FileNotFoundError:
        pass  # systemd already collected the transient cgroup.
    need(not (Path('/run/jail-ready') / msg['tag']).exists(), 'gate left open')
    need(network_command('status') == status, 'owner changed on interruption')


def interrupted_job(status, sig):
    with challenge(status, 8080, ['/usr/bin/true']) as (pid, fd, msg):
        os.kill(pid, sig)
        check_cancelled(status, msg, sig, *finish(pid, fd))
    print('PASS', sig.name, 'stopped waiting job and preserved owner')


def tcp_grants():
    rows = p.parse(run('nft', '-j', '-n', 'list', 'set', 'inet', 'jail', 'tcp4'))
    grants, = [row['set'] for row in rows['nftables'] if 'set' in row]
    return len(grants.get('elem', []))


def interrupted_jail(status, sig):
    # Exercise the installed client, the signed launcher and a real sandbox child.
    workload = CHILD_PROBE + """
import os, time
if os.getcwd() != '/home/box' or os.path.exists('/proc') or os.path.exists('/usr/local'):
    sys.exit(1)
if probe(8080) != b'REACHED' or probe(443) != b'DENIED' or probe(8080) != b'REACHED':
    sys.exit(2)
print('LEASE ACTIVE', flush=True)
time.sleep(60)
"""
    argv = [JAIL, '--network', 'host', '/usr/bin/python3', '-IS', '-c', workload, CLIENT]
    need(tcp_grants() == 0, 'unexpected TCP grant before sandbox')
    with challenge(status, 8080, argv) as (pid, fd, msg):
        def cancel():
            need(tcp_grants() == 1, 'missing active sandbox grant')
            os.kill(pid, sig)

        start = time.monotonic()
        approve(fd, msg)
        check_cancelled(status, msg, sig, *finish(pid, fd, cancel))
        need(tcp_grants() == 0 and time.monotonic() - start < msg['seconds'],
             'early TCP release not confirmed')
    print('PASS', sig.name, 'stopped signed sandbox and removed TCP grant before expiry')


def overlapping_job(status, first):
    # The first job remains alive on 8080. A second grant covers 443 only.
    code = CHILD_PROBE + """
if probe(443) != b'REACHED' or probe(8080) != b'DENIED':
    sys.exit(1)
print('SECOND OK')
"""
    with challenge(status, 443, ['/usr/bin/python3', '-IS', '-c', code, CLIENT]) as (pid, fd, msg):
        need(msg['tag'] != first['tag'] and msg['cgroup'] != first['cgroup'], 'job identity reused')
        approve(fd, msg)
        result, output = finish(pid, fd)
        need(result == 0 and b'SECOND OK' in output.splitlines() and b'cleanup unconfirmed' not in output,
             'overlapping job or release failed')
    print('PASS concurrent signed jobs used distinct cgroups and endpoint permissions')


def approved_job(status):
    checkpoint = Path('/run/test2-resume')
    need(not checkpoint.exists(), 'unexpected test checkpoint')
    # Bracket the concurrent probes with two successful deliveries. A dead
    # listener or an expired grant must never look like a sibling denial.
    workload = CHILD_PROBE + """
import os, time
if os.getuid() != 1200 or os.getcwd() != '/tmp':
    sys.exit(1)
if probe(8080) != b'REACHED' or probe(443) != b'DENIED':
    sys.exit(2)
print('LEASE ACTIVE', flush=True)
for _ in range(650):
    if os.path.exists('/run/test2-resume'):
        break
    time.sleep(0.1)
else:
    sys.exit(3)
if probe(8080) != b'REACHED':
    sys.exit(4)
print('REACHED', flush=True)
"""
    argv = ['/usr/bin/python3', '-IS', '-c', workload, CLIENT]
    try:
        with challenge(status, 8080, argv) as (pid, fd, msg):
            def while_active():
                check_paths()
                overlapping_job(status, msg)
                checkpoint.touch(exist_ok=False)

            approve(fd, msg)
            code, output = finish(pid, fd, while_active)
            need(code == 0 and checkpoint.exists() and b'REACHED' in output.splitlines()
                 and b'cleanup unconfirmed' not in output, 'signed job or cleanup failed')
    finally:
        checkpoint.unlink(missing_ok=True)
    print('PASS jail -a requested a signed job, child twice on 8080, wrong port denied, sibling UID 1200 and root denied during grant')


def signed_tcp_expiry(status):
    # The first signed sandbox must stay alive to attempt Y on its original
    # connection after expiry. A fresh grant then proves the peer is still up.
    workload = """
import socket, sys, time
marker = sys.argv[1].encode()
with socket.create_connection(('198.51.100.20', 8081), timeout=2) as conn:
    conn.sendall(marker)
    if conn.recv(1) != marker:
        sys.exit('missing TCP echo')
    if marker == b'X':
        time.sleep(11)
        try:
            conn.sendall(b'Y')
            conn.recv(1)
        except (PermissionError, TimeoutError):
            pass
        else:
            sys.exit('unexpected response or EOF after expiry')
print('TCP JOB OK')
"""
    expected = [(TARGET, 8081, ord(m)) for m in 'XZ']
    with capture('signed-tcp', expected):
        for marker in ('X', 'Z'):
            argv = [JAIL, '--network', 'host', '/usr/bin/python3', '-IS', '-c', workload, marker]
            with challenge(status, 8081, argv, seconds=10) as (pid, fd, msg):
                approve(fd, msg)
                code, output = finish(pid, fd)
                need(code == 0 and b'TCP JOB OK' in output.splitlines() and
                     b'unconfirmed' not in output, 'signed TCP job or cleanup failed: ' + marker)
            need(tcp_grants() == 0, 'TCP grant left after signed job')
    need(network_command('status') == status, 'owner changed after signed TCP expiry')
    print('PASS signed sandbox TCP expiry and fresh grant')


def signed_udp(status):
    job = '/usr/local/lib/jail-lab/udp_job.py'
    checkpoint = Path('/run/jail-udp-resume')
    need(not checkpoint.exists(), 'unexpected UDP checkpoint')
    alternate = '198.51.100.21'
    expected = [(TARGET, 8080, m) for m in b'ade']
    expected += [(TARGET, 443, ord('h')), (alternate, 8080, ord('i'))]

    def while_active():
        for mode, uid in [('root', 0), ('sibling', 1200)]:
            sp.run([job, mode], user=uid, group=uid, extra_groups=[], cwd='/',
                   env=p.ENV, timeout=6, check=True)
        checkpoint.touch(exist_ok=False)

    try:
        need(network_command('status') == status, 'owner changed before UDP')
        with capture('signed', expected):
            for mode, target, port in [('primary', TARGET, 8080), ('port', TARGET, 443),
                                       ('address', alternate, 8080)]:
                with challenge(status, port, [job, mode], target=target,
                               proto='udp', seconds=12) as (pid, fd, msg):
                    approve(fd, msg)
                    code, output = finish(pid, fd, while_active if mode == 'primary' else None)
                    need(code == 0 and checkpoint.exists() and b'UDP JOB OK' in output.splitlines()
                         and b'cleanup unconfirmed' not in output, 'signed UDP job failed: ' + mode)
                print('PASS signed UDP', mode, target, port)
        need(network_command('status') == status, 'owner changed after UDP')
    finally:
        checkpoint.unlink(missing_ok=True)
    print('PASS signed UID 1200, NoNewPrivs=1, CapBnd=0, setuid(0) refused with EPERM')
    print('PASS signed UDP root and sibling denied, alternate port and IP require separate grants')
    print('PASS signed UDP reused and fresh sockets allowed during grant, denied after expiry')


def exercise():
    need(active(BOOT) and active(NETWORK), 'network service or networkd startup failed')
    status = network_command('status')
    digest = p.sha(p.pack(p.parse(Path('apply').read_bytes())['message']))
    need(status['policy'] == digest and status['forward_in_table'], 'unexpected boot policy')
    print('TEST 2 active', status)
    for action in ('daemon-reload', 'daemon-reexec'):
        run('systemctl', action)
        time.sleep(3)
        need(network_command('status') == status, 'ownership changed after ' + action)
        need(run('systemctl', 'show', 'jail-network.service', '-p', 'MainPID', '--value').strip()
             == b'0', 'worker stayed running')
    print('PASS retained owner across idle, reload and PID 1 re-exec')
    server = network()
    try:
        check_paths()
        # Independent root process, installed network service. No global flush here.
        run('nft', 'add', 'table', 'inet', 'test_control')
        run('nft', 'add', 'chain', 'inet', 'test_control', 'probe')
        attempt = sp.run(['nft', 'add', 'chain', 'inet', 'jail', 'probe'],
                         capture_output=True, env=p.ENV, timeout=10)
        need(attempt.returncode and (b'Operation not permitted' in attempt.stderr
             or b'Permission denied' in attempt.stderr), 'unconfirmed administrative denial')
        need(network_command('status') == status, 'changed after admin check')
        print('PASS installed network service denied direct root edit after re-exec')
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        for sig in signals:
            interrupted_job(status, sig)
        approved_job(status)
        for sig in signals:
            interrupted_jail(status, sig)
        signed_tcp_expiry(status)
        signed_udp(status)
        check_paths()
        need(server.poll() is None and network_command('status') == status, 'lost peer or owner')
    finally:
        server.terminate()
        server.wait(timeout=5)
    network_command('stage', 'disable')
    attempt = sp.run([JAIL, 'uninstall'], capture_output=True, env=p.ENV, timeout=15)
    need(attempt.returncode and b'may still be active' in attempt.stderr, 'premature removal')
    need(network_command('status') == status, 'staged disable affected current boot')
    # End the isolated VM trial with a planned owner shutdown. Status and a
    # fresh client must refuse service without implicitly reopening the socket.
    run('systemctl', 'stop', 'jail-network.socket')
    request = [JAIL, '-a', '--user', 'labuser', '--ip', TARGET, '--port', '8080',
               '--seconds', '30', '--', '/usr/bin/true']
    for command in ([JAIL, 'check'], request):
        result = sp.run(command, capture_output=True, env=p.ENV, timeout=15)
        need(result.returncode == 1 and b'owner socket inactive' in result.stderr and
             not active('jail-network.socket'), 'missing owner did not stop client')
    print('PASS status and jail -a refused after owner shutdown, socket stayed inactive')
    NEXT.rename('saved-next')
    print('PASS disable staged, live policy unchanged')


def missing():
    need(run('systemctl', 'show', BOOT, '-p', 'ActiveState', '--value').strip() == b'failed',
         'missing policy did not fail startup')
    need(not active(NETWORK), 'networkd started on failed boot')
    attempt = sp.run(['systemctl', 'start', NETWORK], timeout=60)
    need(attempt.returncode and not active(NETWORK), 'networkd started without network protection')
    Path('saved-next').rename(NEXT)
    print('PASS missing policy blocked networkd including explicit start, restored signed package')


def disabled():
    need(active(BOOT) and active(NETWORK), 'signed disable failed')
    need(b'jail' not in run('nft', 'list', 'tables'), 'firewall table still installed')
    need(sp.run([JAIL, 'check'], timeout=10).returncode != 0, 'unexpected active network policy')
    before = run('nft', '-s', 'list', 'ruleset')
    result = sp.run([JAIL, '-a', '--user', 'labuser', '--ip', TARGET, '--port', '8080',
                     '--seconds', '30', '--', '/usr/bin/true'], capture_output=True,
                    env=p.ENV, timeout=15)
    need(result.returncode == 1 and b'no verified network policy' in result.stderr,
         'client did not refuse disabled network protection')
    need(run('nft', '-s', 'list', 'ruleset') == before, 'client changed rules after disable')
    print('PASS jail -a refused disabled network protection without changing rules')
    # The disable revision has booted. Remove only our own test dependency.
    history = (NEXT, Path('/etc/jail/identity.json'), Path('/var/lib/jail/head.json'))
    saved = [path.read_bytes() for path in history]
    Path('/etc/systemd/system/systemd-networkd.service.d/60-jail-network.conf').unlink()
    run('systemctl', 'daemon-reload')
    run('systemctl', 'disable', BOOT)
    run('systemctl', 'stop', 'jail-network.socket', BOOT)
    run(JAIL, 'uninstall')
    run('systemctl', 'daemon-reload')
    need(not p.ENGINE.exists() and saved == [path.read_bytes() for path in history],
         'removal did not preserve history or left engine installed')
    need(b'--network' in run(JAIL, '--help') and run('nft', '-s', 'list', 'ruleset') == before,
         'removal changed firewall or removed launcher')
    print('PASS Test 2 completed all guest boots including signed disable and removal')


if __name__ == '__main__':
    need(Path('/sys/class/dmi/id/product_name').read_text().strip() == 'jail-test-2'
         and 'jail.test2=1' in Path('/proc/cmdline').read_text().split()
         and os.getuid() == 0 and os.getppid() == 1 and socket.if_nameindex() == [(1, 'lo')],
         'requires the dedicated disconnected Test 2 VM')
    phase = int(PHASE.read_text()) if PHASE.exists() else 0
    print('TEST 2 guest boot', phase + 1, os.uname().release,
          run('systemctl', '--version').splitlines()[0], run('nft', '--version').strip())
    try:
        (prepare, exercise, missing, disabled)[phase]()
    except Exception:
        sp.run(['journalctl', '--no-pager', '-u', BOOT, '-u', 'jail-network.service', '-n', '40'])
        raise
    PHASE.write_text(str(phase + 1))
    run('systemctl', '--no-block', 'poweroff' if phase == 3 else 'reboot')

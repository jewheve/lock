"""Privileged network operations for jail. All mutable paths are fixed, outside the source tree."""
import ctypes as C
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import secrets
import selectors
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager

import nf
import policy as p

need = nf.need
CONFIG = Path('/etc/jail')
STORE = Path('/var/lib/jail')
RUN = Path('/run/jail')
READY = Path('/run/jail-ready')
CG = Path('/sys/fs/cgroup/system.slice')
BIN = p.HERE / 'helper'
CTL = '/usr/bin/systemctl'


def safe(path, directory=False):
    s = path.lstat()
    need(s.st_uid == 0 and not s.st_mode & 0o022 and
         (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)),
         'unsafe path ' + str(path))


def read(path, limit=p.MAX):
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
             'unsafe file ' + str(path))
        b = f.read(limit + 1)
        need(len(b) <= limit, 'file too large')
        return b


def publish(temp, path):
    os.replace(temp, path)
    parent = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def write(path, data, *, mode=0o600):
    safe(path.parent, True)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        publish(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


class LockTimeout(TimeoutError):
    """The client could not acquire the lock to submit its request."""


@contextmanager
def locked(name, *, timeout=None, check=None):
    fd = os.open(RUN / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        if timeout is None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            # A signal handler that only records cancellation cannot break
            # a blocking flock. Retry until cancelled or the deadline passes.
            deadline = time.monotonic() + timeout
            while True:
                if check is not None:
                    check()
                if time.monotonic() >= deadline:
                    raise LockTimeout('timeout waiting for ' + name)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(0.05)
            if check is not None:
                check()
        yield
    finally:
        os.close(fd)


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-', '')


def prepare(worker_process=False):
    need(os.getuid() == os.geteuid() == 0, 'requires a local administrator')
    os.umask(0o077)
    if not worker_process:
        need(os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino,
             'use the host network namespace')
    for d in (Path('/etc'), CONFIG, STORE, Path('/run'), *reversed(p.HERE.parents), p.HERE):
        safe(d, True)
    for path in (BIN, p.ENGINE, p.HERE/'nf.py', p.HERE/'policy.py', p.HERE/'runtime.py'):
        safe(path)
    RUN.mkdir(mode=0o700, exist_ok=True)
    safe(RUN, True)
    need(RUN.stat().st_mode & 0o077 == 0, 'runtime directory must be private')


def _read_identity(path):
    v = p.parse(read(path))
    p.fields(v, 'host owner')
    need(p.token(v['host'], 32), 'invalid installation id')
    return v['host'], p.keyline(v['owner'])


def identity():
    return _read_identity(CONFIG / 'identity.json')


def enroll(pub):
    with locked('client.lock'):
        dest = CONFIG / 'identity.json'
        pending = CONFIG / 'enrolling.json'
        head = STORE / 'head.json'
        need(not any(os.path.lexists(x) for x in (dest, CONFIG / 'next.json', CONFIG / 'previous.json')),
             'already enrolled')
        owner = p.keyline(pub)
        # Only an unfinished enrollment can resume. A missing ledger on an
        # enrolled host must never be interpreted as a new installation.
        if os.path.lexists(pending):
            host, expected = _read_identity(pending)
            need(owner == expected, 'pending enrollment uses a different owner key')
        else:
            need(not os.path.lexists(head), 'existing revision record without identity')
            host = secrets.token_hex(16)
            write(pending, p.pack(dict(host=host, owner=owner)))
        initial = p.pack(dict(host=host, revision=0, digest=p.ZERO, compiled=p.ZERO))
        need(not os.path.lexists(head) or read(head) == initial, 'conflicting revision record')
        write(head, initial)
        publish(pending, dest)
        return dict(host=host, owner=owner)


def _signed_record(envelope):
    host, owner = identity()
    msg = p.check_record(p.verify(envelope, owner, p.POLICY, RUN))
    need(msg['host'] == host and msg['grant_key'] != owner, 'wrong host or privilege separation')
    return msg


def _ledger_entry(retry=None):
    """Verify the last signed revision as history, without authorizing it for use."""
    host, _ = identity()
    head = p.parse(read(STORE / 'head.json'))
    p.fields(head, 'host revision digest compiled')
    need(head['host'] == host and type(head['revision']) is int and head['revision'] >= 0
         and p.token(head['digest'], 64) and p.token(head['compiled'], 64), 'invalid revision record')
    package = CONFIG / 'next.json'
    if head['revision'] == 0:
        need(head['digest'] == head['compiled'] == p.ZERO, 'invalid initial revision')
        if os.path.lexists(package):
            need(retry is not None and read(package) == p.pack(retry),
                 'interrupted first stage, retry the same signed package')
        return None
    envelope = p.parse(read(package))
    msg = _signed_record(envelope)
    # Only check/stage of the very same verified successor may finish a
    # write interrupted before head.json. Boot never consults the backup.
    if (retry == envelope and msg['revision'] == head['revision'] + 1
            and msg['previous'] == head['digest']):
        envelope = p.parse(read(CONFIG / 'previous.json'))
        msg = _signed_record(envelope)
    need(head['revision'] == msg['revision'] and head['digest'] == p.sha(p.pack(msg)),
         'policy rollback or interrupted stage, verify the last signed package offline')
    return envelope


def committed():
    envelope = _ledger_entry()
    if envelope is not None:
        p.require_engine(envelope['message'])
    return envelope


def approved(envelope):
    msg = _signed_record(envelope)
    p.require_engine(msg)
    return msg


def plan(msg):
    if msg['action'] == 'disable':
        return []
    # No stage command is sent to the host. Only the isolated compiler parses native text.
    result = sp.run([str(BIN), '_compile'],
                    input=msg['rules'].encode('ascii'), cwd='/', env=p.ENV,
                    stdout=sp.PIPE, stderr=sp.PIPE, timeout=45)
    need(result.returncode == 0, 'isolated policy check failed ' + repr(result.stderr[:800]))
    rows = p.parse(result.stdout)
    need(len(result.stdout) <= 1024 * 1024, 'compiled policy too large')
    return rows


def stage(data, commit):
    with locked('client.lock'):
        dest = CONFIG / 'next.json'
        doc = p.parse(data)
        msg = approved(doc)
        # Only the predecessor may refer to an earlier engine build.
        prior = _ledger_entry(retry=doc)
        previous = prior['message'] if prior else None
        p.successor(previous, msg, *identity())
        rows = plan(msg)
        if commit:
            if prior:
                write(CONFIG / 'previous.json', p.pack(prior))
            write(dest, p.pack(doc))
            write(STORE / 'head.json', p.pack(dict(host=msg['host'], revision=msg['revision'],
                                                  digest=p.sha(p.pack(msg)), compiled=p.sha(p.pack(rows)))))
        return {'action': msg['action'], 'revision': msg['revision'], 'digest': p.sha(p.pack(msg)),
                'staged': commit, 'compiled': p.sha(p.pack(rows))}


def live_rows(empty=False):
    doc = p.parse(p.nft(['-j', '-n', '-s', 'list', 'table', 'inet', nf.NAME]))
    return p.normalize(doc, live=True, empty=empty)


def check_live(net):
    state = p.parse(read(RUN / 'state.json'))
    p.fields(state, 'boot envelope digest handle port cookie rules')
    need(state['boot'] == boot_id(), 'stale boot')
    msg = approved(state['envelope'])
    need(msg['action'] == 'apply' and p.sha(p.pack(msg)) == state['digest'], 'wrong active policy')
    need(state['port'] == net.port and state['cookie'] == net.cookie, 'owner socket changed')
    expected = nf.Table(state['handle'], nf.OWNER | nf.PERSIST, net.port)
    need(net.info() == expected, 'owner, table handle or flags lost')
    current = live_rows()
    need(p.sha(p.pack(current)) == state['rules'], 'installed rules differ')
    need(net.info() == expected, 'ownership changed during verification')
    return dict(state, forward_in_table=any(row.get('chain', {}).get('hook') == 'forward'
                                             for row in current))


def activate(net):
    need(not (RUN / 'state.json').exists(), 'activation already recorded')
    doc = committed()
    need(doc is not None, 'no signed policy staged')
    msg = doc['message']
    need(net.info() is None, 'existing table, refusing takeover')
    if msg['action'] == 'disable':
        return {'status': 'disabled by signed policy', 'revision': msg['revision']}
    need(not os.path.lexists('/run/allow-network') and not any(Path('/run').glob('lock-*/state.json')),
         'legacy network protection still active')
    # An earlier release may have left a persistent table without a running owner.
    tables = p.parse(p.nft(['-j', 'list', 'tables']))['nftables']
    for row in tables:
        table = row.get('table', {})
        need(not (table.get('family') == 'inet' and table.get('name', '').startswith('lock_')
                  and 'persist' in table.get('flags', [])), 'legacy firewall table still present')
    rows = plan(msg)
    head = p.parse(read(STORE / 'head.json'))
    need(head['compiled'] == p.sha(p.pack(rows)) and head['digest'] == p.sha(p.pack(msg)),
         'compiled policy changed since staging')
    commands = p.installation(msg['rules'])
    p.nft(['-c', '-f', '-'], commands)
    # The only host nft invocation that can mutate rules is this exclusive creation.
    # New inbound traffic and all untrusted programs must be held back by trusted boot.
    p.nft(['-f', '-'], commands)
    table = net.info()
    need(table is not None and table.flags == nf.PERSIST and table.owner == 0 and table.handle,
         'expected a new orphan with persist, keep networking offline')
    net.adopt(table.handle)
    need(live_rows(empty=True) == rows, 'post-install policy mismatch, keep networking offline')
    data = dict(boot=boot_id(), envelope=doc, digest=p.sha(p.pack(msg)), handle=table.handle,
                port=net.port, cookie=net.cookie, rules=p.sha(p.pack(rows)))
    write(RUN / 'state.json', p.pack(data))
    return summary(check_live(net))


def summary(state):
    m = state['envelope']['message']
    return dict(status='owned', revision=m['revision'], policy=state['digest'], port=state['port'],
                handle=state['handle'], boot=state['boot'], host=m['host'], compiled=state['rules'],
                forward_in_table=state['forward_in_table'])


def cgpath(tag):
    need(isinstance(tag, str) and tag.startswith('jn') and p.token(tag[2:], 32), 'bad unit')
    return CG / (tag + '.service')


def group(tag):
    # cgroup v2 file handles contain the 64-bit kernfs ID used by nft_socket.
    path = cgpath(tag)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        handle = C.create_string_buffer(136)
        C.c_uint.from_buffer(handle).value = 128
        mnt = C.c_int()
        libc = C.CDLL(None, use_errno=True)
        if libc.name_to_handle_at(fd, b'.', C.byref(handle), C.byref(mnt), 0) < 0:
            err = C.get_errno()
            raise OSError(err, os.strerror(err))
        need(C.c_uint.from_buffer(handle).value == 8, 'unexpected cgroup ID size')
        val = int.from_bytes(handle.raw[8:16], sys.byteorder)
        populated = 'populated 1' in (path / 'cgroup.events').read_text().splitlines()
        need(os.path.samestat(path.lstat(), os.fstat(fd)), 'cgroup changed')
        return val, populated
    finally:
        os.close(fd)


def reserve(tag):
    cgpath(tag)
    # One use even if a worker crashes after committing a transaction.
    try:
        fd = os.open(RUN / ('spent-' + tag), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as e:
        raise ValueError('grant already consumed') from e
    os.close(fd)


def boot_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def launch_budget(deadline):
    need(type(deadline) is int and deadline > 0, 'invalid grant deadline')
    left = deadline - boot_ns()
    need(left > 0, 'grant expired before launch')
    return left / 1_000_000_000


def authorize(net, state, envelope, remove):
    active = state['envelope']['message']
    m = p.verify(envelope, active['grant_key'], p.JOB, RUN)
    p.check_job(m, m.get('issued') if remove else None)
    need((m['host'], m['boot'], m['policy']) == (active['host'], state['boot'], state['digest']),
         'grant for another host, boot or policy')
    key = nf.lease_key(m['cgroup'], m['ip'], m['port'])
    if remove:
        try:
            need(group(m['tag']) != (m['cgroup'], True), 'cannot revoke a populated job')
        except FileNotFoundError:
            pass
        net.revoke(m['proto'], key)
        return {'status': 'released'}
    need(group(m['tag']) == (m['cgroup'], True), 'job not held at the gate')
    reserve(m['tag'])
    p.check_job(m)
    # Start before insertion so readback and IPC can only shorten the budget.
    start = boot_ns()
    duration = m['seconds'] * 1000
    remaining = net.grant(m['proto'], key, duration)
    deadline = start + min(remaining, duration) * 1_000_000
    check_live(net)
    need(group(m['tag']) == (m['cgroup'], True), 'job left during approval')
    launch_budget(deadline)
    return {'status': 'granted', 'tag': m['tag'], 'deadline_ns': deadline}


def dispatch(net, request):
    op = request['op']
    if op == 'install':
        return activate(net)
    state = check_live(net)
    if op == 'status':
        return summary(state)
    need(op in ('grant', 'release'), 'unknown worker operation')
    return authorize(net, state, request['approval'], op == 'release')


def worker():
    need(os.getppid() == 1 and os.environ.get('LISTEN_PID') == str(os.getpid())
         and os.environ.get('LISTEN_FDS') == '1' and
         os.environ.get('LISTEN_FDNAMES') == 'jail-owner', 'missing systemd owner socket')
    os.set_inheritable(3, False)
    with socket.socket(fileno=3) as sock, locked('worker.lock'):
        net = nf.Netfilter(sock)
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, nf.NF) as local:
            option = getattr(socket, 'SO_NETNS_COOKIE', 71)
            need(sock.getsockopt(socket.SOL_SOCKET, option, 8) ==
                 local.getsockopt(socket.SOL_SOCKET, option, 8), 'wrong owner network namespace')
        net.drain()
        path = RUN / 'request'
        if not path.exists():
            return  # socket activity alone is never authority
        req = p.parse(read(path))
        path.unlink()
        need(p.token(req['id'], 32) and req['boot'] == boot_id() and
             0 <= time.monotonic() - req['at'] < 30, 'stale request')
        try:
            result = dispatch(net, req)
        except Exception as err:
            write(RUN / 'reply', p.pack({'id': req['id'], 'error': str(err)[:1024]}))
            raise
        write(RUN / 'reply', p.pack({'id': req['id'], 'result': result}))


def submit(op, approval=None, *, check=None):
    # Bound waits for job requests, including cleanup after cancellation.
    timeout = 30 if check is not None or op in ('grant', 'release') else None
    with locked('client.lock', timeout=timeout, check=check):
        if op != 'install':
            need((RUN / 'state.json').exists(), 'no verified network policy, no automatic activation')
            active = sp.run([CTL, 'is-active', '--quiet', 'jail-network.socket'], timeout=5, env=p.ENV)
            if check is not None:
                check()
            need(active.returncode == 0, 'owner socket inactive or unverifiable, refusing request')
        request, reply = RUN / 'request', RUN / 'reply'
        need(not request.exists(), 'pending request, investigate before recovery')
        reply.unlink(missing_ok=True)
        ticket = secrets.token_hex(16)
        write(request, p.pack(dict(id=ticket, op=op, boot=boot_id(), at=time.monotonic(),
                                   approval=approval)))
        try:
            run = sp.run([CTL, 'start', 'jail-network.service'], env=p.ENV, timeout=85)
            need(reply.exists(), 'worker did not return a receipt, check the journal')
            receipt = p.parse(read(reply))
            need(receipt['id'] == ticket, 'wrong receipt')
            need(run.returncode == 0 and 'result' in receipt, receipt.get('error', 'worker failed'))
            return receipt['result']
        finally:
            request.unlink(missing_ok=True)


def start():
    need(os.getppid() == 1 and os.environ.get('INVOCATION_ID'), 'boot unit required')
    if not (RUN / 'state.json').exists():
        reply = submit('install')
        if reply['status'] == 'disabled by signed policy':
            return reply
    return submit('status')  # second process must inherit the same socket


@contextmanager
def open_executable(path):
    # Resolve aliases once before signing. Verify the opened object again as
    # the job user and keep that descriptor until exec, including for scripts.
    for parent in reversed(path.parents):
        safe(parent, True)
    safe(path)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
             and st.st_mode & 0o111, 'unsafe executable')
        os.set_blocking(fd, True)
        yield stream


def executable_hash(stream):
    return hashlib.file_digest(stream, 'sha256').hexdigest()


def execute(fd, argv, env, deadline):
    # Linux needs the read-only script fd across the interpreter transition.
    # Keep close-on-exec for native binaries. Never retry by pathname.
    if os.pread(fd, 2, 0) == b'#!':
        os.set_inheritable(fd, True)
    launch_budget(deadline)
    os.execve(fd, argv, env)


class JobCancelled(Exception):
    """Cancellation observed at a safe point in the launcher."""


@contextmanager
def job_signals():
    # Only interrupt waits. Let in-flight worker transactions and cleanup finish
    # even if the terminal hangs up or a second signal arrives.
    pending = None

    def record(signum, frame):
        nonlocal pending
        if pending is None:
            pending = signum

    def check():
        if pending is not None:
            raise JobCancelled(pending)

    def wait(fd, timeout):
        check()
        # The terminal or pidfd can be above select()'s descriptor limit.
        with selectors.PollSelector() as poll:
            poll.register(wake, selectors.EVENT_READ)
            poll.register(fd, selectors.EVENT_READ)
            ready = poll.select(timeout)
        check()
        return any(key.fd == fd for key, _ in ready)

    with ExitStack() as stack:
        wake, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        stack.callback(os.close, wake)
        stack.callback(os.close, writer)
        previous = signal.set_wakeup_fd(writer, warn_on_full_buffer=False)
        stack.callback(signal.set_wakeup_fd, previous)
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        for sig in signals:
            prior = signal.signal(sig, record)
            stack.callback(signal.signal, sig, prior)
        # The signal mask survives exec. Install all handlers before unblocking.
        mask = signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
        stack.callback(signal.pthread_sigmask, signal.SIG_SETMASK, mask)
        yield check, wait


def read_signature(fd, wait, deadline):
    # A readable terminal may only have part of a line. Never block waiting
    # for the rest outside the cancellation and deadline checks.
    os.set_blocking(fd, False)
    line = bytearray()
    while b'\n' not in line:
        need(len(line) < 4096, 'signature line too long')
        left = deadline - time.monotonic()
        need(left > 0 and wait(fd, left), 'approval timeout')
        try:
            chunk = os.read(fd, 4096 - len(line))
        except BlockingIOError:
            continue
        need(chunk, 'incomplete signature')
        line.extend(chunk)
    need(line.index(b'\n') == len(line) - 1, 'expected one signature line')
    return line.decode('ascii').strip()


def job_warning(*details):
    # A disconnected terminal must not interrupt the remaining cleanup steps.
    try:
        print(*details, file=sys.stderr, flush=True)
    except OSError:
        pass


def finish_job(proc, gate, envelope):
    # A failed stop does not establish whether the unit is still running.
    # Leave that decision to the worker's populated-cgroup check.
    try:
        gate.unlink(missing_ok=True)
    except OSError as err:
        job_warning('Cannot remove launch gate.', repr(err))
    try:
        # systemd-run can exit while the transient unit still has children.
        running = proc.poll() is None
        if not running:
            try:
                running = group(gate.name)[1]
            except FileNotFoundError:
                pass  # systemd already collected this unit
        if running:
            sp.run([CTL, 'stop', gate.name + '.service'], env=p.ENV, timeout=10, check=True)
            proc.wait(timeout=5)
    except (OSError, ValueError, sp.SubprocessError) as err:
        job_warning('Job stop unconfirmed.', repr(err))
    if envelope is not None:
        try:
            submit('release', envelope)
        except Exception as err:
            job_warning('Early cleanup unconfirmed. Kernel timeout still required.', repr(err))


def run_job(args):
    with job_signals() as (check, wait):
        return _run_job(args, check, wait)


def _run_job(args, check, wait):
    status = submit('status', check=check)
    check()
    need(status['status'] == 'owned', 'network protection unavailable')
    user = pwd.getpwnam(args.user)
    need(user.pw_uid and user.pw_gid, 'use a non-root job account')
    argv = list(args.argv)
    if argv and argv[0] == '--':
        argv.pop(0)
    need(argv and os.path.isabs(argv[0]), 'provide an absolute executable after --')
    need(os.execve in os.supports_fd, 'descriptor execution unavailable')
    path = Path(argv[0]).resolve(strict=True)
    with open_executable(path) as stream:
        digest = executable_hash(stream)
    cwd = os.getcwd() if args.cwd is None else args.cwd
    tag = 'jn' + secrets.token_hex(16)
    job = dict(domain=p.JOB, host=status['host'], boot=status['boot'], policy=status['policy'],
               tag=tag, cgroup=1, uid=user.pw_uid, gid=user.pw_gid, cwd=cwd, path=str(path),
               argv=argv, executable=digest,
               ip=args.ip, port=args.port, proto=args.proto, seconds=args.seconds, issued=int(time.time()))
    p.check_job(job)
    need(Path('/sys/fs/cgroup/cgroup.controllers').is_file(), 'requires unified cgroup v2')
    READY.mkdir(mode=0o700, exist_ok=True)
    safe(READY, True)
    READY.chmod(0o711)
    gate = READY / tag
    need(not gate.exists(), 'existing launch gate')
    payload = p.b64(p.pack({k: job[k] for k in ('tag', 'uid', 'gid', 'cwd', 'path', 'argv', 'executable')}))
    runner = ['/usr/bin/systemd-run', '--unit=' + tag + '.service', '--slice=system.slice',
              '--uid=' + str(user.pw_uid), '--gid=' + str(user.pw_gid), '--quiet', '--collect',
              '--wait', '--pipe', '--expand-environment=no', '--service-type=exec',
              '-p', 'KillMode=control-group', '-p', 'Delegate=no', '-p', 'NoNewPrivileges=yes',
              '-p', 'CapabilityBoundingSet=', '-p', 'TimeoutStopSec=3s',
              '-p', 'RuntimeMaxSec=' + str(230 + args.seconds), '--', str(BIN), '_wait', payload]
    check()
    proc = sp.Popen(runner, cwd='/', env=p.ENV)
    envelope = None
    try:
        for _ in range(160):
            check()
            need(proc.poll() is None, 'job stopped during startup')
            try:
                ident, populated = group(tag)
                if populated:
                    break
            except FileNotFoundError:
                pass
            time.sleep(0.05)
        else:
            raise ValueError('cgroup did not start')
        check()
        job.update(cgroup=ident, issued=int(time.time()))
        p.check_job(job)
        approval_deadline = time.monotonic() + 150
        with open('/dev/tty', 'w', encoding='ascii') as tty:
            tty.write('Approve this challenge on a separate signer within 150 seconds.\n'
                      + p.b64(p.pack(job)) + '\nPaste signature only > ')
            tty.flush()
        with open('/dev/tty', 'rb', buffering=0) as tty:
            signature = read_signature(tty.fileno(), wait, approval_deadline)
        p.decode(signature, 4096)
        p.check_job(job)
        need(time.monotonic() < approval_deadline and proc.poll() is None, 'stale approval')
        check()
        envelope = {'message': job, 'signature': signature}
        try:
            received = submit('grant', envelope, check=check)
        except (JobCancelled, LockTimeout):
            # These exceptions can only occur before publication. Any
            # uncertain worker outcome still needs the release attempt.
            envelope = None
            raise
        check()
        need(received.get('status') == 'granted' and received['tag'] == tag and
             group(tag) == (ident, True) and proc.poll() is None, 'launch gate refused')
        deadline = received['deadline_ns']
        # Watch the helper and cancellation together, without polling the job.
        pidfd = os.pidfd_open(proc.pid)
        try:
            launch_budget(deadline)
            check()
            write(gate, p.pack(deadline), mode=0o644)
            need(wait(pidfd, launch_budget(deadline) + 10), 'job did not stop after expiry')
            return proc.wait(timeout=5)
        finally:
            os.close(pidfd)
    finally:
        finish_job(proc, gate, envelope)


def wait_for_gate(payload):
    job = p.parse(p.decode(payload))
    cg = '0::/system.slice/' + cgpath(job['tag']).name
    need(os.getuid() != 0 and os.getuid() == os.geteuid() == job['uid']
         and os.getgid() == os.getegid() == job['gid'], 'unexpected launcher account')
    gate = READY / job['tag']
    for _ in range(4200):
        if gate.is_file():
            break
        time.sleep(0.05)
    else:
        raise ValueError('gate timeout')
    need(cg in Path('/proc/self/cgroup').read_text().splitlines(), 'wrong job cgroup')
    deadline = p.parse(read(gate, 32))
    launch_budget(deadline)
    user = pwd.getpwuid(job['uid'])
    os.chdir(job['cwd'])
    env = dict(p.ENV, HOME=user.pw_dir, USER=user.pw_name, LOGNAME=user.pw_name)
    with open_executable(Path(job['path'])) as stream:
        need(executable_hash(stream) == job['executable'], 'binary changed')
        execute(stream.fileno(), job['argv'], env, deadline)

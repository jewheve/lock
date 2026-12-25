#!/usr/bin/python3 -IBS
"""Two transient namespaces, one direct veth pair, no route to the host.
Run only as a dedicated lab unit in a disposable VM. No system unit edits.
The two endpoints exchange fixed bytes. There is no remote command protocol.
"""
from contextlib import ExitStack, contextmanager
import errno
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import nf
import policy as p
import runtime as r
from tests.netns_lab import require_admin

HOST, PEER = '192.0.2.1', '192.0.2.2'
HOST6, PEER6 = '2001:db8::1', '2001:db8::2'
HOST_MAC, PEER_MAC = '02:00:00:00:00:01', '02:00:00:00:00:02'
IP = '/usr/sbin/ip'


def ns(pid):
    return os.stat(f'/proc/{pid}/ns/net').st_ino


def isolate():
    before = ns('self')
    os.unshare(os.CLONE_NEWNET)
    after = ns('self')
    nf.need(after not in (before, ns(1)), 'cannot confirm private namespace')
    nf.need([s[1] for s in socket.if_nameindex()] == ['lo'], 'unexpected interface')
    return after


def ip(*params):
    nf.need(ns('self') != ns(1), 'refusing to configure the host')
    sp.run([IP, *params], check=True, env=p.ENV, timeout=5)


def link(device, addr, mac, addr6, other6, other_mac):
    ip('link', 'set', 'lo', 'up')
    ip('link', 'set', device, 'address', mac)
    ip('address', 'add', addr + '/30', 'dev', device)
    ip('-6', 'address', 'add', addr6 + '/64', 'dev', device, 'nodad')
    ip('link', 'set', device, 'up')
    # A failed neighbor lookup must never count as a successful packet drop.
    ip('-6', 'neigh', 'replace', other6, 'lladdr', other_mac, 'nud', 'permanent', 'dev', device)


def listener(addr, port, kind=socket.SOCK_STREAM):
    sock = socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET, kind)
    sock.settimeout(2)
    sock.bind((addr, port))
    if kind == socket.SOCK_STREAM:
        sock.listen(3)
    return sock


def expect(control, value):
    nf.need(control.recv(64) == value, 'unexpected peer result for ' + repr(value))


def captured_matrix(control, udp, other):
    from tests.packet_evidence import capture
    # Derive expected markers separately from the sender's port decisions.
    expected = [(PEER, 18081 if n % 2 else 18082, n)
                for n in (9, 10, 11, 12, 13, 14, 25, 27, 29, 42, 44, 46)]
    with capture('matrix', expected):
        control.sendall(b'listening')
        for _ in range(36):
            op = control.recv(64)
            nf.need(op in (b'udp', b'other'), 'unexpected UID probe')
            control.sendall(receive(udp if op == b'udp' else other))
    control.sendall(b'captured')


def peer(control):
    isolate()
    control.sendall(b'isolated')
    expect(control, b'link')
    link('jnpeer', PEER, PEER_MAC, PEER6, HOST6, HOST_MAC)
    with listener(PEER, 18080) as server, listener(PEER, 18081, socket.SOCK_DGRAM) as udp, \
            listener(PEER, 18082, socket.SOCK_DGRAM) as other, \
            listener(PEER6, 18081, socket.SOCK_DGRAM) as udp6, ExitStack() as evidence:
        control.sendall(b'ready')
        inbound, outgoing = [], None
        while True:
            op = control.recv(64)
            if op in (b'', b'end'):
                return
            if op == b'capture':
                captured_matrix(control, udp, other)
            elif op == b'capture_tcp':
                from tests.packet_evidence import capture
                # One approved byte and two tracked replies after expiry.
                # The latter confirm that observation continued through expiry.
                nf.need(len(inbound) == 2, 'missing TCP control connections')
                expected = [(PEER, 18080, ord('X'))]
                expected.extend((PEER, conn.getsockname()[1], ord('X')) for conn in inbound)
                evidence.enter_context(capture('expiry', expected))
                control.sendall(b'listening')
            elif op == b'connect':
                inbound.append(socket.create_connection((HOST, 18022), timeout=2))
                control.sendall(b'connected')
            elif op in (b'first', b'second'):
                control.sendall(inbound[int(op == b'second')].recv(1))
            elif op == b'accept':
                outgoing, _ = server.accept()
                outgoing.settimeout(1)
                control.sendall(outgoing.recv(1))
            elif op == b'send6':
                udp6.sendto(b'X', (HOST6, 18081))
                control.sendall(b'sent6')
            elif op in (b'udp', b'udp6', b'other', b'tcp'):
                endpoint = {b'udp':udp, b'udp6':udp6, b'other':other, b'tcp':outgoing}[op]
                control.sendall(receive(endpoint))
            else:
                raise ValueError('unknown lab step')


def receive(endpoint):
    endpoint.settimeout(0.65)
    try:
        data = endpoint.recv(1)
    except TimeoutError:
        return b'none'
    nf.need(bool(data), 'unexpected end of connection')
    return data


def transmit(connection, addr, expected, marker=b'X'):
    try:
        if addr:
            connection.sendto(marker, addr)
        else:
            connection.sendall(marker)
    except OSError as exc:
        if expected != b'none' or exc.errno not in (errno.EPERM, errno.EACCES):
            raise


def observe(control, connection, op, expected, addr=None, *, marker=b'X'):
    transmit(connection, addr, expected, marker)
    control.sendall(op)
    expect(control, expected)


def uid_round(control, phase, allowed):
    """One child, one cgroup. Probe both peer ports before and after a UID change."""
    cgroup = Path('/proc/self/cgroup')
    original = cgroup.read_bytes()

    def probe(sock, port, label, index):
        # A late packet from another probe must never satisfy this one.
        token = bytes([phase * 8 + index])
        try:
            sock.sendto(token, (PEER, port))
        except OSError as exc:
            if port in allowed or exc.errno not in (errno.EPERM, errno.EACCES):
                raise
        control.sendall(b'udp' if port == 18081 else b'other')
        result = control.recv(64)
        expected = token if port in allowed else b'none'
        nf.need(result == expected, f'phase {phase} {label} UDP/{port}: '
                f'expected {expected!r}, received {result!r}')

    # This lab child starts as root and retains a saved UID solely for this
    # controlled transition. Keep its groups fixed and use no external program.
    os.setresuid(1200, 1200, 0)
    nf.need(os.getresuid() == (1200, 1200, 0), 'user transition failed')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as prior:
        probe(prior, 18081, 'user', 1)
        probe(prior, 18082, 'user', 2)
        os.setresuid(0, 0, 0)
        nf.need(os.getresuid() == (0, 0, 0), 'root transition failed')
        nf.need(cgroup.read_bytes() == original, 'cgroup changed with UID')
        probe(prior, 18081, 'root/reused', 3)
        probe(prior, 18082, 'root/reused', 4)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fresh:
            probe(fresh, 18081, 'root/new', 5)
            probe(fresh, 18082, 'root/new', 6)
    nf.need(cgroup.read_bytes() == original, 'sender left its cgroup')


@contextmanager
def uid_sender(control, tag, ident):
    # Fork before opening the Netfilter socket. The sender never holds it.
    nf.need(ns('self') != ns(1), 'UID probes require the isolated lab')
    rounds = [('control', (18081, 18082)), ('default', ()), ('grant', (18081,)),
              ('revoked', ()), ('new-grant', (18082,)), ('expired', ())]
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    parent.settimeout(15)
    child.settimeout(50)
    pid = os.fork()
    if pid == 0:
        parent.close()
        try:
            os.setgroups([])
            os.setresgid(1200, 1200, 1200)
            for phase, (name, allowed) in enumerate(rounds, 1):
                expect(child, name.encode())
                uid_round(control, phase, allowed)
                child.sendall(b'ok')
        except BaseException:
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    child.close()

    def check(name):
        parent.sendall(name.encode())
        expect(parent, b'ok')
        nf.need(r.group(tag) == (ident, True), 'lab cgroup identity changed')
        print(f'Goal 2 UDP {name}: UID 1200 -> 0, reused and new sockets matched', flush=True)

    try:
        yield check
    finally:
        parent.close()
        _, status = os.waitpid(pid, 0)
    nf.need(os.waitstatus_to_exitcode(status) == 0, 'UID sender failed')


def check_uid_grants(check, owner, ident, rows):
    table = owner.info()
    nf.need(table and table.flags == (nf.OWNER | nf.PERSIST) and table.owner == owner.port,
            'lab table not owned')
    check('default')
    first = nf.lease_key(ident, PEER, 18081)
    second = nf.lease_key(ident, PEER, 18082)
    owner.grant('udp', first, 15000)
    check('grant')
    nf.need(owner.remaining('udp', first) > 0, 'first lease expired before revocation')
    owner.revoke('udp', first)
    check('revoked')
    # Switch ports to positively check the previously denied listener.
    owner.grant('udp', second, 6000)
    check('new-grant')
    remaining = owner.remaining('udp', second)
    nf.need(0 < remaining <= 6020, 'second lease unavailable after UID change')
    time.sleep(remaining / 1000 + 0.25)
    try:
        owner.remaining('udp', second)
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            raise
    else:
        raise ValueError('expected kernel expiry before final probes')
    check('expired')
    nf.need(owner.info() == table and r.live_rows(empty=True) == rows,
            'ownership or static policy changed during UID probes')
    print('PASS Goal 2: 36 peer observations across UID changes, revocation and expiry',
          flush=True)


def check_ipv6(control, udp6, loop6, *, blocked):
    # Start from the peer so that host traffic is a tracked reply. A successful
    # one-way receive on each side is required before testing the denials.
    expected = b'none' if blocked else b'X'
    control.sendall(b'send6')
    expect(control, b'sent6')
    nf.need(receive(udp6) == expected, 'unexpected IPv6 input result')
    observe(control, udp6, b'udp6', expected, (PEER6, 18081))
    # A different source port also checks a new, host-initiated flow.
    with listener(HOST6, 0, socket.SOCK_DGRAM) as fresh:
        observe(control, fresh, b'udp6', expected, (PEER6, 18081))
    transmit(loop6, ('::1', 18081), expected)
    nf.need(receive(loop6) == expected, 'unexpected IPv6 loopback result')


def incoming(control, server):
    control.sendall(b'connect')
    expect(control, b'connected')
    channel, _ = server.accept()
    channel.settimeout(2)
    return channel


def exercise(control, ident, check_uid):
    # Use actual conntrack for the connection opened before installing the network service.
    source = (ROOT / 'policy.nft').read_text()
    rows = p.compile_native(source, ns(1))
    p.nft(['delete', 'table', 'inet', nf.NAME])
    p.nft(['-f', '-'], b'add table inet test_track\n'
          b'add chain inet test_track seen { type filter hook input priority 0; policy accept; }\n'
          b'add rule inet test_track seen ct state established counter\n')
    with listener(HOST, 18022) as server, incoming(control, server) as first, \
            socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, nf.NF) as sock, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
            listener(HOST6, 18081, socket.SOCK_DGRAM) as udp6, \
            listener('::1', 18081, socket.SOCK_DGRAM) as loop6:
        check_ipv6(control, udp6, loop6, blocked=False)
        observe(control, first, b'first', b'X')
        observe(control, udp, b'udp', b'X', (PEER, 18081))
        observe(control, udp, b'other', b'X', (PEER, 18082))
        capture = sys.argv[1:] == ['--capture']
        if capture:
            control.sendall(b'capture')
            expect(control, b'listening')
        check_uid('control')
        sock.bind((0, 0))
        owner = nf.Netfilter(sock)
        p.nft(['-f','-'], p.installation(source))
        current = owner.info()
        nf.need(current is not None, 'no lab table')
        owner.adopt(current.handle)
        nf.need(r.live_rows(empty=True) == rows, 'wrong lab policy')
        check_uid_grants(check_uid, owner, ident, rows)
        if capture:
            expect(control, b'captured')
        check_ipv6(control, udp6, loop6, blocked=True)
        observe(control, first, b'first', b'X')
        with incoming(control, server) as second:
            observe(control, second, b'second', b'X')
            print('PASS replies on existing and new inbound TCP', flush=True)
            observe(control, udp, b'udp', b'none', (PEER, 18081))
            udp_key = nf.lease_key(ident, PEER, 18081)
            owner.grant('udp', udp_key, 10000)
            observe(control, udp, b'udp', b'X', (PEER, 18081))
            observe(control, udp, b'other', b'none', (PEER, 18082))
            check_ipv6(control, udp6, loop6, blocked=True)
            observe(control, udp, b'udp', b'X', (PEER, 18081))
            owner.revoke('udp', udp_key)
            check_ipv6(control, udp6, loop6, blocked=True)
            print('PASS IPv6 input, new output, tracked replies and ::1 blocked before, during and after IPv4 grant', flush=True)
            observe(control, udp, b'udp', b'none', (PEER, 18081))
            print('PASS UDP default, grant, wrong port and revocation', flush=True)
            if capture:
                control.sendall(b'capture_tcp')
                expect(control, b'listening')
            owner.grant('tcp', nf.lease_key(ident, PEER, 18080), 2500)
            with socket.create_connection((PEER, 18080), timeout=2) as outbound:
                observe(control, outbound, b'accept', b'X')
                time.sleep(3)
                observe(control, outbound, b'tcp', b'none', marker=b'Y')
                observe(control, first, b'first', b'X')
                observe(control, second, b'second', b'X')
            print('PASS established outbound TCP stops at expiry. Inbound replies continue.')


def main():
    if not hasattr(os, 'unshare') or not all(Path(tool).is_file() for tool in (IP,p.NFT)):
        print('INCOMPLETE: Python 3.12+, nft and iproute2 required', file=sys.stderr)
        return 77
    try:
        require_admin()
    except PermissionError as exc:
        print('INCOMPLETE:', exc, file=sys.stderr)
        return 77
    cg = Path('/proc/self/cgroup').read_text().strip()
    match = re.fullmatch(r'0::/system\.slice/(jn[0-9a-f]{32})\.service', cg)
    nf.need(match, 'use a dedicated system.slice lab unit as described in the guide')
    ident, populated = r.group(match[1])
    nf.need(populated, 'lab cgroup empty')
    local = isolate()
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    a.settimeout(50)
    b.settimeout(50)
    pid = os.fork()
    if pid == 0:
        a.close()
        try:
            peer(b)
        finally:
            b.close()
        os._exit(0)
    b.close()
    try:
        expect(a, b'isolated')
        nf.need(ns(pid) not in (local, ns(1)) and ns('self') == local, 'peer isolation failed')
        ip('link', 'add', 'jntest', 'type', 'veth', 'peer', 'name', 'jnpeer')
        ip('link', 'set', 'jnpeer', 'netns', str(pid))
        link('jntest', HOST, HOST_MAC, HOST6, PEER6, PEER_MAC)
        a.sendall(b'link')
        expect(a, b'ready')
        with uid_sender(a, match[1], ident) as check_uid:
            exercise(a, ident, check_uid)
        a.sendall(b'end')
    finally:
        a.close()
        _, status = os.waitpid(pid, 0)
    nf.need(os.waitstatus_to_exitcode(status) == 0, 'peer failed')
    return 0


if __name__ == '__main__':
    sys.exit(main())

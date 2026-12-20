#!/usr/bin/python3 -IBS
"""Two transient namespaces, one direct veth pair, no route to the host.
Run only as a dedicated lab unit in a disposable VM. No system unit edits.
The two endpoints exchange fixed bytes. There is no remote command protocol.
"""
import errno
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import nf
import policy as p
import runtime as r

HOST, PEER = '192.0.2.1', '192.0.2.2'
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


def link(device, addr):
    ip('address', 'add', addr + '/30', 'dev', device)
    ip('link', 'set', device, 'up')


def listener(addr, port, kind=socket.SOCK_STREAM):
    sock = socket.socket(socket.AF_INET, kind)
    sock.settimeout(2)
    sock.bind((addr, port))
    if kind == socket.SOCK_STREAM:
        sock.listen(3)
    return sock


def expect(control, value):
    nf.need(control.recv(64) == value, 'unexpected peer result for ' + repr(value))


def peer(control):
    isolate()
    control.sendall(b'isolated')
    expect(control, b'link')
    link('lgpeer', PEER)
    with listener(PEER, 18080) as server, listener(PEER, 18081, socket.SOCK_DGRAM) as udp, \
            listener(PEER, 18082, socket.SOCK_DGRAM) as other:
        control.sendall(b'ready')
        inbound, outgoing = [], None
        while True:
            op = control.recv(64)
            if op in (b'', b'end'):
                return
            if op == b'connect':
                inbound.append(socket.create_connection((HOST, 18022), timeout=2))
                control.sendall(b'connected')
            elif op in (b'first', b'second'):
                control.sendall(inbound[int(op == b'second')].recv(1))
            elif op == b'accept':
                outgoing, _ = server.accept()
                outgoing.settimeout(1)
                control.sendall(outgoing.recv(1))
            elif op in (b'udp', b'other', b'tcp'):
                endpoint = {b'udp':udp, b'other':other, b'tcp':outgoing}[op]
                endpoint.settimeout(0.65)
                try:
                    data = endpoint.recv(1)
                    nf.need(bool(data), 'unexpected end of connection')
                except TimeoutError:
                    data = b'none'
                control.sendall(data)
            else:
                raise ValueError('unknown lab step')


def observe(control, connection, op, expected, addr=None):
    try:
        if addr:
            connection.sendto(b'X', addr)
        else:
            connection.sendall(b'X')
    except OSError as exc:
        if expected != b'none' or exc.errno not in (errno.EPERM, errno.EACCES):
            raise
    control.sendall(op)
    expect(control, expected)


def incoming(control, server):
    control.sendall(b'connect')
    expect(control, b'connected')
    channel, _ = server.accept()
    channel.settimeout(2)
    return channel


def exercise(control, ident):
    # Use actual conntrack for the connection opened before installing the guard.
    source = (ROOT / 'guard.nft').read_text()
    rows = p.compile_native(source, ns(1))
    p.nft(['delete', 'table', 'inet', nf.NAME])
    p.nft(['-f', '-'], b'add table inet test_track\n'
          b'add chain inet test_track seen { type filter hook input priority 0; policy accept; }\n'
          b'add rule inet test_track seen ct state established counter\n')
    with listener(HOST, 18022) as server, incoming(control, server) as first, \
            socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, nf.NF) as sock, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        observe(control, first, b'first', b'X')
        observe(control, udp, b'udp', b'X', (PEER, 18081))
        observe(control, udp, b'other', b'X', (PEER, 18082))
        sock.bind((0, 0))
        owner = nf.Netfilter(sock)
        p.nft(['-f','-'], p.installation(source))
        current = owner.info()
        nf.need(current is not None, 'no lab table')
        owner.adopt(current.handle)
        nf.need(r.live_rows(empty=True) == rows, 'wrong lab policy')
        observe(control, first, b'first', b'X')
        with incoming(control, server) as second:
            observe(control, second, b'second', b'X')
            print('PASS replies on existing and new inbound TCP', flush=True)
            observe(control, udp, b'udp', b'none', (PEER, 18081))
            udp_key = nf.lease_key(ident, PEER, 18081)
            owner.grant('udp', udp_key, 10000)
            observe(control, udp, b'udp', b'X', (PEER, 18081))
            observe(control, udp, b'other', b'none', (PEER, 18082))
            owner.revoke('udp', udp_key)
            observe(control, udp, b'udp', b'none', (PEER, 18081))
            print('PASS UDP default, grant, wrong port and revocation', flush=True)
            owner.grant('tcp', nf.lease_key(ident, PEER, 18080), 2500)
            with socket.create_connection((PEER, 18080), timeout=2) as outbound:
                observe(control, outbound, b'accept', b'X')
                time.sleep(3)
                observe(control, outbound, b'tcp', b'none')
                observe(control, first, b'first', b'X')
                observe(control, second, b'second', b'X')
            print('PASS established outbound TCP stops at expiry. Inbound replies continue.')


def main():
    if not hasattr(os, 'unshare') or not all(Path(tool).is_file() for tool in (IP,p.NFT)):
        print('INCOMPLETE: Python 3.12+, nft and iproute2 required', file=sys.stderr)
        return 77
    cg = Path('/proc/self/cgroup').read_text().strip()
    match = re.fullmatch(r'0::/system\.slice/(lg[0-9a-f]{32})\.service', cg)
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
        ip('link', 'add', 'lgtest', 'type', 'veth', 'peer', 'name', 'lgpeer')
        ip('link', 'set', 'lgpeer', 'netns', str(pid))
        link('lgtest', HOST)
        a.sendall(b'link')
        expect(a, b'ready')
        exercise(a, ident)
        a.sendall(b'end')
    finally:
        a.close()
        _, status = os.waitpid(pid, 0)
    nf.need(os.waitstatus_to_exitcode(status) == 0, 'peer failed')
    return 0


if __name__ == '__main__':
    sys.exit(main())

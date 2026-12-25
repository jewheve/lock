#!/usr/bin/python3 -IBS
"""Test 2, direct administration. Unshare before executing a single nft command.
Never start units, configure interfaces or touch the caller's rules. Run in a
disposable VM with the reviewed sources. Exit 77 is an incomplete test.
"""
import errno
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import nf
import policy as p
import runtime as r


def ns(pid):
    return os.stat(f'/proc/{pid}/ns/net').st_ino


def require_admin():
    # A restricted user, or root mapped from one ordinary UID, is no control.
    caps = next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines()
                if line.startswith('CapEff:'))
    mapping = Path('/proc/self/uid_map').read_text().split()
    if not (os.getuid() == os.geteuid() == 0 and int(caps, 16) & (1 << 12)
            and mapping == ['0', '0', '4294967295']):
        raise PermissionError('need UID 0, full UID mapping and effective CAP_NET_ADMIN')
    print('TEST 2 uid=0 CAP_NET_ADMIN=effective full_uid_map=yes', flush=True)


def check_direct_changes(isolated, source, verify):
    # Every call starts a separate nft process with no inherited owner socket.
    # First establish that the identical operation works on an unowned copy.
    control = (source.encode('ascii') + b'\n' + p.ENGINE.read_bytes()).replace(
        b'inet jail ', b'inet lab_control ')
    cases = (
        ('edit-output', 'add rule inet {} outbound counter'),
        ('edit-forward', 'add rule inet {} forward counter'),
        ('flush-forward', 'flush chain inet {} forward'),
        ('flush-table', 'flush table inet {}'),
        ('disable', 'add table inet {} {{ flags dormant; }}'),
        ('delete', 'delete table inet {}'),
    )
    for label, command in cases:
        nf.need(ns('self') == isolated and isolated != ns(1), 'lost lab isolation')
        p.nft(['-f', '-'], control)
        before = p.nft(['-n', 'list', 'table', 'inet', 'lab_control'])
        p.nft(['-f', '-'], (command.format('lab_control') + '\n').encode('ascii'))
        if label == 'delete':
            nf.need(b'lab_control' not in p.nft(['list', 'tables']), 'control delete failed')
        else:
            after = p.nft(['-n', 'list', 'table', 'inet', 'lab_control'])
            nf.need(before != after, 'control unchanged: ' + label)
            p.nft(['delete', 'table', 'inet', 'lab_control'])
        try:
            p.nft(['-f', '-'], (command.format(nf.NAME) + '\n').encode('ascii'))
        except ValueError as exc:
            nf.need('Operation not permitted' in str(exc) or 'Permission denied' in str(exc),
                    'unexpected error during ' + label + ': ' + str(exc))
        else:
            raise ValueError('independent modification succeeded: ' + label)
        verify()
        print('PASS', label, 'control=changed protected=denied readback=unchanged', flush=True)


def probe():
    require_admin()
    original = ns('self')
    # Single process transition, no command-line flag can skip isolation.
    os.unshare(os.CLONE_NEWNET)
    isolated = ns('self')
    nf.need(isolated not in (original, ns(1)), 'namespace isolation failed')
    nf.need(socket.if_nameindex() == [(1, 'lo')], 'unexpected lab interfaces')
    nft = p.nft
    def rules():
        return [row for row in p.parse(nft(['-j', 'list', 'ruleset']))['nftables']
                if 'metainfo' not in row]
    nf.need(not rules(), 'lab namespace was not clean')
    print('Private empty network namespace verified.', flush=True)
    source = (ROOT / 'examples/forward.nft').read_text()
    projected = p.compile_native(source, original)
    nft(['delete','table','inet',nf.NAME])
    nft(['-f','-'], p.installation(source))
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, nf.NF) as keeper:
        keeper.bind((0, 0))
        with keeper.dup() as handoff:
            owner = nf.Netfilter(handoff)
            table = owner.info()
            nf.need(table and table.flags == nf.PERSIST and table.owner == 0, 'not orphaned')
            owner.adopt(table.handle)
            expected = nf.Table(table.handle, nf.OWNER | nf.PERSIST, owner.port)
            cookie = owner.cookie
        with keeper.dup() as handoff:
            owner = nf.Netfilter(handoff)
            nf.need(owner.cookie == cookie and owner.info() == expected, 'handoff failure')
            nf.need(r.live_rows() == projected, 'adoption changed policy')
            print('PASS native compilation, adoption and retained descriptor')
            print('TEST 2 compiled=' + p.sha(p.pack(projected)), 'handle=', table.handle,
                  'owner_port=', owner.port, flush=True)
            lease = nf.lease_key(432100, '192.0.2.10', 443)
            initial = owner.grant('tcp', lease, 60000)

            def verify():
                nf.need(owner.info() == expected and r.live_rows() == projected, 'policy changed')
                nf.need(0 < owner.remaining('tcp', lease) <= initial, 'active grant changed')

            check_direct_changes(isolated, source, verify)
            nft(['add','table','inet','lab_control'])
            nf.need(any('lab_control' in str(x) for x in rules()), 'missing control')
            nf.need(ns('self') == isolated and isolated != original, 'lost lab isolation')
            nft(['flush','ruleset'])
            nf.need(all('lab_control' not in str(x) for x in rules()), 'control was not removed')
            verify()
            owner.revoke('tcp', lease)
            print('PASS control and protected table on general flush')
            # A synthetic, non-running cgroup ID tests the wire format only.
            for proto in ('tcp','udp'):
                key = nf.lease_key(432100, '192.0.2.10', 443)
                owner.grant(proto,key,5000)
                nf.need(r.live_rows() == projected, 'lease changed static policy')
                owner.revoke(proto,key)
                owner.grant(proto,key,1500)
                time.sleep(2)
                try:
                    owner.remaining(proto,key)
                except OSError as exc:
                    if exc.errno != errno.ENOENT:
                        raise
                else:
                    raise ValueError('expired tuple still present')
            print('PASS timed insertion, revocation and kernel expiry')
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, nf.NF) as observer:
        observer.bind((0, 0))
        nf.need(nf.Netfilter(observer).info() == nf.Table(table.handle, nf.PERSIST, 0),
                'unexpected final close behavior')
    print('PASS last close removed ownership. This is NOT a service or traffic test.')


if __name__ == '__main__':
    if not hasattr(os, 'unshare') or not shutil.which(p.NFT):
        print('INCOMPLETE: Python 3.12+ and /usr/sbin/nft required', file=sys.stderr)
        sys.exit(77)
    try:
        probe()
    except PermissionError as exc:
        print('INCOMPLETE: permission denied', exc, file=sys.stderr)
        sys.exit(77)

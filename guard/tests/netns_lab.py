#!/usr/bin/python3 -IBS
"""Integration gate. The parent unshares before executing a single nft command.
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


def probe():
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
            expected = nf.Table(table.handle, 6, owner.port)
            cookie = owner.cookie
        with keeper.dup() as handoff:
            owner = nf.Netfilter(handoff)
            nf.need(owner.cookie == cookie and owner.info() == expected, 'handoff failure')
            nf.need(r.live_rows() == projected, 'adoption changed policy')
            print('PASS native compilation, adoption and retained descriptor')
            nft(['add','table','inet','lab_control'])
            nft(['add','chain','inet','lab_control','permitted'])
            # The same administrator can modify a disposable control table.
            for cmd in (['add','chain','inet',nf.NAME,'forbidden'],
                        ['delete','table','inet',nf.NAME]):
                try:
                    nft(cmd)
                except ValueError as exc:
                    nf.need('Operation not permitted' in str(exc) or 'Permission denied' in str(exc),
                            'unexpected error during isolation test ' + str(exc))
                else:
                    raise ValueError('independent administrative modification succeeded')
            nf.need(owner.info() == expected and r.live_rows() == projected, 'policy changed')
            nf.need(ns('self') == isolated and isolated != original, 'lost lab isolation')
            nft(['flush','ruleset'])
            nf.need(all('lab_control' not in str(x) for x in rules()), 'control was not removed')
            nf.need(owner.info() == expected and r.live_rows() == projected, 'flush damaged owner table')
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

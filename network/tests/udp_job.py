#!/usr/bin/python3 -IS
"""Fixed echo probes for the installed network service's disconnected test guest only."""
import errno
import os
from pathlib import Path
import socket
import sys
import time


def need(ok):
    if not ok:
        raise RuntimeError('unexpected UDP job result')


def probe(sock, endpoint, marker, allowed):
    sock.settimeout(0.75)
    try:
        sock.sendto(marker, endpoint)
        message, peer = sock.recvfrom(32)
    except (TimeoutError, PermissionError) as exc:
        need(not allowed and (isinstance(exc, TimeoutError) or exc.errno in (errno.EPERM, errno.EACCES)))
    else:
        need(allowed and message == marker and peer == endpoint)


def main(mode):
    need(Path('/sys/class/dmi/id/product_name').read_text().strip() == 'jail-test-2'
         and 'jail.test2=1' in Path('/proc/cmdline').read_text().split())
    primary = ('198.51.100.20', 8080)
    other_port = ('198.51.100.20', 443)
    other_ip = ('198.51.100.21', 8080)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if mode in ('root', 'sibling'):
            need(os.getuid() == (0 if mode == 'root' else 1200))
            probe(sock, primary, b'j' if mode == 'root' else b'k', False)
            return
        need(os.getresuid() == (1200, 1200, 1200))
        status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
        need(int(status['NoNewPrivs']) == 1 and int(status['CapBnd'], 16) == 0)
        if mode == 'port':
            probe(sock, other_port, b'h', True)
        elif mode == 'address':
            probe(sock, other_ip, b'i', True)
        else:
            need(mode == 'primary')
            start = time.monotonic()
            probe(sock, primary, b'a', True)
            probe(sock, other_port, b'b', False)
            probe(sock, other_ip, b'c', False)
            # An ordinary signed job has no saved root identity. Stop on any
            # unexpected change. This is not the privileged UID matrix fixture.
            try:
                os.setuid(0)
            except PermissionError as exc:
                need(exc.errno == errno.EPERM and os.getresuid() == (1200, 1200, 1200))
            else:
                raise RuntimeError('unexpected UID change')
            print('LEASE ACTIVE', flush=True)
            while not Path('/run/jail-udp-resume').exists():
                need(time.monotonic() - start < 10)
                time.sleep(0.05)
            probe(sock, primary, b'd', True)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fresh:
                probe(fresh, primary, b'e', True)
            # The signed lifetime is 12 seconds, measured from before exec.
            time.sleep(max(0, start + 13 - time.monotonic()))
            probe(sock, primary, b'f', False)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fresh:
                probe(fresh, primary, b'g', False)
    print('UDP JOB OK', flush=True)


if __name__ == '__main__':
    main(sys.argv[1])

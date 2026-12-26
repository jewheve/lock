"""Check synthetic UDP and TCP markers on the private links of the QEMU guest."""
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
import os
import re
import select
import signal
import socket
import struct
import subprocess as sp
import time

from nf import need


def markers(data, source, protocol):
    """Strict classic pcap reader for this x86 guest's one-byte Ethernet probes."""
    need(len(data) >= 24, 'missing pcap header')
    magic, major, minor, _, _, snap, link = struct.unpack_from('<IHHIIII', data)
    need((magic, major, minor, link) == (0xa1b2c3d4, 2, 4, 1) and snap >= 43,
         'unexpected capture format')
    result = Counter()
    pos = 24
    while pos < len(data):
        need(len(data) - pos >= 16, 'short record header')
        _, _, size, wire = struct.unpack_from('<IIII', data, pos)
        pos += 16
        need(43 <= size == wire <= snap and pos + size <= len(data), 'incomplete frame')
        frame = data[pos:pos + size]
        pos += size
        need(frame[12:15] == b'\x08\x00\x45' and frame[23] == protocol
             and frame[26:30] == socket.inet_aton(source), 'unexpected IPv4 frame')
        length = int.from_bytes(frame[16:18], 'big')
        need(length + 14 <= size and not int.from_bytes(frame[20:22], 'big') & 0x3fff,
             'short or fragmented IPv4 packet')
        if protocol == socket.IPPROTO_TCP:
            # TCP options change the payload offset. Ignore empty ACKs and
            # handshake packets, but account for every data segment.
            need(length >= 40, 'short TCP header')
            header = (frame[46] >> 4) * 4
            need(20 <= header <= length - 20, 'invalid TCP data offset')
            if length == 20 + header:
                continue
            need(length == 20 + header + 1, 'unexpected TCP payload')
        else:
            need(length == 29 and int.from_bytes(frame[38:40], 'big') == 9, 'unexpected UDP length')
        result[socket.inet_ntoa(frame[30:34]), int.from_bytes(frame[36:38], 'big'), frame[14 + length - 1]] += 1
    return result


def verify(data, stats, source, expected, proto='udp'):
    need(expected and re.search(rb'(?m)^0 packets dropped by kernel\s*$', stats),
         'missing capture counters or kernel drops')
    actual = markers(data, source, {'tcp': socket.IPPROTO_TCP, 'udp': socket.IPPROTO_UDP}[proto])
    need(actual == Counter(expected), f'{proto.upper()} capture mismatch: {actual!r}')
    return sum(actual.values())


@contextmanager
def capture(label, expected):
    # Limit observation to fixed, synthetic traffic in the disconnected guest.
    need(Path('/sys/class/dmi/id/product_name').read_text().strip() == 'jail-test-2'
         and 'jail.test2=1' in Path('/proc/cmdline').read_text().split()
         and os.getuid() == 0, 'capture requires the dedicated test guest')
    proto = 'tcp' if label in ('expiry', 'signed-tcp') else 'udp'
    if label in ('matrix', 'expiry'):
        need(os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino,
             'capture outside the peer namespace')
        prefix, device, source = [], 'jnpeer', '192.0.2.1'
        ports = 'dst port 18080 or src port 18022' if label == 'expiry' else 'dst port 18081 or dst port 18082'
        scope = f'dst host 192.0.2.2 and ({ports})'
    else:
        need(label in ('signed', 'signed-tcp'), 'unknown capture')
        prefix, device, source = ['/usr/sbin/ip', 'netns', 'exec', 'server'], 'eth0', '198.51.100.1'
        if label == 'signed-tcp':
            scope = 'dst host 198.51.100.20 and dst port 8081'
        else:
            scope = '(dst host 198.51.100.20 or dst host 198.51.100.21) and (dst port 8080 or dst port 443)'
    command = [*prefix, 'tcpdump', '--immediate-mode', '-i', device, '-p', '-n', '-s', '96', '-U', '-w', '-',
               f'ip and {proto} and src host {source} and {scope}']
    with sp.Popen(command, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
                  env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}) as proc:
        try:
            deadline = time.monotonic() + 10
            while True:
                wait = deadline - time.monotonic()
                need(wait > 0 and select.select([proc.stderr], [], [], wait)[0], 'capture not ready')
                line = proc.stderr.readline()
                need(line, 'tcpdump failed before readiness')
                if b'listening on ' + device.encode() in line:
                    break
            yield
            time.sleep(0.5)  # Allow the last packet buffer to be delivered.
            need(proc.poll() is None, 'tcpdump exited early')
            proc.send_signal(signal.SIGINT)
            data, stats = proc.communicate(timeout=5)
            need(proc.returncode == 0, 'tcpdump failed')
            count = verify(data, stats, source, expected, proto)
            print(f'PASS {label} pcap matched {count} {proto.upper()} markers, zero kernel drops', flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

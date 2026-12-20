"""Check synthetic UDP markers on the two private test links of the QEMU guest."""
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


def markers(data, source):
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
        need(frame[12:15] == b'\x08\x00\x45' and frame[23] == socket.IPPROTO_UDP
             and frame[26:30] == socket.inet_aton(source), 'unexpected IPv4 frame')
        need(int.from_bytes(frame[16:18], 'big') == 29 and
             int.from_bytes(frame[38:40], 'big') == 9, 'unexpected UDP length')
        result[socket.inet_ntoa(frame[30:34]), int.from_bytes(frame[36:38], 'big'), frame[42]] += 1
    return result


def verify(data, stats, source, expected):
    need(expected and re.search(rb'(?m)^0 packets dropped by kernel\s*$', stats),
         'missing capture counters or kernel drops')
    actual = markers(data, source)
    need(actual == Counter(expected), f'UDP capture mismatch: {actual!r}')
    return sum(actual.values())


@contextmanager
def capture(label, expected):
    # Limit observation to fixed, synthetic traffic in the disconnected guest.
    need(Path('/sys/class/dmi/id/product_name').read_text().strip() == 'lock-test-2'
         and 'lock.test2=1' in Path('/proc/cmdline').read_text().split()
         and os.getuid() == 0, 'capture requires the dedicated test guest')
    if label == 'matrix':
        need(os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino,
             'capture outside the peer namespace')
        prefix, device, source = [], 'lgpeer', '192.0.2.1'
        scope = 'dst host 192.0.2.2 and (dst port 18081 or dst port 18082)'
    else:
        need(label == 'signed', 'unknown capture')
        prefix, device, source = ['/usr/sbin/ip', 'netns', 'exec', 'server'], 'eth0', '198.51.100.1'
        scope = '(dst host 198.51.100.20 or dst host 198.51.100.21) and (dst port 8080 or dst port 443)'
    command = [*prefix, 'tcpdump', '--immediate-mode', '-i', device, '-p', '-n', '-s', '96', '-U', '-w', '-',
               f'ip and udp and src host {source} and {scope}']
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
            count = verify(data, stats, source, expected)
            print(f'PASS {label} pcap matched {count} UDP markers, zero kernel drops', flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

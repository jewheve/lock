"""Offline checks for the guest's packet evidence, using synthetic Ethernet records."""
from pathlib import Path
import socket
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.packet_evidence import verify


SOURCE = '192.0.2.1'
PEER = '192.0.2.2'
HEADER = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 96, 1)
STATS = b'1 packet captured\n1 packet received by filter\n0 packets dropped by kernel\n'
EXPECTED = [(PEER, 18081, 9)]


def record(marker=9, dest=PEER, port=18081):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 29, 0, 0, 64, 17, 0,
                     socket.inet_aton(SOURCE), socket.inet_aton(dest))
    udp = struct.pack('!HHHHB', 30000, port, 9, 0, marker)
    frame = bytes(12) + b'\x08\x00' + ip + udp
    return struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame


def tcp_record(payload=b'X', port=18080, options=b'', offset=None):
    size = 20 + len(options)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + size + len(payload), 0, 0, 64,
                     socket.IPPROTO_TCP, 0, socket.inet_aton(SOURCE), socket.inet_aton(PEER))
    words = size // 4 if offset is None else offset
    tcp = struct.pack('!HHIIBBHHH', 30000, port, 1, 2, words << 4, 16, 4096, 0, 0)
    frame = bytes(12) + b'\x08\x00' + ip + tcp + options + payload
    return struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame


class PacketEvidence(unittest.TestCase):
    def test_tcp_marker_with_options_and_empty_ack(self):
        data = HEADER + tcp_record(b'') + tcp_record(options=b'\x01' * 12)
        self.assertEqual(verify(data, STATS, SOURCE, [(PEER, 18080, ord('X'))], 'tcp'), 1)

    def test_signed_tcp_needs_both_controls_and_no_late_payload(self):
        expected = [(PEER, 8081, ord(m)) for m in 'XZ']
        x, y, z = (tcp_record(bytes([m]), port=8081) for m in b'XYZ')
        self.assertEqual(verify(HEADER + x + z, STATS, SOURCE, expected, 'tcp'), 2)
        for body in (x, z, x + y + z, x + x):
            with self.subTest(size=len(body)), self.assertRaises(ValueError):
                verify(HEADER + body, STATS, SOURCE, expected, 'tcp')

    def test_tcp_requires_only_expected_data(self):
        for body in (tcp_record(b''), tcp_record() + tcp_record(b'Y'), tcp_record() * 2,
                     tcp_record(b'XY'), tcp_record(port=18081), tcp_record(offset=4),
                     tcp_record(offset=6), tcp_record()[:-1], record()):
            with self.subTest(body=body), self.assertRaises(ValueError):
                verify(HEADER + body, STATS, SOURCE, [(PEER, 18080, ord('X'))], 'tcp')

    def test_exact_match(self):
        self.assertEqual(verify(HEADER + record(), STATS, SOURCE, EXPECTED), 1)

    def test_bad_record(self):
        for data in (b'', HEADER[1:], HEADER + record()[:8], HEADER + record()[:-1]):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                verify(data, STATS, SOURCE, EXPECTED)

    def test_missing_duplicate_unexpected_or_wrong_endpoint(self):
        for body in (b'', record() * 2, record() + record(10), record(11),
                     record(port=18082), record(dest='192.0.2.3')):
            with self.subTest(body=body), self.assertRaises(ValueError):
                verify(HEADER + body, STATS, SOURCE, EXPECTED)

    def test_drops_or_unavailable_statistics(self):
        for stats in (b'', b'10 packets dropped by kernel\n', b'1 packet dropped by kernel\n'):
            with self.subTest(stats=stats), self.assertRaises(ValueError):
                verify(HEADER + record(), stats, SOURCE, EXPECTED)

    def test_no_positive_control(self):
        with self.assertRaises(ValueError):
            verify(HEADER, STATS, SOURCE, [])

"""Narrow Netfilter transport. No API to submit caller-supplied messages."""
import dataclasses
import errno
import ipaddress
import os
import secrets
import socket
import struct
import time

# linux/netlink.h, linux/netfilter/{nfnetlink,nf_tables}.h
NF = 12
INET = 1
NFT = 10 << 8
NEW_TABLE, GET_TABLE = 0, 1
NEW_ELEM, GET_ELEM, DEL_ELEM = 12, 13, 14
OWNER, PERSIST = 2, 4
REQUEST, ACK, EXCL, CREATE = 1, 4, 0x200, 0x400
NAME = 'lock_guard'
HEADER = struct.Struct('=IHHII')
ATTR = struct.Struct('=HH')
NESTED = 0x8000
MAX_REPLY = 65536


def need(condition, why):
    if not condition:
        raise ValueError(why)


def align(n):
    return (n + 3) & ~3


def attr(number, data):
    size = 4 + len(data)
    return ATTR.pack(size, number) + data + bytes(align(size) - size)


def attrs(data, pad=None):
    fields = {}
    while data:
        need(len(data) >= 4, 'short attribute')
        size, kind = ATTR.unpack_from(data)
        kind &= 0x3fff
        need(4 <= size <= len(data), 'invalid attribute length')
        if kind == pad:
            need(size == 4, 'nonempty padding')
        else:
            need(kind not in fields, 'duplicate attribute')
            fields[kind] = data[4:size]
        data = data[align(size):]
    return fields


def number(data, size):
    need(data is not None and len(data) == size, 'invalid integer attribute')
    return int.from_bytes(data, 'big')


def string(name):
    return name.encode('ascii') + b'\0'


def packet(kind, seq, data=b'', flags=REQUEST):
    control = kind in (16, 17)
    prefix = struct.pack('!BBH', 0 if control else INET, 0, 10 if control else 0)
    return HEADER.pack(20 + len(data), kind, flags, seq, 0) + prefix + data


def frames(data):
    while data:
        need(len(data) >= HEADER.size, 'short netlink header')
        size, kind, flags, seq, pid = HEADER.unpack_from(data)
        need(HEADER.size <= size <= len(data), 'bad netlink frame size')
        yield kind, flags, seq, pid, data[HEADER.size:size]
        data = data[align(size):]


@dataclasses.dataclass(frozen=True)
class Table:
    handle: int
    flags: int
    owner: int


def table_info(data):
    a = attrs(data)
    need(a.get(1) == string(NAME), 'wrong table')
    return Table(number(a.get(4), 8), number(a.get(2), 4), number(a.get(7, bytes(4)), 4))


def lease_key(cgroup, ip, port):
    # nft_socket copies a native u64. Concatenated fields occupy whole 32-bit registers.
    need(type(cgroup) is int and 0 < cgroup < 2**64, 'bad cgroup ID')
    need(type(port) is int and 1 <= port <= 65535, 'bad port')
    return struct.pack('=Q', cgroup) + ipaddress.IPv4Address(ip).packed + struct.pack('!Hxx', port)


def element(proto, key, ms=None):
    need(proto in ('tcp', 'udp') and len(key) == 16, 'bad element')
    body = attr(1 | NESTED, attr(1, key))
    if ms is not None:
        need(type(ms) is int and 0 < ms <= 7200000, 'invalid timeout')
        body += attr(4, struct.pack('!Q', ms))
    return (attr(1, string(NAME)) + attr(2, string(proto + '4')) +
            attr(3 | NESTED, attr(1 | NESTED, body)))


def expiration(data, proto, key):
    a = attrs(data)
    need(a.get(1) == string(NAME) and a.get(2) == string(proto + '4'), 'wrong set')
    entries = attrs(a.get(3, b''))
    need(set(entries) == {1}, 'expected one element')
    item = attrs(entries[1], pad=8)
    need(attrs(item.get(1, b'')).get(1) == key, 'wrong element')
    return number(item.get(5), 8)


class Netfilter:
    """One outstanding request. The owner has exactly one serialized worker."""
    def __init__(self, sock):
        self.sock = sock
        need(sock.family == socket.AF_NETLINK and
             sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) == NF,
             'expected NETLINK_NETFILTER')
        self.port, groups = sock.getsockname()
        need(self.port > 0 and groups == 0, 'unsafe Netlink binding')
        self.cookie = sock.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_COOKIE', 57), 8).hex()

    def drain(self):
        # A prior process may have exited with an ACK outstanding. Never act on it.
        for _ in range(128):
            try:
                self.sock.recv(MAX_REPLY, socket.MSG_DONTWAIT)
            except BlockingIOError:
                return
        raise ValueError('unexpected traffic on owner socket')

    def exchange(self, op, payload, expected=None, flags=0):
        seq = secrets.randbelow(0xfffffff0) + 2
        request = packet(NFT | op, seq, payload, REQUEST | flags | (ACK if expected is None else 0))
        if expected is None:
            request = packet(16, seq - 1) + request + packet(17, seq + 1)
        until = time.monotonic() + 3
        old = self.sock.gettimeout()
        try:
            self.sock.settimeout(3)
            need(self.sock.sendto(request, (0, 0)) == len(request), 'short Netlink send')
            for _ in range(64):
                left = until - time.monotonic()
                need(left > 0, 'Netlink timeout, do not retry blindly')
                self.sock.settimeout(left)
                buf, _, truncated, peer = self.sock.recvmsg(MAX_REPLY)
                need(peer == (0, 0) and not truncated & socket.MSG_TRUNC, 'invalid kernel reply')
                for kind, _, index, pid, data in frames(buf):
                    if index not in (seq - 1, seq, seq + 1):
                        continue
                    need(pid in (0, self.port), 'wrong destination port ID')
                    if kind == 2:  # NLMSG_ERROR, including success ACK
                        need(len(data) >= 20, 'bad ACK')
                        err = struct.unpack_from('=i', data)[0]
                        if err:
                            raise OSError(-err, os.strerror(-err))
                        need(expected is None and index == seq and
                             HEADER.unpack_from(data, 4)[1:4:2] == (NFT | op, seq),
                             'unexpected ACK')
                        return
                    need(expected is not None and kind == NFT | expected and index == seq
                         and len(data) >= 4 and data[:2] == bytes([INET, 0]), 'unexpected response')
                    return data[4:]
            raise ValueError('too many unrelated Netlink replies')
        finally:
            self.sock.settimeout(old)

    def info(self):
        try:
            return table_info(self.exchange(GET_TABLE, attr(1, string(NAME)), NEW_TABLE))
        except OSError as e:
            if e.errno == errno.ENOENT:
                return None
            raise

    def adopt(self, handle):
        need(self.info() == Table(handle, PERSIST, 0), 'expected persistent orphan at trusted startup')
        self.exchange(NEW_TABLE, attr(1, string(NAME)) + attr(2, struct.pack('!I', OWNER | PERSIST)))
        need(self.info() == Table(handle, OWNER | PERSIST, self.port), 'owner readback failed')

    def remaining(self, proto, key):
        response = self.exchange(GET_ELEM, element(proto, key), NEW_ELEM)
        return expiration(response, proto, key)

    def grant(self, proto, key, ms):
        self.exchange(NEW_ELEM, element(proto, key, ms), flags=CREATE | EXCL)
        remaining = self.remaining(proto, key)
        need(0 < remaining <= ms + 20, 'unexpected kernel expiry')
        return remaining

    def revoke(self, proto, key):
        try:
            self.exchange(DEL_ELEM, element(proto, key))
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise
        try:
            self.remaining(proto, key)
        except OSError as e:
            if e.errno == errno.ENOENT:
                return
            raise
        raise ValueError('lease still present')

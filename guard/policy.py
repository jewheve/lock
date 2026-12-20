"""Offline authorization and scope checks for lock-guard."""
import base64
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile
import time

from nf import need, NAME

HERE = Path(__file__).resolve().parent
ENV = {'HOME': '/', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
SSH = '/usr/bin/ssh-keygen'
POLICY = 'lock-policy-v1'
JOB = 'lock-job-v2'
MAX = 256 * 1024
ZERO = '0' * 64
NFT = '/usr/sbin/nft'
ENGINE = HERE / 'engine.nft'
# Hook -> base policy. Only the fixed engine may define these chains.
HOST_HOOKS = {'input': 'accept', 'output': 'drop'}
HOST_CHAINS = {'guard_' + hook for hook in HOST_HOOKS}


def pack(x):
    return json.dumps(x, ensure_ascii=True, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('ascii')


def parse(data):
    def unique(pairs):
        obj = dict(pairs)
        need(len(pairs) == len(obj), 'duplicate JSON field')
        return obj

    def finite(raw):
        value = float(raw)
        need(math.isfinite(value), 'invalid JSON number')
        return value

    try:
        return json.loads(data, object_pairs_hook=unique, parse_float=finite, parse_constant=finite)
    except RecursionError as err:
        raise ValueError('excessive JSON nesting') from err


def sha(data):
    return hashlib.sha256(data).hexdigest()


def token(value, length):
    return isinstance(value, str) and bool(re.fullmatch('[0-9a-f]{%d}' % length, value))


def fields(doc, names):
    need(isinstance(doc, dict) and set(doc) == set(names.split()), 'unexpected fields')


def b64(data):
    return base64.b64encode(data).decode('ascii')


def decode(text, limit=32768):
    need(isinstance(text, str) and 0 < len(text) <= limit, 'invalid frame size')
    return base64.b64decode(text, validate=True)


def keyline(raw):
    need(isinstance(raw, str), 'expected public key text')
    words = raw.strip().split()
    need(len(raw.strip().splitlines()) == 1 and len(words) >= 2 and words[0] == 'ssh-ed25519',
         'expected a single plain Ed25519 public key')
    blob = decode(words[1], 256)
    need(len(blob) == 51 and blob.startswith(b'\0\0\0\x0bssh-ed25519\0\0\0\x20'),
         'invalid Ed25519 public key')
    return 'ssh-ed25519 ' + b64(blob)


def sign(message, private, domain):
    need(domain in (POLICY, JOB), 'invalid signing domain')
    # A local, trusted signer can prompt via /dev/tty. Never forward an agent.
    result = sp.run([SSH, '-q', '-Y', 'sign', '-n', domain, '-f', str(private.resolve())],
                    input=pack(message), stdout=sp.PIPE, env=ENV, timeout=120, check=True)
    return {'message': message, 'signature': b64(result.stdout)}


def verify(envelope, public, domain, directory):
    fields(envelope, 'message signature')
    need(domain in (POLICY, JOB) and isinstance(envelope['message'], dict)
         and envelope['message'].get('domain') == domain,
         'wrong signing role')
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        allow = Path(temp) / 'allowed'
        sig = Path(temp) / 'signature'
        allow.write_text('owner namespaces="' + domain + '" ' + keyline(public) + '\n')
        sig.write_bytes(decode(envelope['signature'], 4096))
        result = sp.run([SSH, '-q', '-Y', 'verify', '-I', 'owner', '-f', str(allow),
                         '-n', domain, '-s', str(sig)], input=pack(envelope['message']),
                        stdout=sp.PIPE, stderr=sp.PIPE, env=ENV, timeout=10)
        need(result.returncode == 0, 'signature rejected')
    return envelope['message']


def native(text):
    need(isinstance(text, str) and 0 < len(text) <= 65536 and text.isascii()
         and all(c in '\n\t' or ' ' <= c <= '~' for c in text), 'use printable ASCII rules')
    need('\\' not in text, 'no escapes or continuations')
    # Check only the outer boundary. nft itself parses every rule. Disallow
    # multi-line strings, includes and multiple top-level statements.
    clean = []
    for line in text.splitlines():
        line = re.sub(r'"[^"]*"|#.*', lambda m: ' STRING ' if m[0][0] == '"' else '', line)
        need('"' not in line and "'" not in line, 'unsupported quoting')
        clean.append(line)
    clean = '\n'.join(clean).strip()
    need(not re.search(r'\b(include|import|export|monitor|describe|flush|flags\s+(owner|persist|dormant))\b', clean, re.I),
         'use one self-contained nft file without includes, escapes or administrative commands')
    need(clean.startswith('table inet lock_guard {') and clean.endswith('}'),
         'expected one table inet lock_guard block')
    depth = 0
    for char in clean[clean.index('{'):-1]:
        depth += (char == '{') - (char == '}')
        need(depth > 0, 'extra top-level command')
    need(depth == 1, 'unbalanced table')
    return text


def check_record(m):
    """Validate the signed fields independently of the installed engine."""
    fields(m, 'domain host revision previous action rules engine grant_key')
    need(m['domain'] == POLICY and token(m['host'], 32), 'wrong policy identity')
    need(type(m['revision']) is int and 1 <= m['revision'] < 2**63 and
         token(m['previous'], 64) and (m['revision'] == 1) == (m['previous'] == ZERO),
         'invalid policy revision')
    need(token(m['engine'], 64), 'invalid engine digest')
    need(keyline(m['grant_key']) == m['grant_key'], 'invalid grant key')
    need(m['action'] in ('apply', 'disable'), 'invalid policy operation')
    if m['action'] == 'disable':
        need(m['revision'] > 1 and m['rules'] == '', 'invalid disable order')
    else:
        native(m['rules'])
    return m


def require_engine(m):
    need(m['engine'] == sha(ENGINE.read_bytes()), 'different engine.nft on signer and verifier')


def check_policy(m):
    check_record(m)
    require_engine(m)
    return m


def successor(previous, candidate, host, owner):
    check_policy(candidate)
    need(candidate['host'] == host, 'different host')
    need(candidate['grant_key'] != keyline(owner), 'separate grant and policy keys are required')
    revision, digest = (0, ZERO) if previous is None else (previous['revision'], sha(pack(previous)))
    need(candidate['revision'] == revision + 1 and candidate['previous'] == digest,
         'stale or nonconsecutive policy')


def check_job(m, now=None):
    fields(m, 'domain host boot policy tag cgroup uid gid cwd path argv executable ip port proto seconds issued')
    need(m['domain'] == JOB and token(m['host'], 32) and token(m['boot'], 32)
         and token(m['policy'], 64) and token(m['executable'], 64), 'bad job identity')
    need(isinstance(m['tag'], str) and re.fullmatch(r'lg[0-9a-f]{32}', m['tag']), 'invalid unit')
    for k, maximum in [('cgroup', 2**64-1), ('uid', 2**32-2), ('gid', 2**32-2),
                       ('port', 65535), ('seconds', 7200)]:
        need(type(m[k]) is int and 1 <= m[k] <= maximum, 'invalid ' + k)
    need(m['seconds'] >= 10 and m['proto'] in ('tcp', 'udp'), 'invalid grant scope')
    addr = ipaddress.IPv4Address(m['ip'])
    need(str(addr) == m['ip'] and not any((addr.is_loopback, addr.is_multicast,
         addr.is_reserved, addr.is_link_local, addr.is_unspecified)) and addr.packed[0] != 0,
         'use a numeric unicast IPv4 destination')
    for name in ('cwd', 'path'):
        value = m[name]
        need(isinstance(value, str) and value.startswith('/') and '\0' not in value
             and '..' not in value.split('/'), 'invalid job ' + name)
    args = m['argv']
    need(isinstance(args, list) and 1 <= len(args) <= 128 and
         all(isinstance(arg, str) and '\0' not in arg for arg in args) and
         args[0].startswith('/') and len(pack(m)) <= 3000, 'arguments exceed terminal frame')
    now = int(time.time()) if now is None else now
    need(type(m['issued']) is int and 0 <= now - m['issued'] < 150, 'expired or future request')
    return m


def nft(args, data=None):
    r = sp.run([NFT, *args], input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=12,
               cwd='/', env=ENV)
    need(r.returncode == 0, 'nft failed ' + repr(r.stderr[:700]))
    return r.stdout


def ipv6_drop(expr):
    # nft may render NFPROTO_IPV6 by name or by number.
    for family in ('ipv6', 10):
        match = {'op': '==', 'left': {'meta': {'key': 'nfproto'}}, 'right': family}
        if expr == [{'match': match}, {'drop': None}]:
            return True
    return False


def normalize(doc, live=False, empty=False):
    """Reject out-of-scope objects and canonicalize static readback."""
    fields(doc, 'nftables')
    rows = []
    chains, hooks, sets = set(), set(), set()
    pending = HOST_CHAINS.copy()
    for row in doc['nftables']:
        need(isinstance(row, dict) and len(row) == 1, 'bad nft object')
        kind, src = next(iter(row.items()))
        if kind == 'metainfo':
            continue
        need(kind in ('table', 'chain', 'set', 'rule') and src.get('family') == 'inet',
             'only inet table, chain, static set and rule objects are accepted')
        obj = dict(src)
        obj.pop('handle', None)
        if kind == 'table':
            need(not rows and obj['name'] == NAME, 'only table inet lock_guard is allowed')
            fl = set(obj.pop('flags', []))
            need(not fl or (live and fl <= {'persist', 'owner'}), 'unsupported table flags')
            obj.pop('owner', None)
            need(set(obj) == {'name', 'family'}, 'unsupported table attributes')
        else:
            need(rows and obj['table'] == NAME, 'outside guard table')
            if kind == 'chain':
                name = obj['name']
                need(name not in chains, 'duplicate chain')
                chains.add(name)
                if 'hook' in obj:
                    hook = obj['hook']
                    need((hook in HOST_HOOKS or hook == 'forward') and hook not in hooks and
                         obj['type'] == 'filter', 'unexpected or duplicate filter hook')
                    hooks.add(hook)
                    if hook in HOST_HOOKS:
                        need(name == 'guard_' + hook and obj['prio'] == 250
                             and obj['policy'] == HOST_HOOKS[hook], 'guard ' + hook + ' was changed')
                    else:
                        need(name == 'forward', 'name the owner forwarding chain forward')
                else:
                    need(name == 'outbound', 'only the outbound regular chain is supported')
            elif kind == 'set':
                name = obj['name']
                if name in ('tcp4', 'udp4'):
                    sets.add(name)
                    need(obj['type'] == ['cgroupsv2', 'ipv4_addr', 'inet_service'] and
                         set(obj.get('flags', [])) == {'timeout'}, 'wrong grant set')
                    need((live and not empty) or not obj.get('elem'), 'initial grants prohibited')
                    obj.pop('elem', None)
                else:
                    need(not set(obj.get('flags', [])) - {'constant', 'interval'},
                         'owner sets must be static')
            else:
                chain = obj['chain']
                if chain in pending:
                    need(ipv6_drop(obj['expr']), 'missing initial IPv6 drop in ' + chain)
                    pending.remove(chain)
                elif chain != 'guard_output':
                    need(chain in ('outbound', 'forward'), 'unexpected rule in ' + chain)
                    rendered = pack(obj['expr'])
                    need(not any(t in rendered for t in (b'@tcp4', b'@udp4', b'"jump"', b'"goto"',
                             b'"vmap"', b'"mangle"', b'"queue"', b'"notrack"', b'"flow"')),
                         'unsupported control transfer or grant reference')
        rows.append({kind: obj})
    need('outbound' in chains and HOST_CHAINS <= chains and not pending and sets == {'tcp4', 'udp4'},
         'incomplete guard policy')
    # Preserve rule order within each chain, regardless of object dump ordering.
    def order(row):
        k, body = next(iter(row.items()))
        return (('table', 'set', 'chain', 'rule').index(k), body.get('name', body.get('chain', '')))
    return sorted(rows, key=order)


def compile_native(source, parent_ns):
    # The caller has unshared the network namespace before the first nft call.
    need(os.stat('/proc/self/ns/net').st_ino != parent_ns,
         'refusing to compile in the host network namespace')
    need(not any('metainfo' not in row for row in
         parse(nft(['-j', 'list', 'ruleset']))['nftables']), 'compiler namespace not empty')
    nft(['-f', '-'], native(source).encode('ascii'))
    original = parse(nft(['-j', '-n', '-s', 'list', 'ruleset']))['nftables']
    for row in original:
        if 'chain' in row:
            need(row['chain']['name'] not in HOST_CHAINS and
                 row['chain'].get('hook') in (None, 'forward'), 'reserved chain or forbidden hook')
        if 'set' in row:
            need(row['set']['name'] not in ('tcp4', 'udp4'), 'reserved grant set')
    nft(['-f', '-'], ENGINE.read_bytes())
    return normalize(parse(nft(['-j', '-n', '-s', 'list', 'ruleset'])))


def installation(source):
    # Use the same native input on both passes. JSON remains read-only, since
    # nft releases vary in how they represent socket levels and table flags.
    lines = native(source).splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith('table inet lock_guard {'):
            lines[i] = line.replace('table inet lock_guard {',
                                    'create table inet lock_guard {\n flags owner,persist;\n', 1)
            return ('\n'.join(lines) + '\n').encode('ascii') + ENGINE.read_bytes()
    raise ValueError('expected a literal table header')

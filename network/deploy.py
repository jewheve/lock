"""Install reviewed files offline. Never activate, stop or flush a firewall."""
import glob
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LIB = Path('usr/local/lib/jail')
CLIENT = Path('usr/local/bin/jail')
UNITS = Path('etc/systemd/system')
RECEIPT = LIB / 'installed.json'
SERVICES = ('jail-network.socket', 'jail-network.service', 'jail-network-boot.service')
MODULES = ('helper', 'nf.py', 'runtime.py', 'policy.py', 'engine.nft', 'deploy.py')
FILES = [CLIENT, *(LIB / name for name in MODULES), *(UNITS / name for name in SERVICES)]
PRIVATE = (Path('etc/jail'), Path('var/lib/jail'))
# The previous release owns a different table and signature namespace.
# Never install over its launcher or silently abandon its revision ledger.
LEGACY = ('usr/local/lib/lock-*/installed.json', 'etc/lock-*/identity.json',
          'etc/lock-*/enrolling.json', 'etc/lock-*/next.json', 'var/lib/lock-*/head.json',
          'run/lock-*/state.json', 'run/lock-*/request',
          'etc/systemd/system/lock-*-boot.service', 'etc/systemd/system/*.d/60-lock-*.conf',
          'etc/systemd/system/*.wants/lock-*-boot.service')
ENV = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C', 'HOME': '/'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect(root):
    # Walk only fixed paths. Reject links, including dangling links, before writes.
    files = [*FILES, RECEIPT]
    directories = set(PRIVATE)
    for rel in [*files, *PRIVATE]:
        directories.update(rel.parents)
    for folder in sorted(directories, key=lambda d: len(d.parts)):
        path = root / folder
        if os.path.lexists(path):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                    and not info.st_mode & 0o022, f'unsafe installation directory {path}')
    for rel in files:
        path = root / rel
        if os.path.lexists(path):
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                    and not info.st_mode & 0o022, f'Refusing to replace {path}')
    if not (root / RECEIPT).exists():
        return {}
    record = json.loads((root / RECEIPT).read_bytes())
    require(isinstance(record, dict) and set(record) == set(map(str, FILES)), 'invalid installer receipt')
    for rel in FILES:
        require(digest((root / rel).read_bytes()) == record[str(rel)], f'modified file {rel}')
    return record


def publish(path, data, mode):
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            os.fchmod(fd, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def install(root, record):
    # glob includes dangling links left by interrupted removal.
    for pattern in ('run/allow-network', *LEGACY):
        marker = next(glob.iglob(pattern, root_dir=root), None)
        require(marker is None, f'Retire the previous firewall installation first (found {marker})')
    if HERE == Path('/') / LIB:
        require(record and root == Path('/'), 'run ./jail install from the reviewed checkout')
        print('Network components already installed. Run jail check to verify active protection.')
        return
    sources = {CLIENT: HERE.parent / 'jail',
               **{LIB / name: HERE / name for name in MODULES},
               **{UNITS / name: HERE / 'systemd' / name for name in SERVICES}}
    payload = {rel: src.read_bytes() for rel, src in sources.items()}
    for rel, data in payload.items():
        path = root / rel
        if not record and path.exists():
            require(path.read_bytes() == data, f'Refusing to replace unmanaged file {path}')
    for rel in PRIVATE:
        (root / rel).mkdir(parents=True, exist_ok=True, mode=0o700)
        (root / rel).chmod(0o700)
    for rel, data in payload.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        publish(path, data, 0o755 if rel in (CLIENT, LIB / 'helper') else 0o644)
    record = {str(rel): digest(data) for rel, data in payload.items()}
    publish(root / RECEIPT, json.dumps(record, sort_keys=True).encode(), 0o644)
    print(f'Installed jail and network components under {root}. No activation or firewall changes.')


def verify_inactive():
    # Signed disablement is staged for a later boot. Check both the staged
    # revision and the actual host before removing any files.
    def query(*args):
        return subprocess.check_output(args, env=ENV, timeout=40, text=True)

    require(os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino,
            'use the host network namespace')
    if any(os.path.lexists(path) for path in ('/etc/jail/identity.json',
                                              '/etc/jail/next.json',
                                              '/var/lib/jail/head.json')):
        identity = json.loads(query(str(Path('/') / LIB / 'helper'), 'identity'))
        require(identity.get('action') in (None, 'disable'), 'sign and stage a disable revision first')
    for unit in SERVICES:
        state = query('/usr/bin/systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'UnitFileState')
        fields = dict(row.split('=', 1) for row in state.splitlines())
        require(fields['ActiveState'] == 'inactive' and fields['UnitFileState'] in ('static', 'disabled'),
                f'{unit} must be inactive and disabled before removal')
    tables = json.loads(query('/usr/sbin/nft', '-j', 'list', 'tables'))['nftables']
    require(isinstance(tables, list) and not any(
            row.get('table', {}).get('name') == 'jail' for row in tables),
            'firewall table still present')


def uninstall(root, record):
    require(record, 'no managed network installation found')
    require(not any(os.path.lexists(root / name) for name in
                    ('run/jail/state.json', 'run/jail/request', 'run/allow-network')),
            'network protection may still be active, follow the signed disable and reboot procedure')
    require(not list((root / UNITS).glob('*.d/60-jail-network.conf'))
            and not list((root / UNITS).glob('*.wants/jail-network*')),
            'remove the network manager dependency and disable the boot unit first')
    if root == Path('/'):
        verify_inactive()
    for rel in reversed(FILES):
        if rel != CLIENT:
            (root / rel).unlink()
    (root / RECEIPT).unlink()
    print('Removed network components. Kept jail, enrollment and policy history.')


def main(action, dest):
    root = Path(dest)
    require(root.is_absolute() and root == root.resolve(strict=True), 'use an absolute, real staging directory')
    if root.samefile('/'):
        require(root == Path('/'), 'use / for the host installation')
        require(os.getuid() == os.geteuid() == 0, 'requires a local administrator')
    os.umask(0o022)
    record = inspect(root)
    if action == 'install':
        install(root, record)
    elif action == 'uninstall':
        uninstall(root, record)
    else:
        raise ValueError('unknown deployment operation')


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit('jail: ' + ascii(str(exc)))

"""Small socket-activated writer for NatLatch-owned Proxmox Linux bridges."""
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import time

import networks

CONFIG = Path('/etc/network/interfaces')
BACKUPS = Path('/var/lib/natlatch-bridge')
SOCKET = '/run/natlatch-bridge.sock'


def stanza(name, cidr):
    cfg = {name: {'cidr': cidr}}
    networks.check(cfg)
    address = networks.interfaces(cfg)[name]
    return (f'auto {name}\niface {name} inet static\n'
            f'\taddress {address}\n\tbridge-ports none\n'
            f'\tbridge-stp off\n\tbridge-fd 0\n\talias NatLatch:{name}\n')


def render(text, op, name, cidr):
    block = stanza(name, cidr)
    if op not in ('add', 'remove'):
        raise ValueError('Ungültige Bridge-Aktion')
    # Never remove a stanza with extra options, changed addressing or ports.
    refs = [line for line in text.splitlines() if not line.lstrip().startswith('#')
            and re.search(r'(?<![\w.-])'+name+r'(?![\w.-])', line)]
    if not refs:
        if op == 'remove':
            return text
        pos = re.search(r'(?m)^source(?:-directory)?\s', text)
        index = pos.start() if pos else len(text)
        sep = '' if not index or text[:index].endswith('\n\n') else '\n\n'
        return text[:index] + sep + block + '\n' + text[index:]
    match = re.search(r'(?m)^'+re.escape(block)+r'(?=\n|\Z)', text)
    if not match or len(refs) != 3:
        raise ValueError(f'{name} wurde außerhalb von NatLatch konfiguriert. Bitte in Proxmox prüfen.')
    if op == 'add':
        return text
    return text[:match.start()] + text[match.end():].removeprefix('\n')


def update(op, name, cidr):
    if CONFIG.is_symlink() or not CONFIG.is_file():
        raise ValueError('Keine reguläre Proxmox-Netzwerkdatei')
    with CONFIG.with_name('.pve-interfaces.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Proxmox bearbeitet die Netzwerke. Bitte erneut versuchen.') from None
        original = CONFIG.read_bytes()
        new = render(original.decode(),op,name,cidr).encode()
        if new == original:
            return False
        pending = CONFIG.with_suffix('.new')
        if pending.exists():
            raise ValueError('Erst ausstehende Netzwerkänderungen in Proxmox prüfen.')
        info = CONFIG.stat()
        if info.st_uid != 0 or info.st_gid != 0:
            raise ValueError('Unerwarteter Eigentümer der Netzwerkdatei')
        BACKUPS.mkdir(mode=0o700,exist_ok=True)
        with (BACKUPS / f'interfaces-{time.time_ns()}').open('xb') as backup:
            backup.write(original)
            backup.flush()
            os.fsync(backup.fileno())
        with tempfile.NamedTemporaryFile(dir=CONFIG.parent,delete=False) as f:
            tmp = Path(f.name)
            f.write(new)
            os.fchmod(f.fileno(),info.st_mode & 0o777)
            f.flush()
            os.fsync(f.fileno())
        try:
            if pending.exists() or CONFIG.read_bytes() != original:
                raise ValueError('Netzwerkdatei zwischenzeitlich geändert')
            tmp.replace(CONFIG)
        finally:
            tmp.unlink(missing_ok=True)
        return True


def request(op, name, cidr):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(6)
        conn.connect(SOCKET)
        conn.sendall(json.dumps([op,name,cidr]).encode()+b'\n')
        with conn.makefile() as response:
            result = json.loads(response.readline(2048))
    if 'error' in result:
        raise ValueError(result['error'])
    return result['changed']


if __name__ == '__main__':
    try:
        args = json.loads(sys.stdin.readline(512))
        if not isinstance(args,list) or len(args)!=3 or not all(isinstance(s,str) for s in args):
            raise ValueError('Ungültige Bridge-Anfrage')
        print(json.dumps({'changed':update(*args)}))
    except (ValueError,OSError) as exc:
        print(json.dumps({'error':str(exc)}))

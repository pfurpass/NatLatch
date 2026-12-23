"""Conservative first-install import of simple IPv4 iptables-legacy DNAT."""
import os
import ipaddress
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
import app
import settings

interfaces = Path('/etc/network/interfaces')
legacy = '/usr/sbin/iptables-legacy'


def parse(tokens):
    # Reject everything we cannot reproduce, including inversion, extensions and ranges.
    if len(tokens) % 2:
        return
    opts = dict(zip(tokens[::2], tokens[1::2]))
    if len(opts)*2 != len(tokens) or set(opts)-{'-i','-p','-s','-d','-m','--dport','-j','--to-destination'}:
        return
    proto = opts.get('-p')
    if proto not in ('tcp','udp') or opts.get('-m',proto) != proto or opts.get('-j') != 'DNAT':
        return
    if opts.get('-i') != settings.uplink or opts.get('-s',str(settings.address.network)) != str(settings.address.network):
        return
    if opts.get('-d',app.wan) not in (app.wan,app.wan+'/32'):
        return
    target = opts.get('--to-destination','').split(':')
    if len(target)!=2 or not all(re.fullmatch('[1-9][0-9]{0,4}',v) for v in (target[1],opts.get('--dport',''))):
        return
    port = int(opts['--dport'])
    rule = dict(name=f'{proto.upper()} {port}',proto=proto.upper(),ext=port,
                ip=target[0],port=int(target[1]),active=True,lan='-s' in opts,
                any_destination='-d' not in opts)
    try:
        app.validate([rule])
    except ValueError:
        return
    return rule


def rewrite(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    shutil.copystat(path,f.name)
    os.chown(f.name,path.stat().st_uid,path.stat().st_gid)
    os.replace(f.name,path)


def run(backup):
    if app.db.exists() or not interfaces.is_file() or interfaces.is_symlink() or interfaces.with_suffix('.new').exists():
        return
    if Path('/etc/iptables/rules.v4').exists() and interfaces == Path('/etc/network/interfaces'):
        print('Weitere persistente iptables-Konfiguration. Regeln bleiben extern.')
        return
    original = interfaces.read_bytes()
    lines = original.decode().splitlines(keepends=True)
    persistent = []
    for i,line in enumerate(lines):
        if line.strip().startswith(('post-up ', 'post-down ', 'post-up\t','post-down\t')):
            tokens = shlex.split(line)
            for phase,op in [('post-up','-A'),('post-down','-D')]:
                if tokens[:6] == [phase,'iptables','-t','nat',op,'PREROUTING']:
                    persistent.append((i,phase,parse(tokens[6:])))
    listing = subprocess.check_output([legacy,'-t','nat','-S'],text=True)
    plan = []
    for line in listing.splitlines():
        if not line.startswith('-A PREROUTING '):
            continue
        args = shlex.split(line)[2:]
        rule = parse(args)
        if not rule:
            print('Zusätzliche PREROUTING-Logik erkannt. Übernahme übersprungen.')
            return
        matches = [(i,p) for i,p,r in persistent if r==rule]
        if len(matches)!=2 or {p for _,p in matches} != {'post-up','post-down'}:
            print('Keine eindeutige dauerhafte Zuordnung. Regeln bleiben extern.')
            return
        for i,_ in matches:
            lines[i] = '# NatLatch: '+lines[i]
        plan.append((args,rule))
    if not plan:
        return
    if any(r['origin'].startswith('nft') for r in app.inventory.external(app.nft)):
        print('Weitere nftables-DNAT-Regeln erkannt. Übernahme übersprungen.')
        return
    rules = [r for _,r in plan]
    try:
        app.validate(rules)
        for rule in rules:
            app.available(rule)
    except ValueError as exc:
        print(f'Übernahme übersprungen: {exc}')
        return
    shutil.copy2(interfaces,backup/'interfaces')
    (backup/'iptables-before.txt').write_text(listing)
    if interfaces.read_bytes()!=original or subprocess.check_output([legacy,'-t','nat','-S'],text=True)!=listing:
        raise RuntimeError('Netzkonfiguration wurde zwischenzeitlich geändert')
    def update(op,args):
        subprocess.run([legacy,'-w','3','-t','nat',op,'PREROUTING',*args],check=True)
    removed = []
    app.save([],rules)
    try:
        rewrite(interfaces,''.join(lines).encode())
        for args,_ in plan:
            update('-D',args)
            removed.append(args)
    except BaseException:
        rewrite(interfaces,original)
        for args in reversed(removed):
            update('-I',args)
        app.apply([])
        app.db.unlink()
        raise
    print(f'{len(plan)} DNAT-Regeln übernommen. Sicherung: {backup}')


if __name__ == '__main__':
    import sys
    if subprocess.check_output(['iptables','--version'],text=True).find('(legacy)') >= 0:
        run(Path(sys.argv[1]))

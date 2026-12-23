"""Non-secret, host-specific configuration, written once by the installer."""
import ipaddress as ip
import json
import re
import subprocess
from pathlib import Path

path = Path(__file__).with_name('config.json')


def inspect(*args):
    return json.loads(subprocess.check_output(['/usr/sbin/ip', '-j', '-4', *args], text=True))


def detect():
    default = next(r['dev'] for r in inspect('route', 'show', 'default') if 'dev' in r)
    bridges = {}
    for link in inspect('addr', 'show'):
        name = link['ifname']
        if not (Path('/sys/class/net') / name / 'bridge').exists():
            continue
        addresses = [a for a in link['addr_info'] if a['scope'] == 'global']
        if len(addresses) == 1:
            a = addresses[0]
            bridges[name] = f"{a['local']}/{a['prefixlen']}"
    if default not in bridges:
        raise ValueError('Keine eindeutige IPv4-Adresse auf der Standard-Bridge')
    return dict(uplink=default, address=bridges.pop(default), internal=bridges)


def validate(cfg):
    uplink = ip.IPv4Interface(cfg['address'])
    private = [ip.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
    if not any(uplink.network.subnet_of(n) for n in private):
        raise ValueError('Verwaltung benötigt ein privates IPv4-Netz')
    used = [uplink.network]
    for name in [cfg['uplink'], *cfg['internal']]:
        if not re.fullmatch('[a-zA-Z][a-zA-Z0-9_-]{0,14}', name):
            raise ValueError('Ungültiger Bridge-Name')
    for name, addr in cfg['internal'].items():
        net = ip.IPv4Interface(addr).network
        if name == cfg['uplink'] or any(net.overlaps(n) for n in used) or net.prefixlen > 29 or not any(net.subnet_of(p) for p in private):
            raise ValueError(f'Ungeeignetes internes Netz {name}')
        used.append(net)
    return cfg


if __name__ == '__main__':
    cfg = validate(json.loads(path.read_text()) if path.exists() else detect())
    print(json.dumps(cfg, indent=2))
    if not path.exists():
        with path.open('x') as out:
            json.dump(cfg, out, indent=2)
else:
    config = validate(json.loads(path.read_text()))
    uplink = config['uplink']
    address = ip.IPv4Interface(config['address'])
    internal = {k:ip.IPv4Interface(v) for k,v in config['internal'].items()}

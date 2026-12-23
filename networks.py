import json
import re
import subprocess
from ipaddress import IPv4Network, IPv4Address
from pathlib import Path

state = Path('/var/lib/natlatch/networks.json')
import settings
private = [IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]


def ip(*args):
    return subprocess.check_output(['/usr/sbin/ip', *args], text=True, timeout=4)


def subnet(cidr):
    net = IPv4Network(cidr)
    if not 16 <= net.prefixlen <= 29 or not any(net.subnet_of(p) for p in private):
        raise ValueError('Privates IPv4-Netz mit Präfix /16 bis /29 erforderlich')
    return net


def check(nets):
    used = [settings.address.network, *(v.network for v in settings.internal.values())]
    for name, cfg in nets.items():
        if name in settings.internal or name == settings.uplink or not re.fullmatch(r'vmbr(?:[2-9]|[1-9][0-9]{1,2})', name):
            raise ValueError('Bridge muss vmbr2 bis vmbr999 heißen')
        net = subnet(cfg['cidr'])
        if any(net.overlaps(other) for other in used):
            raise ValueError('Netz überschneidet sich mit einem vorhandenen Netz')
        used.append(net)


def read():
    nets = json.loads(state.read_text()) if state.exists() else {}
    check(nets)
    return nets


def target(addr):
    return any(v.network.network_address < addr < v.network.broadcast_address and addr != v.ip
               for v in interfaces(read()).values())


def interfaces(nets):
    from ipaddress import IPv4Interface
    return {**settings.internal, **{k: IPv4Interface(f"{subnet(v['cidr'])[1]}/{subnet(v['cidr']).prefixlen}")
                                  for k,v in nets.items()}}


def links():
    return {row['ifname']:row for row in json.loads(ip('-j','-d','link','show'))}


def owned(name):
    info = links().get(name)
    if info and (info.get('ifalias') != 'NatLatch:'+name or
                 info.get('linkinfo',{}).get('info_kind') != 'bridge'):
        raise ValueError('Bridge gehört nicht NatLatch')
    return info


def ensure(name, cfg):
    net = subnet(cfg['cidr'])
    address = f'{net[1]}/{net.prefixlen}'
    exists = owned(name)
    for route in json.loads(ip('-j','-4','route','show','table','all')):
        dst = route.get('dst','default')
        if dst != 'default' and route.get('dev') != name and net.overlaps(IPv4Network(dst,strict=False)):
            raise ValueError('Konflikt mit vorhandener Route ' + dst)
    if exists:
        current = json.loads(ip('-j','-4','addr','show','dev',name))
        if any(f"{a['local']}/{a['prefixlen']}" != address for l in current for a in l['addr_info']):
            raise ValueError('Unerwartete Bridge-Adresse')
    else:
        ip('link','add',name,'type','bridge')
    try:
        if not exists:
            ip('link','set',name,'alias','NatLatch:'+name)
        if not exists or exists['linkinfo'].get('info_data',{}).get('forward_delay') != 0:
            ip('link','set','dev',name,'type','bridge','forward_delay','0')
        ip('addr','replace',address,'dev',name)
        ip('link','set',name,'up')
    except Exception:
        if not exists:
            ip('link','del',name,'type','bridge')
        raise


def snat(nets):
    check(nets)
    return [f'add rule ip natlatch NATLATCH_SNAT iifname "{name}" oifname "{settings.uplink}" ip saddr {subnet(v["cidr"])} counter masquerade'
            for name,v in nets.items() if v['nat']]


def register(op, name, cfg):
    from bridge_config import request
    return request(op,name,cfg['cidr'])


def change(form, rules, apply):
    old = read()
    nets = {k:v.copy() for k,v in old.items()}
    name, action = form['bridge'], form['action']
    if action == 'net-create':
        if name in nets or name in links():
            raise ValueError('Name bereits vergeben')
        nets[name] = dict(cidr=str(subnet(form['cidr'])),nat=True)
        check(nets)
        for file in [Path('/etc/network/interfaces'),Path('/etc/network/interfaces.new'),
                     *Path('/etc/network/interfaces.d').glob('*'),Path('/etc/pve/sdn/vnets.cfg')]:
            if file.is_file() and re.search(r'\b'+name+r'\b',file.read_text()):
                raise ValueError('Name bereits konfiguriert')
    elif name not in nets:
        raise ValueError('Netz unbekannt')
    elif action == 'net-toggle':
        nets[name]['nat'] = not nets[name]['nat']
    elif action == 'net-delete':
        net = subnet(nets[name]['cidr'])
        if any(IPv4Address(r['ip']) in net for r in rules):
            raise ValueError('Zuerst die zugehörigen Weiterleitungen entfernen')
        if owned(name) and json.loads(ip('-j','link','show','master',name)):
            raise ValueError('Bridge ist noch verbunden')
        for file in Path('/etc/pve/nodes').glob('*/*/*.conf'):
            if re.search(r'bridge='+name+r'\b',file.read_text()):
                raise ValueError('Bridge wird von einem Gast verwendet')
        del nets[name]
    else:
        raise ValueError('Unbekannte Aktion')
    tmp = state.with_suffix('.tmp')
    tmp.write_text(json.dumps(nets))
    created = False
    registered = False
    removed = False
    try:
        if name in nets:
            ensure(name,nets[name])
            created = name not in old
        if created:
            registered = register('add', name, nets[name])
        if name not in nets:
            removed = register('remove', name, old[name])
        apply(rules,nets)
        if name not in nets and owned(name):
            ip('link','del',name,'type','bridge')
        tmp.replace(state)
    except Exception:
        if registered:
            register('remove', name, nets[name])
        if removed:
            register('add', name, old[name])
        if created and owned(name):
            ip('link','del',name,'type','bridge')
        if name in old and not owned(name):
            ensure(name,old[name])
        apply(rules,old)
        raise

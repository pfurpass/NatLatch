"""Directed IPv4 access policies for Linux bridges and an optional NAT gateway."""
import ipaddress
import json
import re
from pathlib import Path

import settings

VPN = '@vpn'
BRIDGE = 'bridge natlatch_access'
OWNER = 'NatLatch bridge access v1'


def gateway(interfaces):
    cfg = getattr(settings, 'config', {}).get('vpn_gateway')
    if cfg is None:
        return None
    addr = ipaddress.IPv4Address(cfg['ip'])
    name = cfg['bridge']
    ct = cfg['ct']
    if (name not in interfaces or not interfaces[name].network.network_address < addr < interfaces[name].network.broadcast_address
            or addr == interfaces[name].ip or type(ct) is not int or not 100 <= ct <= 999999999
            or not re.fullmatch(r'(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}',cfg['mac'],re.ASCII)):
        raise ValueError('Ungültiges VPN-Gateway in config.json')
    return dict(bridge=name, ip=str(addr), mac=cfg['mac'].lower(), ct=ct)


def validate(blocked, interfaces):
    for src,dst in blocked:
        if dst not in interfaces or src == dst or (src not in interfaces and src != VPN):
            raise ValueError('Ungültiges Netzpaar')
        if src == VPN and not gateway(interfaces):
            raise ValueError('VPN-Gateway fehlt')


def read(path, interfaces):
    blocked = json.loads(path.read_text()) if path.exists() else []
    validate(blocked, interfaces)
    return blocked


def view(blocked, interfaces):
    gw = gateway(interfaces)
    if not gw:
        return None
    return dict(home=gw["bridge"], detail=f"LXC {gw['ct']} · {gw['ip']}",
                description=f"Die Schalter gelten für den gesamten LXC {gw['ct']} einschließlich aller VPN-Geräte. "
                            "Für diesen Absender haben sie Vorrang vor den Netzregeln unten.",
                allowed=[k for k in interfaces if [VPN,k] not in blocked])


def batch(blocked, interfaces, nft):
    validate(blocked, interfaces)
    gw = gateway(interfaces)
    tables = json.loads(nft('-j','list','tables'))['nftables']
    lines = []
    for family in ('bridge','ip'):
        exists = any(x.get('table',{}).get('family')==family and
                     x['table']['name']=='natlatch_access' for x in tables)
        if exists:
            current = nft('list','table',family,'natlatch_access')
            if f'comment "{OWNER}"' not in current:
                raise ValueError(f'Fremde Tabelle {family} natlatch_access')
            lines.append(f'delete table {family} natlatch_access')
    if not blocked:
        return lines
    routed = 'ip natlatch_access'
    lines += [f'create table {routed} {{ comment "{OWNER}"; }}',
              f'add chain {routed} INGRESS {{ type filter hook prerouting priority -90; policy accept; }}']
    prefix = f'add rule {routed} INGRESS '
    # Keep conntrack in the IP stack. Bridge-level tracking can confirm a
    # forwarded packet before it reaches the host's DNAT hook.
    lines.append(prefix+'ct direction reply return')
    if gw:
        ct = gw['ct']
        home = gw['bridge']
        ports = f'{{ "fwpr{ct}p0", "veth{ct}i0" }}'
        identity = f'iifname "{home}" ether saddr {gw["mac"]} ip saddr {gw["ip"]} '
        lines += [f'create table {BRIDGE} {{ comment "{OWNER}"; }}',
                  f'add chain {BRIDGE} GUARD {{ type filter hook prerouting priority -300; policy accept; }}',
                  f'add rule {BRIDGE} GUARD ibrname "{home}" iifname != {ports} ip saddr {gw["ip"]} counter drop']
        if [VPN,home] in blocked:
            # Same-segment guest traffic bypasses IP routing. A stateless
            # egress block here also covers replies to other guests on home.
            lines += [f'add chain {BRIDGE} LOCAL {{ type filter hook forward priority 0; policy accept; }}',
                      f'add rule {BRIDGE} LOCAL ibrname "{home}" iifname {ports} '
                      f'ip daddr {interfaces[home].network} counter drop']
        for dst,iface in interfaces.items():
            if [VPN,dst] in blocked:
                lines.append(prefix+identity+f'ip daddr {iface.network} counter drop')
            elif [home,dst] in blocked:
                lines.append(prefix+identity+f'ip daddr {iface.network} counter return')
    for src,dst in blocked:
        if src != VPN:
            lines.append(prefix+f'iifname "{src}" ip daddr {interfaces[dst].network} counter drop')
    return lines


def install(blocked, interfaces, nft):
    lines = batch(blocked,interfaces,nft)
    if lines:
        nft('-f','-',batch='\n'.join(lines)+'\n')


def toggle(path, old, interfaces, src, dst, nft):
    pair = [src,dst]
    changed = old.copy()
    if pair in changed:
        changed.remove(pair)
    else:
        changed.append(pair)
    validate(changed,interfaces)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(changed))
    install(changed,interfaces,nft)
    try:
        tmp.replace(path)
    except OSError:
        install(old,interfaces,nft)
        raise

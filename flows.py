"""IPv4 DNAT tracking for managed forwards. Never flush the host's state table."""
import ipaddress
import re
import subprocess
import time

import settings


def sources(text):
    parts = [s.strip() for s in text.split(',')]
    if len(parts) > 32:
        raise ValueError('Höchstens 32 Quelladressen oder Netze')
    try:
        nets = [ipaddress.IPv4Network(s) for s in parts]
    except ValueError:
        raise ValueError('IPv4-Adressen oder gültige Netzadressen mit Präfix durch Komma trennen') from None
    if any(n.prefixlen == 0 for n in nets):
        raise ValueError('Für 0.0.0.0/0 bitte „Alle Quell-IPs“ wählen')
    return [str(n) for n in dict.fromkeys(nets)]


def allowed(rule):
    if rule['lan']:
        return [settings.address.network]
    return [ipaddress.IPv4Network(s) for s in rule.get('sources', [])]


def snapshot():
    output = subprocess.run(['/usr/sbin/conntrack','-L','-f','ipv4','-g','-o','extended'],
                            capture_output=True,text=True,timeout=3,check=True).stdout
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[2] not in ('tcp','udp'):
            continue
        if any(z != '0' for z in re.findall(r'zone=(\d+)',line)):
            continue
        tuples = re.findall(r'src=([\d.]+) dst=([\d.]+) sport=(\d+) dport=(\d+)',line)
        if len(tuples) != 2:
            raise ValueError('Unbekanntes Conntrack-Format')
        src, dst, _, ext = tuples[0]
        target, _, port, _ = tuples[1]
        yield (fields[2],int(ext),target,int(port)),src,dst,fields[2]=='udp' or fields[5]=='ESTABLISHED'


def mappings(rows):
    return {(p.lower(),r['ext'],r['ip'],r['port']):(i,r,allowed(r))
            for i,r in enumerate(rows) for p in r['proto'].split('+')}


def matches(entry,src,dst):
    if entry is None:
        return False
    _,rule,nets = entry
    return ((rule.get('any_destination') or dst == str(settings.address.ip))
            and (not nets or any(ipaddress.IPv4Address(src) in n for n in nets)))


def counts(rows):
    result = [0]*len(rows)
    index = mappings(rows)
    for key,src,dst,live in snapshot():
        if live and matches(index.get(key),src,dst):
            result[index[key][0]] += 1
    return result


def revoke(old, new):
    """Run after committing nftables. Keep sessions still permitted by the new rule."""
    before = mappings(old)
    after = mappings([r for r in new if r['active']])

    def obsolete():
        for key,src,dst,_ in snapshot():
            if matches(before.get(key),src,dst) and not matches(after.get(key),src,dst):
                yield key,src,dst

    deadline = time.monotonic()+8
    for (proto,ext,target,port),src,dst in set(obsolete()):
        if time.monotonic() > deadline:
            raise TimeoutError('Conntrack timeout')
        # The full mapping plus original source and zone isolates the affected clients.
        args = ['/usr/sbin/conntrack','-D','-f','ipv4','-g','-w','0','-p',proto,
                '-s',src,'-d',dst,'--dport',str(ext),'-r',target,'--reply-port-src',str(port)]
        result = subprocess.run(args,capture_output=True,timeout=2)
        if result.returncode not in (0,1):
            result.check_returncode()
    # conntrack also reports 1 if a session expired concurrently.
    if next(obsolete(),None) is not None:
        raise OSError('Verbindungen verblieben')

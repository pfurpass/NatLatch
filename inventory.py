import json
import shlex
import subprocess


def external(nft):
    rows = []
    data = subprocess.check_output(['/usr/sbin/iptables-legacy-save','-t','nat'],timeout=4,text=True)
    for line in data.splitlines():
        if not line.startswith('-A '):
            continue
        parts = shlex.split(line)
        def opt(key,default=''):
            return parts[parts.index(key)+1] if key in parts else default
        if opt('-j') != 'DNAT':
            continue
        dest,_,port = opt('--to-destination').partition(':')
        rows.append(dict(origin='iptables · '+parts[1],proto=opt('-p').upper(),
                         ext=opt('--dport',opt('--dports','*')),ip=dest,port=port or 'gleich',
                         src=opt('-s','Alle'),raw=line))
    for obj in json.loads(nft('-j','list','ruleset'))['nftables']:
        r = obj.get('rule',{})
        if r.get('family')=='ip' and r.get('table')=='natlatch':
            continue
        fields = {}
        for expr in r.get('expr',[]):
            match = expr.get('match',{})
            left = match.get('left',{})
            payload = left.get('payload',{}) if isinstance(left,dict) else {}
            if payload.get('field')=='dport':
                fields.update(proto=payload['protocol'].upper(),ext=match['right'])
            if payload.get('field')=='saddr':
                fields['src']=match['right']
            if 'dnat' in expr:
                dest = expr['dnat'] or {}
                rows.append(dict(origin='nft · '+r['table']+'/'+r['chain'],raw=json.dumps(r),
                                 ip=dest.get('addr','—'),port=dest.get('port','gleich'),**fields))
    return rows

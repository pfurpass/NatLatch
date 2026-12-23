"""Generate the static Pages demo without reading any server configuration."""
import sys
from ipaddress import IPv4Interface
from types import SimpleNamespace
from pathlib import Path
import shutil

if __name__ == '__main__':
    sys.modules['settings'] = SimpleNamespace(uplink='vmbr0', address=IPv4Interface('192.168.50.10/24'),
                                            internal={'vmbr1':IPv4Interface('10.20.0.1/24')})
    import app
    nets = {'vmbr2':dict(cidr='10.30.0.0/24',nat=True),'vmbr3':dict(cidr='10.40.0.0/24',nat=True)}
    labels = {'vmbr1':'Server','vmbr2':'Medien','vmbr3':'Labor'}
    rows = [dict(name=name,proto=proto,ip='10.'+ip,port=port,ext=ext,lan=lan,active=active)
            for name,proto,ip,port,ext,lan,active in [
             ('WireGuard','UDP','20.0.8',51820,51820,False,True),
             ('Jellyfin','TCP','30.0.21',8096,8096,True,True),
             ('Home Assistant','TCP','20.0.12',8123,8123,True,True),
             ('Minecraft','TCP','40.0.4',25565,25565,False,False),
             ('Grafana','TCP','40.0.7',3000,3080,True,True)]]
    for row,count in zip(rows,[3,2,4,0,2]):
        row["example"] = count
    with app.app.test_request_context('/'):
        page = app.render_template('index.html',demo=True,
            vpn=dict(home='vmbr1',detail='LXC 200 · 10.20.0.8',allowed=['vmbr1','vmbr2'],
                     description='Beispiel für einen gemeinsamen VPN-Zugang über einen LXC.'),
            blocked=[['vmbr1','vmbr3'],['vmbr3','vmbr1']],**app.dashboard(rows,[],nets,labels))
    Path('docs/demo.html').write_text(page)
    shutil.copytree('static','docs/static',dirs_exist_ok=True)

"""Integration test in disposable Linux network namespaces. Run as root."""
import os
import subprocess as sp
import sys
import time
from ipaddress import IPv4Interface
from types import SimpleNamespace
from pathlib import Path

os.unshare(os.CLONE_NEWNET)
sys.modules['settings'] = SimpleNamespace(config={'vpn_gateway':dict(bridge='vmbr1',ct=200,
    ip='10.20.0.8',mac='02:00:00:00:00:08')})
import access
interfaces=dict(vmbr1=IPv4Interface('10.20.0.1/24'),vmbr2=IPv4Interface('10.30.0.1/24'))
children=[]


def cmd(*args):
    sp.run(args,check=True)


def nft(*args,batch=None):
    return sp.run(['nft',*args],input=batch,text=True,stdout=sp.PIPE,check=True).stdout


def guest(dev,br,addr,gw,mac):
    child=sp.Popen(['unshare','-n','sleep','90'])
    children.append(child)
    ns=Path(f'/proc/{child.pid}/ns/net')
    for _ in range(100):
        if ns.stat().st_ino != Path('/proc/self/ns/net').stat().st_ino:
            break
        time.sleep(.01)
    else:
        raise RuntimeError('No guest namespace')
    pid=str(child.pid)
    cmd('ip','link','add',dev,'type','veth','peer','name','eth0','netns',pid)
    cmd('ip','link','set',dev,'master',br,'up')
    prefix=['nsenter','-t',pid,'-n']
    cmd(*prefix,'ip','link','set','eth0','address',mac,'up')
    cmd(*prefix,'ip','addr','add',addr+'/24','dev','eth0')
    cmd(*prefix,'ip','route','add','default','via',gw)
    return prefix


def ping(src,dst,ok=True):
    r=sp.run([*src,'ping','-n','-c1','-W1',dst],capture_output=True,text=True)
    assert r.returncode==(0 if ok else 1),(src,dst,ok,r.stdout,r.stderr,nft('list','ruleset'))


try:
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    for name,iface in interfaces.items():
        cmd('ip','link','add',name,'type','bridge')
        cmd('ip','addr','add',str(iface),'dev',name)
        cmd('ip','link','set',name,'up')
    cmd('ip','link','add','fwbr200i0','type','bridge')
    cmd('ip','link','set','fwbr200i0','up')
    cmd('ip','link','add','fwpr200p0','type','veth','peer','name','fwln200i0')
    cmd('ip','link','set','fwpr200p0','master','vmbr1','up')
    cmd('ip','link','set','fwln200i0','master','fwbr200i0','up')
    vpn=guest('veth200i0','fwbr200i0','10.20.0.8','10.20.0.1','02:00:00:00:00:08')
    a=guest('portA','vmbr1','10.20.0.9','10.20.0.1','02:00:00:00:00:09')
    b=guest('portB','vmbr2','10.30.0.5','10.30.0.1','02:00:00:00:00:05')
    cmd('ip','link','add','vmbr0','type','bridge')
    cmd('ip','addr','add','192.168.50.10/24','dev','vmbr0')
    cmd('ip','link','set','vmbr0','up')
    wan=guest('portW','vmbr0','192.168.50.30','192.168.50.10','02:00:00:00:00:30')
    nft('-f','-',batch="""create table ip natlatch
add chain ip natlatch NATLATCH_DNAT { type nat hook prerouting priority -99; policy accept; }
add rule ip natlatch NATLATCH_DNAT iifname "vmbr0" ip daddr 192.168.50.10 udp dport 51820 dnat to 10.20.0.8:51820
""")
    # Check the WireGuard transport path independently of tunnel routes.
    def check_dnat():
        server=sp.Popen([*vpn,'python3','-c',"""import socket
s=socket.socket(type=socket.SOCK_DGRAM)
s.settimeout(4)
s.bind(('10.20.0.8',51820))
print('ok',flush=True)
d,peer=s.recvfrom(1024)
s.sendto(d,peer)"""],stdout=sp.PIPE)
        children.append(server)
        assert server.stdout.readline()==b'ok\n'
        cmd(*wan,'python3','-c',"""import socket
s=socket.socket(type=socket.SOCK_DGRAM)
s.settimeout(2)
s.connect(('192.168.50.10',51820))
s.send(b'test')
assert s.recv(1024)==b'test'""")
        assert server.wait()==0
    check_dnat()
    ping(vpn,'10.30.0.5')
    ping(a,'10.30.0.5')
    access.install([['vmbr1','vmbr2']],interfaces,nft)
    check_dnat()
    ping(a,'10.30.0.5',False)
    ping(a,'10.30.0.1',False)
    ping(b,'10.20.0.9')
    ping(vpn,'10.30.0.5')
    access.install([['@vpn','vmbr2'],['@vpn','vmbr1']],interfaces,nft)
    ping(a,'10.30.0.5')
    check_dnat()
    ping(vpn,'10.30.0.1',False)
    ping(vpn,'10.30.0.5',False)
    ping(vpn,'10.20.0.9',False)
    ping(a,'10.20.0.8',False)
    access.install([],interfaces,nft)
    ping(vpn,'10.30.0.5')
    assert 'natlatch_access' not in nft('list','tables')
    print('Network access tests passed')
finally:
    for child in children:
        child.terminate()
        child.wait()

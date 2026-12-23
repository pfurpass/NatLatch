# Run as root. Creates a private network namespace.
import os, tempfile, subprocess, re
from pathlib import Path
os.unshare(os.CLONE_NEWNET)
from unittest.mock import patch
from types import SimpleNamespace
from ipaddress import IPv4Interface
import sys
sys.modules["settings"] = SimpleNamespace(uplink="vmbr0",address=IPv4Interface("192.168.50.10/24"),
                                          internal={"vmbr1":IPv4Interface("10.20.0.1/24")})
import app
subprocess.run(["ip","addr","add",app.wan+"/24","dev","lo"], check=True)
subprocess.run(["ip","link","set","lo","up"], check=True)
app.nft("add","table","ip","foreign")
with tempfile.TemporaryDirectory() as d:
    app.db = Path(d)/"rules.json"
    app.networks.state = Path(d)/"networks.json"
    c = app.app.test_client()
    def send(**data):
        kw = dict(base_url="https://192.168.50.10:8088", environ_overrides={"REMOTE_ADDR":app.wan})
        html = c.get("/", **kw).text
        fields = dict(re.findall('name="(csrf|version)" value="([^"]+)"', html))
        assert c.post("/",data={**fields, **data}, **kw).status_code == 302
    ok = dict(username="root@pam", ticket="PVE:root@pam:test")
    challenge = dict(username="root@pam", NeedTFA=1, ticket="PVE:!tfa!test")
    form = dict(username="root",password="test")
    with patch("pveauth.ticket",return_value=challenge):
        assert not app.pveauth.login(form)
        assert not app.pveauth.login(dict(form,username="admin"))
    with patch("pveauth.ticket",side_effect=[challenge,ok]):
        assert app.pveauth.login(dict(form,otp="123456"))
    with patch("pveauth.ticket",return_value={}):
        send(**form)
    with patch("pveauth.ticket",return_value=ok):
        send(**form)
    rule = dict(action="save", id=0, proto="TCP+UDP", ext=51820, ip="10.20.0.254",
                port=51820, active="on", scope="lan", name="wg")
    send(**rule,network="vmbr99")
    assert app.read()==[]
    send(**rule,network="vmbr1")
    send(action="rename",id=0,bridge="vmbr1",label="Server")
    assert (Path(d)/"labels.json").exists()
    send(**{**rule,"id":1})
    send(**{**rule,"ip":"10.20.0.1"})
    assert len(app.read()) == 1
    app.apply(app.read())
    assert app.nft("list","ruleset").count("dnat to 10.20.0.254:51820")==2
    send(**{**rule,"proto":"UDP"})
    send(action="toggle",id=0)
    assert "dnat to" not in app.nft("list","ruleset")
    send(action="toggle",id=0)
    assert app.nft("list","ruleset").count("dnat to")==1
    send(action="delete",id=0,confirm=1)
    assert not app.read() and "foreign" in app.nft("list","tables")
    import networks
    import bridge_config
    bridge_config.CONFIG = Path(d)/"bridge-interfaces"
    bridge_config.BACKUPS = Path(d)/"backups"
    initial = "auto lo\niface lo inet loopback\n\nsource /etc/network/interfaces.d/*\n"
    bridge_config.CONFIG.write_text(initial)
    bridge_config.request = bridge_config.update
    pending = bridge_config.CONFIG.with_suffix(".new")
    pending.write_text(initial)
    def network(action,cidr="10.1.2.0/24"):
        send(action="net-"+action,bridge="vmbr997",cidr=cidr,id=0)
    network("create")
    assert not networks.read() and "vmbr997" not in networks.links()
    pending.unlink()
    network("create","10.20.0.0/23")
    assert not networks.read()
    network("create")
    assert "vmbr997" in networks.links()
    assert networks.owned("vmbr997")["linkinfo"]["info_data"]["forward_delay"] == 0
    registered = bridge_config.CONFIG.read_text()
    assert "iface vmbr997 inet static" in registered and "address 10.1.2.1/24" in registered
    assert not networks.register("add","vmbr997",networks.read()["vmbr997"])
    bridge_config.CONFIG.write_text(registered.replace("ports none","ports eth0"))
    network("delete")
    assert networks.read() and "vmbr997" in networks.links()
    bridge_config.CONFIG.write_text(registered)
    assert "masquerade" in app.nft("list","ruleset")
    import access
    app.settings.config = dict(vpn_gateway=dict(ct=200,bridge="vmbr1",ip="10.20.0.8",mac="02:00:00:00:00:08"))
    def share(src,dst):
        send(id=0,action="access",source=src,destination=dst)
    share("vmbr1","untrusted")
    assert "natlatch_access" not in app.nft("list","ruleset")
    share("vmbr1","vmbr997")
    share("@vpn","vmbr997")
    policies = access.read(Path(d)/"access.json",networks.interfaces(networks.read()))
    assert policies == [["vmbr1","vmbr997"],["@vpn","vmbr997"]]
    network("delete")
    assert "vmbr997" in networks.read()
    share("vmbr1","vmbr997")
    share("@vpn","vmbr997")
    assert "natlatch_access" not in app.nft("list","ruleset")
    assert "masquerade" in app.nft("list","ruleset")
    networks.ensure("vmbr997",networks.read()["vmbr997"])
    send(**{**rule,"ip":"10.1.2.4"})
    network("delete")
    assert len(networks.read()) == 1
    send(action="delete",id=0,confirm=1)
    network("toggle")
    assert "masquerade" not in app.nft("list","ruleset")
    networks.ip("link","add","dummy0","type","dummy")
    networks.ip("link","set","dummy0","master","vmbr997")
    network("delete")
    assert networks.read()
    networks.ip("link","del","dummy0")
    network("delete")
    assert not networks.read() and "vmbr997" not in networks.links()
    assert bridge_config.CONFIG.read_text()==initial
    import migrate
    app.db.unlink()
    migrate.interfaces = Path(d)/"source"
    args = f"-i {app.settings.uplink} -p udp --dport 51820 -j DNAT --to-destination 10.20.0.254:51820"
    assert not migrate.parse((args+" -s 203.0.113.1").split())
    original = f"post-up iptables -t nat -A PREROUTING {args}\npost-down iptables -t nat -D PREROUTING {args}\n"
    migrate.interfaces.write_text(original)
    subprocess.run([migrate.legacy,"-t","nat","-A","PREROUTING",*args.split()],check=True)
    migrate.run(Path(d))
    assert app.read()[0]["any_destination"]
    assert migrate.interfaces.read_text().count("# NatLatch:")==2
    assert "DNAT" not in subprocess.check_output([migrate.legacy,"-t","nat","-S"],text=True)
    assert (Path(d)/"interfaces").read_text()==original
    assert "udp dport 51820" in app.nft("list","ruleset")

    # Real DNAT state on loopback, isolated from the host. OUTPUT substitutes
    # for inbound traffic only while creating the three client connections.
    import socket
    import flows
    send(action="delete",id=0,confirm=1)
    target = "10.20.0.8"
    networks.ip("addr","add",target+"/24","dev","lo")
    tcp = dict(action="save",id=0,name="Browser",proto="TCP",ext=51231,
               ip=target,port=8090,active="on",scope="all")
    send(**tcp)
    send(**{**tcp,"id":1,"name":"Tunnel","ext":51232,"proto":"UDP"})
    app.nft("-f","-",batch=f"""add chain ip foreign testout {{ type nat hook output priority -100; }}
add rule ip foreign testout ip daddr {app.wan} tcp dport 51231 dnat to {target}:8090
add rule ip foreign testout ip daddr {app.wan} udp dport 51232 dnat to {target}:8090
""")
    listener = socket.create_server((target,8090))
    listener.settimeout(2)
    first = socket.create_connection((app.wan,51231),timeout=2)
    a,_ = listener.accept()
    second = socket.create_connection((app.wan,51231),timeout=2,source_address=(target,0))
    b,_ = listener.accept()
    udp = socket.socket(type=socket.SOCK_DGRAM)
    receiver = socket.socket(type=socket.SOCK_DGRAM)
    receiver.bind((target,8090))
    receiver.settimeout(2)
    udp.sendto(b"test",(app.wan,51232))
    assert receiver.recv(4)==b"test"
    app.nft("flush","chain","ip","foreign","testout")
    assert flows.counts(app.read())==[2,1]
    flows.clear_untranslated(app.read())
    assert flows.counts(app.read())==[2,1]
    send(action="toggle",id=1)
    for port in (51232,51233):
        subprocess.run(["conntrack","-I","-p","udp","-s","192.168.50.20","-d",app.wan,
                        "--sport","61000","--dport",str(port),"-t","60"],check=True)
    send(action="toggle",id=1)
    dump = subprocess.check_output(["conntrack","-L","-p","udp"],text=True)
    assert "dport=51232" not in dump and "dport=51233" in dump
    app.nft("-f","-",batch=f"add rule ip foreign testout ip daddr {app.wan} udp dport 51232 dnat to {target}:8090\n")
    udp.sendto(b"test",(app.wan,51232))
    assert receiver.recv(4)==b"test"
    app.nft("flush","chain","ip","foreign","testout")
    send(**{**tcp,"scope":"custom","sources":"invalid; address"})
    assert not app.read()[0].get("sources")
    send(**{**tcp,"scope":"custom","sources":app.wan+", 198.51.100.0/24"})
    assert app.read()[0]["sources"] == [app.wan+"/32","198.51.100.0/24"]
    assert flows.counts(app.read())==[1,1]
    assert len(list(flows.snapshot()))==2
    first.sendall(b"x")
    a.settimeout(1)
    assert a.recv(1)==b"x"
    send(action="toggle",id=0)
    assert flows.counts(app.read())==[0,1]
    assert len(list(flows.snapshot()))==1
    send(action="delete",id=1,confirm=1)
    assert not list(flows.snapshot())
    for sock in (listener,first,second,a,b,udp,receiver):
        sock.close()

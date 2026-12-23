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
                port=51820, active="on", lan="on", name="wg")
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
    def network(action,cidr="10.1.2.0/24"):
        send(action="net-"+action,bridge="vmbr997",cidr=cidr,id=0)
    network("create","10.20.0.0/23")
    assert not networks.read()
    network("create")
    assert "vmbr997" in networks.links()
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

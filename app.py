import hashlib
import pveauth
import flows
import networks
import inventory
import access
import os
import ipaddress
import json
import secrets
import socket
import subprocess
import time
from pathlib import Path
from datetime import timedelta

from flask import Flask, request, session, abort, redirect, render_template, flash

app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_bytes(32), SESSION_COOKIE_NAME="__Host-natlatch", SESSION_COOKIE_SECURE=True,
                  SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=4096,
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=2))
db = Path("/var/lib/natlatch/rules.json")
import settings
wan = str(settings.address.ip)
table = "ip natlatch"
chain = table + " NATLATCH_DNAT"
protocols = {"TCP": ["tcp"], "UDP": ["udp"], "TCP+UDP": ["tcp", "udp"]}
failures = {}


def validate(rows):
    used = set()
    for r in rows:
        if not isinstance(r["name"], str) or not 1 <= len(r["name"].strip()) <= 60 or not r["name"].isprintable():
            raise ValueError("Ungültiger Name")
        if r["proto"] not in protocols or any(type(r[k]) is not bool for k in ("active", "lan")):
            raise ValueError("Ungültige Optionen")
        if "sources" in r:
            if r["lan"] or not isinstance(r["sources"],list) or flows.sources(",".join(r["sources"])) != r["sources"]:
                raise ValueError("Ungültige Quelladressen")
        try:
            ip = ipaddress.IPv4Address(str(r["ip"]))
        except ValueError:
            raise ValueError("IPv4-Adresse erforderlich") from None
        if str(ip) != r["ip"] or not networks.target(ip):
            raise ValueError("Ziel muss eine Gastadresse in einem NAT-Netz sein")
        for p in (r["ext"], r["port"]):
            if type(p) is not int or not 1 <= p <= 65535:
                raise ValueError("Port außerhalb 1–65535")
        for proto in protocols[r["proto"]]:
            key = (proto, r["ext"])
            if key in used or key in {("tcp", 22), ("tcp", 8006), ("tcp", 8088)}:
                raise ValueError("Externer Port bereits vergeben oder reserviert")
            used.add(key)


def available(r):
    for proto in protocols[r["proto"]]:
        kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
        with socket.socket(socket.AF_INET, kind) as sock:
            try:
                sock.bind((wan, r["ext"]))
            except OSError:
                raise ValueError(f"{wan} Port {r['ext']}/{proto} nicht verfügbar") from None


def nft(*args, batch=None):
    return subprocess.run(["/usr/sbin/nft", *args], input=batch, text=True,
                          stdout=subprocess.PIPE, check=True, timeout=5).stdout


def apply(rows, nets=None):
    if nets is None:
        nets = networks.read()
    validate(rows)
    exists = any(x.get("table", {}).get("name") == "natlatch" and
                 x["table"]["family"] == "ip" for x in json.loads(nft("-j", "list", "tables"))["nftables"])
    if exists:
        current = nft("list", "table", "ip", "natlatch")
        if 'comment "NatLatch managed v1"' not in current or "chain NATLATCH_DNAT {" not in current:
            raise RuntimeError("Fremde Tabelle ip natlatch")
        lines = [f"flush chain {chain}"]
    else:
        lines = [f'create table {table} {{ comment "NatLatch managed v1"; }}',
                 f"add chain {chain} {{ type nat hook prerouting priority -99; policy accept; }}"]
    if exists and "chain NATLATCH_SNAT {" in current:
        lines.append("flush chain ip natlatch NATLATCH_SNAT")
    else:
        lines.append("add chain ip natlatch NATLATCH_SNAT { type nat hook postrouting priority 101; policy accept; }")
    lines.extend(networks.snat(nets))
    for r in rows:
        if r["active"]:
            permitted = flows.allowed(r)
            src = "ip saddr { " + ", ".join(map(str,permitted)) + " } " if permitted else ""
            dst = "" if r.get("any_destination") else f"ip daddr {wan} "
            for proto in protocols[r["proto"]]:
                lines.append(f'add rule {chain} iifname "{settings.uplink}" {dst}{src}'
                             f'{proto} dport {r["ext"]} counter dnat to {r["ip"]}:{r["port"]}')
    nft("-f", "-", batch="\n".join(lines) + "\n")


def read():
    rows = json.loads(db.read_text()) if db.exists() else []
    validate(rows)
    return rows


def save(old, rows):
    validate(rows)
    tmp = db.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(rows, f)
        f.flush()
        os.fsync(f.fileno())
    apply(rows)
    try:
        tmp.replace(db)
    except OSError:
        apply(old)
        raise


@app.after_request
def headers(response):
    response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; connect-src 'self'; script-src 'self'; img-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"})
    return response


@app.route("/", methods=["GET", "POST"])
def index():
    addr = request.remote_addr
    if ipaddress.ip_address(addr) not in settings.address.network:
        abort(403)
    if session.get("admin") and time.time() >= session.get("expires", 0):
        session.clear()
    token = session.setdefault("csrf", secrets.token_hex(24))
    if request.method == "POST":
        if request.form.get("csrf") != token:
            abort(403)
        if not session.get("admin"):
            now = time.monotonic()
            attempts = [t for t in failures.get(addr, []) if now-t < 300]
            if len(attempts) >= 5:
                return "Zu viele Versuche. Bitte fünf Minuten warten.", 429
            try:
                accepted = pveauth.login(request.form)
            except (OSError, pveauth.HTTPException, ValueError):
                flash("Proxmox-Anmeldung nicht verfügbar. API und Zertifikat prüfen.")
                return redirect("/")
            if accepted:
                failures.pop(addr, None)
                session.clear()
                session.permanent = True
                session["expires"] = time.time() + 7200
                session["admin"] = True
            else:
                failures[addr] = attempts + [now]
                flash("Anmeldung fehlgeschlagen")
            return redirect("/")
        if request.form.get("action") == "logout":
            session.clear()
            return redirect("/")
    if not session.get("admin"):
        return render_template("index.html", csrf=token)
    old = read()
    if request.method == "GET" and "counts" in request.args:
        if request.args["counts"] != rule_version(old):
            abort(409)
        try:
            return {"counts":flows.counts(old)}
        except (ValueError,OSError,subprocess.SubprocessError):
            abort(503)
    rows = [r.copy() for r in old]
    nets = networks.read()
    try:
        external = inventory.external(nft)
    except (OSError, subprocess.SubprocessError, ValueError):
        app.logger.exception("Inventar")
        flash("Externe Regeln nicht lesbar")
        external = None
    interfaces = networks.interfaces(nets)
    labels_file = db.with_name("labels.json")
    labels = json.loads(labels_file.read_text()) if labels_file.exists() else {}
    policy_file = db.with_name("access.json")
    blocked = access.read(policy_file,interfaces)
    rev = json.dumps([old,nets,labels,blocked])
    version = hashlib.sha256(rev.encode()).hexdigest()
    if request.method == "POST":
        f = request.form
        if f.get("version") != version:
            flash("Regeln inzwischen geändert. Bitte erneut prüfen.")
            return redirect("/")
        i = f.get("id", type=int)
        if i is None or not 0 <= i <= len(rows):
            abort(400)
        try:
            action = f["action"]
            if action == "access":
                access.toggle(policy_file,blocked,interfaces,f["source"],f["destination"],nft)
                return redirect("/#shares")
            if action == "rename":
                name = f["bridge"]
                label = f["label"].strip()
                if name not in interfaces or len(label)>32 or (label and not label.isprintable()):
                    raise ValueError("Ungültiger Netzname")
                labels[name] = label
                tmp = labels_file.with_suffix(".tmp")
                tmp.write_text(json.dumps(labels))
                tmp.replace(labels_file)
                return redirect("/#networks")
            if action.startswith("net-"):
                if action == "net-delete" and (any(f["bridge"] in pair for pair in blocked)
                        or (access.gateway(interfaces) or {}).get("bridge") == f["bridge"]):
                    raise ValueError("Netz wird in den Freigaben verwendet. Erst Sperren bzw. Gateway-Zuordnung entfernen.")
                if action == "net-delete" and (external is None or any(
                    bridge_for(other.get("ip"),interfaces) == f["bridge"] for other in external)):
                    raise ValueError("Externe Weiterleitungen prüfen")
                networks.change(f, old, apply)
                if action == "net-delete" and labels.pop(f["bridge"],None) is not None:
                    labels_file.write_text(json.dumps(labels))
                return redirect("/#networks")
            if action == "save":
                try:
                    ext, port = int(f["ext"]), int(f["port"])
                except ValueError:
                    raise ValueError("Ganzzahlige Ports erforderlich") from None
                scope = f.get("scope")
                if scope not in ("lan","all","custom"):
                    raise ValueError("Bitte Zugriffsbereich wählen")
                r = dict(name=f["name"].strip(), proto=f["proto"], ip=f["ip"], ext=ext,
                         port=port, lan=scope=="lan", active="active" in f)
                if scope=="custom":
                    r["sources"] = flows.sources(f.get("sources",""))
                if i < len(rows) and rows[i].get("any_destination"):
                    r["any_destination"] = True
                rows[i:i+1] = [r]
                validate(rows)
                if "network" in f and bridge_for(r["ip"],interfaces) != f["network"]:
                    raise ValueError("Ziel-IP liegt außerhalb des ausgewählten Netzes")
                available(r)
            elif action == "toggle" and i < len(rows):
                rows[i]["active"] = not rows[i]["active"]
                if rows[i]["active"]:
                    available(rows[i])
            elif action == "delete" and i < len(rows) and f.get("confirm"):
                rows.pop(i)
            else:
                abort(400)
            if action != "delete" and rows[i]["active"]:
                if external is None:
                    raise ValueError("Portprüfung nicht möglich")
                for other in external:
                    if str(other.get("ext")) == str(rows[i]["ext"]) and other.get("proto","").lower() in protocols[rows[i]["proto"]]:
                        raise ValueError("Port durch externe DNAT-Regel belegt")
            save(old, rows)
            if action != "delete" and rows[i]["active"]:
                try:
                    flows.clear_untranslated([rows[i]])
                except (ValueError, OSError, subprocess.SubprocessError):
                    app.logger.exception("UDP-Conntrack")
                    flash("Regel aktiv. Bei ausbleibender Antwort UDP-Client neu verbinden.")
            if i < len(old) and old[i]["active"]:
                try:
                    flows.revoke([old[i]], rows)
                except (ValueError, OSError, subprocess.SubprocessError):
                    app.logger.exception("Conntrack")
                    flash("Regel gespeichert. Bestehende Verbindungen konnten nicht sicher getrennt werden. Conntrack prüfen.")
        except ValueError as exc:
            flash(str(exc))
        except (OSError, RuntimeError, subprocess.SubprocessError):
            app.logger.exception("Speichern fehlgeschlagen")
            flash("Fehler beim Anwenden. Dienstprotokoll prüfen.")
        return redirect("/")
    return render_template("index.html", csrf=token, version=version,
                           blocked=blocked,vpn=access.view(blocked,interfaces),
                           **dashboard(rows, external or [], nets, labels))


def rule_version(rows):
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def bridge_for(value, interfaces):
    try:
        addr = ipaddress.IPv4Address(str(value))
    except ValueError:
        return ""
    return next((k for k,v in interfaces.items() if addr in v.network), "")


def dashboard(rows, external, nets, labels):
    interfaces = networks.interfaces(nets)
    bridges = {}
    for k,v in interfaces.items():
        low = v.network.network_address+1
        high = v.network.broadcast_address-1
        bridges[k] = dict(label=labels.get(k) or k, cidr=str(v.network), gateway=str(v.ip),
                          first=str(low+1 if low==v.ip else low), last=str(high-1 if high==v.ip else high),
                          color=(165+137*len(bridges))%360,
                          nat=nets.get(k,{}).get("nat"), count=0)
    rules = []
    for r in rows + external:
        key = bridge_for(r.get("ip"),interfaces)
        if key:
            bridges[key]["count"] += 1
        rules.append(dict(r,bridge=key))
    return dict(rules=rules,bridges=bridges,wan=wan,uplink=settings.uplink,
                lan=settings.address.network, total=len(rows), revision=rule_version(rows))


if __name__ == "__main__":
    for name,cfg in networks.read().items():
        networks.ensure(name,cfg)
        try:
            networks.register("add",name,cfg)
        except (OSError,ValueError):
            app.logger.exception("Proxmox-Registrierung für %s fehlgeschlagen",name)
    interfaces = networks.interfaces(networks.read())
    access.install(access.read(db.with_name("access.json"),interfaces),interfaces,nft)
    saved = read()
    for rule in saved:
        if rule["active"]:
            available(rule)
    apply(saved)
    try:
        flows.clear_untranslated(saved)
    except (ValueError, OSError, subprocess.SubprocessError):
        app.logger.exception("UDP-Conntrack")

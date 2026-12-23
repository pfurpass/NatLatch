#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Als root ausführen." >&2; exit 1; }
target=/opt/natlatch
[[ ! -L "$target" ]] || exit 1
if [[ -d "$target" && ( $(stat -c %u "$target") != 0 || $(find "$target" -maxdepth 0 -perm /022) ) ]]; then
    echo "Unsicheres Zielverzeichnis." >&2
    exit 1
fi
[[ -x /usr/sbin/conntrack ]] || { echo "Bitte apt install conntrack ausführen." >&2; exit 1; }
for tool in /usr/sbin/{ip,nft,iptables-legacy,iptables-legacy-save} iptables openssl systemctl curl python3; do
    command -v "$tool" >/dev/null || { echo "$tool fehlt." >&2; exit 1; }
done
[[ -r /etc/pve/pve-root-ca.pem ]] || { echo "Proxmox-CA fehlt" >&2; exit 1; }
python3 -c 'import venv, ensurepip' || { echo "Bitte apt install python3-venv ausführen." >&2; exit 1; }
[[ -r /proc/sys/net/ipv4/ip_forward && $(cat /proc/sys/net/ipv4/ip_forward) == 1 ]] || { echo "IPv4-Forwarding ist deaktiviert." >&2; exit 1; }
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
cp settings.py "$temp/"
if [[ -f "$target/config.json" ]]; then cp "$target/config.json" "$temp/"; fi
echo 'NatLatch · Hostkonfiguration'
python3 "$temp/settings.py"
read -r wan lan < <(cd "$temp" && python3 -c 'import settings; print(settings.address.ip,settings.address.network)')
sed -e "s/@WAN@/$wan/g" -e "s|@LAN@|$lan|g" natlatch.service > "$temp/natlatch.service"
echo "HTTPS auf $wan:8088 für $lan"
echo 'Vorhandene iptables-DNAT-Regeln:'
iptables -t nat -S | awk '/-j DNAT/'
if [[ ${1:-} == --check ]]; then exit 0; fi
echo 'Erstinstallation übernimmt passende post-up/post-down-DNAT-Regeln aus /etc/network/interfaces mit Sicherung.'
echo 'NatLatch-Bridges werden in /etc/network/interfaces eingetragen. Andere Regeln bleiben extern. Mit NATLATCH_IMPORT=0 wird die Migration deaktiviert.'
if [[ ${NATLATCH_YES:-0} != 1 ]]; then
    read -r -p "Installation fortsetzen? [j/N] " answer </dev/tty
    [[ "$answer" =~ ^[jJyY]$ ]] || exit 1
fi
backup=$(mktemp -d /root/natlatch-install-XXXXXXXX)
echo "Sicherung: $backup"
if [[ -d "$target" ]]; then tar -C "$target" --exclude=.venv -czf "$backup/source.tar.gz" .; fi
if [[ -d /var/lib/natlatch ]]; then cp -a /var/lib/natlatch "$backup/state"; fi
if [[ -f /etc/systemd/system/natlatch.service ]]; then cp -a /etc/systemd/system/natlatch.service "$backup/"; fi
install -d -m 700 "$target" /var/lib/natlatch
if [[ $(pwd -P) != "$target" ]]; then
    cp -R app.py access.py bridge_config.py natlatch-bridge.socket natlatch-bridge@.service flows.py networks.py settings.py inventory.py pveauth.py migrate.py requirements.txt \
        templates static install.sh bootstrap.sh natlatch.service README.md THIRD_PARTY_NOTICES.md test.py "$target/"
fi
cd "$target"
if [[ ! -e config.json ]]; then install -m 600 "$temp/config.json" config.json; fi
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
if [[ ! -e server.key && ! -e server.crt ]]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj /CN=NatLatch \
      -addext "subjectAltName=IP:$wan" -keyout server.key -out server.crt
fi
openssl x509 -in server.crt -noout -fingerprint -sha256
first=0
if [[ ! -f /etc/systemd/system/natlatch.service && ! -e /var/lib/natlatch/rules.json ]]; then
    first=1
    if /usr/sbin/nft list table ip natlatch >/dev/null 2>&1; then
        echo 'Tabelle ip natlatch existiert bereits. Abbruch.' >&2
        exit 1
    fi
fi
install -m 644 "$temp/natlatch.service" /etc/systemd/system/
install -m 644 natlatch-bridge.socket natlatch-bridge@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now natlatch-bridge.socket
systemctl enable natlatch.service
systemctl restart natlatch.service
ready=0
for attempt in {1..15}; do
    if curl --noproxy '*' --cacert server.crt -fsS --max-time 2 "https://$wan:8088/" -o "$temp/page" 2>/dev/null && grep -q 'Proxmox-Anmeldung' "$temp/page" && systemctl is-active --quiet natlatch; then
        ready=1
        break
    fi
    sleep 1
done
[[ $ready == 1 ]] || { echo 'Start fehlgeschlagen. journalctl -u natlatch prüfen.' >&2; exit 1; }
if [[ $first == 1 && ${NATLATCH_IMPORT:-1} == 1 ]]; then
    systemctl stop natlatch
    trap 'systemctl start natlatch; rm -rf -- "$temp"' EXIT
    .venv/bin/python migrate.py "$backup"
    systemctl start natlatch
    trap 'rm -rf -- "$temp"' EXIT
fi
echo "NatLatch · https://$wan:8088/ · Anmeldung mit root@pam"

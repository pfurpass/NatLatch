<div align="center">
<img src="static/logo.svg" width="72" alt="NatLatch">
<h1>NatLatch</h1>
<p>Portweiterleitungen und lokale NAT-Netze für Proxmox VE</p>

[Projektseite](https://pfurpass.github.io/NatLatch/) · [Interaktive Demo](https://pfurpass.github.io/NatLatch/demo.html) · [Installation](#installation)
</div>

NatLatch läuft direkt auf einem Proxmox-Host. Jede Weiterleitung trägt den Namen des Zielnetzes. Ein Klick auf das Netz zeigt nur die zugehörigen Dienste. Die Oberfläche funktioniert ohne CDN, Docker oder Node.js.

- **Weiterleitungen** nach Netz, Name, IP, Port, Protokoll und Status filtern. TCP, UDP oder beide anlegen, bearbeiten, pausieren und löschen.
- **Netze** benennen und lokale Linux-Bridges erstellen. Der Editor zeigt Gastbereich, Gateway und bekannte Ziele. Bei /24-Netzen füllt er den IP-Präfix vor.
- **Anmeldung** über die lokale Proxmox-API mit root@pam und optionalem TOTP. Die separate NatLatch-Sitzung läuft spätestens nach zwei Stunden ab.
- **Bestand** automatisch erkennen. Unterstützte iptables-Regeln werden bei der Erstinstallation übernommen. Andere DNAT-Einträge erscheinen als externe Regeln.

## Installation

Für einen einzelnen Proxmox-VE-Host mit systemd, aktivem IPv4-Forwarding, privatem Managementnetz und fester IPv4-Adresse auf der Standard-Bridge. Die Erkennung erwartet je Bridge eine globale IPv4-Adresse. Überlappende Subnetze und öffentliche Managementadressen werden abgelehnt. Die IPv4-Adresse der internen Bridge dient als Gateway. Bei mehreren Routen unbedingt die Auswahl prüfen.

Benötigt werden Python 3.11 oder neuer mit venv, curl, iproute2, conntrack, nft, iptables inklusive Legacy-Werkzeugen und OpenSSL. Installiere nur fehlende Pakete. Die Installation wechselt keine iptables-Alternative und aktiviert keinen weiteren Firewall-Dienst.

> **Vorher sichern.** Die Installation läuft als root, kann die aktive NAT-Konfiguration ändern und bearbeitet bei passender Migration /etc/network/interfaces. Halte einen unabhängigen Konsolenzugang bereit. Prüfe [bootstrap.sh](bootstrap.sh), [install.sh](install.sh) und [migrate.py](migrate.py) vor der Ausführung. Der Schnellstart lädt den aktuellen Stand des master-Branches.

Voraussetzungen und Adressen ohne Installation prüfen:

```bash
curl -fsSL https://raw.githubusercontent.com/pfurpass/NatLatch/master/bootstrap.sh | bash -s -- --check
```

Installation oder Update in einer interaktiven Root-Shell:

```bash
curl -fsSL https://raw.githubusercontent.com/pfurpass/NatLatch/master/bootstrap.sh | bash
```

Alternativ einen geprüften Commit auschecken und im Projektverzeichnis `bash install.sh` ausführen. Für die Installation ohne Regelübernahme `NATLATCH_IMPORT=0 bash install.sh` verwenden. Der Installer erstellt vor Änderungen eine Sicherung unter `/root/natlatch-install-*`. Bei Updates bleiben gültige lokale Konfiguration, Schlüssel und Regeldaten erhalten. Lokale Änderungen am Programmcode können überschrieben werden.

Öffne die ausgegebene HTTPS-Adresse auf Port 8088. Vergleiche bei einem selbstsignierten Zertifikat vor Eingabe des Passworts den SHA-256-Fingerabdruck mit der Installationsausgabe. Das erzeugte Zertifikat ist 365 Tage gültig. Ersetze bei Bedarf server.crt und server.key und starte natlatch neu. Das Passwort und das Proxmox-Ticket werden nicht gespeichert. Nur root oder root@pam wird akzeptiert. WebAuthn und andere Realms sind nicht implementiert. Die API auf 127.0.0.1:8006 muss ein für diese IP gültiges Zertifikat der Proxmox-CA präsentieren.

## Automatische Übernahme

Beim ersten Einrichten ohne vorhandene Unit und ohne rules.json überprüft der Installer die IPv4-PREROUTING-Regeln und die Hauptdatei /etc/network/interfaces. Bei einer kompatiblen Konfiguration aktiviert er die neuen DNAT-Regeln, kommentiert die zugehörigen Hooks aus und entfernt gezielt die alten Laufzeitregeln. Es erfolgt kein Netzwerkneustart. MASQUERADE, SNAT, FORWARD und andere fremde Chains werden nicht geleert.

Unterstützt werden eindeutige Paare dieser Form mit demselben Eintrag im aktiven iptables-legacy-Regelwerk:

```text
post-up   iptables -t nat -A PREROUTING -i vmbr0 -p udp --dport 52000 -j DNAT --to-destination 10.20.0.8:52000
post-down iptables -t nat -D PREROUTING -i vmbr0 -p udp --dport 52000 -j DNAT --to-destination 10.20.0.8:52000
```

Die Zieladresse muss zu einem bekannten internen Netz gehören. Einzelne TCP- und UDP-Ports mit optionalem Ziel auf der Host-IP und optionaler Quelle im gesamten Managementsubnetz werden unterstützt. Eine Regel ohne Ziel-IP-Bedingung bleibt für alle Zieladressen auf der Eingangsbridge gültig. Neue Regeln sind an die Host-IP gebunden.

**Bei Zweifeln bleibt der komplette Bestand extern.** Dies gilt z. B. für zusätzliche PREROUTING-Logik, individuelle Quellfilter, Portbereiche, native nftables-DNAT-Regeln, eine ausstehende interfaces.new oder Regeln aus weiteren Dateien ohne passendes Hook-Paar. Externe DNAT-Regeln werden soweit erkennbar schreibgeschützt angezeigt. Komplexe Maps, Sprünge und Portbereiche werden nicht vollständig ausgewertet. Die Portprüfung erkennt lokale Socket-Belegungen und explizite Einzelports. Reserviert sind TCP 22, 8006 und 8088.

## Zugriff und Verbindungen

- **Nur Heimnetz** prüft die Quell-IP, die Proxmox sieht. Ein Gerät im Managementnetz kann die aktivierte Weiterleitung über die Host-IP und den externen Port erreichen. Die Zieladresse ändert sich durch den Filter nicht. Wenn ein Router oder Proxy die Quell-IP umschreibt, sieht Proxmox eventuell dessen interne Adresse.
- **Alle Quell-IPs** erlaubt die Weiterleitung für alle Quellen, die den Host erreichen. Der Router und die Firewall werden nicht umkonfiguriert.
- **Eigene IPs und Subnetze** akzeptiert bis zu 32 durch Kommas getrennte IPv4-Adressen oder Netzadressen mit Präfix. Beispiel: `192.0.2.10, 198.51.100.0/24`.

Die Übersicht aktualisiert den Zähler alle zehn Sekunden. Er zählt etablierte TCP-Verbindungen und noch gespeicherte UDP-Zuordnungen, keine einzelnen Personen. Eine geladene Seite kann nach der Trennung sichtbar bleiben. Direktzugriffe auf die Gastadresse und externe Regeln sind unabhängig von der Weiterleitung.

Die Zuordnung erfolgt nach Protokoll, externem Port, ursprünglicher Zieladresse (falls eingeschränkt), Quelle, Gast-IP und Zielport in der Standard-Conntrack-Zone. Identische fremde Zuordnungen lassen sich nicht anhand der eingehenden Bridge unterscheiden. Keine überlappenden Regeln anlegen. Bei Problemen mit dem Entfernen bleibt die neue Regel gespeichert und die Oberfläche zeigt eine Warnung an.

## Netzwerkfreigaben und WireGuard

Unter **Freigaben** lassen sich IPv4-Verbindungen zwischen den bekannten Bridges pro Richtung sperren. Im Ausgangszustand und für neue Netze setzt NatLatch keine Sperren. Proxmox- und Gast-Firewalls gelten auch bei „Erlaubt“. Eine Sperre gilt für Zieladressen des gewählten Subnetzes einschließlich des Gateways. Der Rückweg einer in Gegenrichtung initiierten gerouteten Verbindung bleibt frei. Die Funktion ist keine vollständige Isolation gegen IPv6, andere Routen, Proxys oder Verkehr zwischen Gästen im selben Netz.

Für ein optionales wg-easy-Gateway mit Quell-NAT im LXC ergänze die lokale **config.json** auf der obersten Ebene um einen Eintrag wie diesen. Verwende die tatsächlichen Werte von net0 aus der Containerkonfiguration. NatLatch nach der Änderung neu starten.

```json
"vpn_gateway": {
  "ct": 200,
  "bridge": "vmbr1",
  "ip": "10.20.0.8",
  "mac": "02:00:00:00:00:08"
}
```

Der VPN-Schalter betrifft den **ganzen LXC** mit dieser IP und MAC einschließlich aller VPN-Geräte. Er hat Vorrang vor den Freigaben der Quellbridge. Vorausgesetzt sind eine feste IP, die normale Proxmox-Portbenennung für net0 (fwpr…p0 oder veth…i0) und ein vertrauenswürdiges Gateway. Bei Änderung der IP, MAC oder Schnittstelle die Konfiguration überprüfen. Eine Sperre zum eigenen lokalen Netz des LXC blockiert auch dessen Antworten an andere Gäste auf derselben Bridge. Zugriffe innerhalb des Containers passieren den Hostfilter nicht.

NatLatch zeigt eine Liste der erlaubten Netzpräfixe für den WireGuard-Client an. Fehlende Präfixe im bestehenden Tunnel unter [Peer] bei AllowedIPs ergänzen und neu verbinden. Weitere bestehende Routen erhalten. Eine erneute Freigabe erfordert keine Profiländerung, solange der Client die Route bereits hat. Keine automatische Änderung an wg-easy, Docker oder bestehenden Clientprofilen.

Die Sperren stehen in /var/lib/natlatch/access.json. NatLatch verwendet eigene nftables-Tabellen ip natlatch_access und optional bridge natlatch_access. Der Dienst wendet sie bei Änderungen und zum Start an. Sind keine Sperren aktiv, werden keine Filtertabellen benötigt. Für den isolierten Test mit drei Gästen und simuliertem UDP-DNAT als root `python3 test_access.py` ausführen (Python 3.13, iproute2, unshare, nsenter, nft und ping).

## Betrieb

Die Web-App läuft mit administrativen Netzwerkfähigkeiten. Beschränke den Zugriff auf ein vertrauenswürdiges Managementnetz. Keine öffentliche Freigabe von Port 8088. Die Anwendung nutzt einen synchronen Gunicorn-Worker zur Serialisierung von Änderungen. Nur eine Instanz betreiben.

| Ort | Inhalt |
| --- | --- |
| /opt/natlatch/config.json | Uplink mit Präfix und vorhandene interne Bridge-Adressen |
| /var/lib/natlatch/rules.json | Verwaltete Weiterleitungen |
| /var/lib/natlatch/networks.json | Zusätzliche lokale Bridges |
| /var/lib/natlatch/labels.json | Anzeigenamen |
| /etc/systemd/system/natlatch.service | Generierte Unit mit Bindeadresse und Zugriffsbereich |

Bei einem Host-IP-Wechsel Konfiguration, Bindeadresse, Zertifikat und Zugriff gemeinsam anpassen. Die Unit im Repository ist eine Vorlage. Nach Änderungen an config.json den Installer erneut ausführen.

Die eigene Tabelle ip natlatch enthält NATLATCH_DNAT in prerouting mit Priorität −99 und NATLATCH_SNAT in postrouting mit 101. Ein nft-Batch ersetzt ausschließlich die Regeln dieser Chains. Beim Pausieren, Löschen oder Einschränken einer aktiven Regel entfernt NatLatch die nicht mehr erlaubten DNAT-Zuordnungen aus Conntrack. Ein Dienststopp lässt die Regeln bestehen. Im Dashboard ist der gespeicherte Zustand sichtbar. Bei externen Änderungen am Regelwerk den Istzustand prüfen.

```bash
systemctl status natlatch --no-pager
journalctl -u natlatch -n 50 --no-pager
nft list table ip natlatch
iptables -t nat -S
```

Unter **NAT-Netze** z. B. vmbr2 und 10.30.0.0/24 anlegen. Ein Gast kann 10.30.0.10/24 mit Gateway 10.30.0.1 und eigenem DNS erhalten. NatLatch registriert zusätzliche lokale Linux-Bridges in /etc/network/interfaces mit Autostart. Sie erscheinen in der Bridge-Auswahl für VMs und Container. Einen bereits geöffneten Dialog schließen und erneut öffnen. Beim Wechsel der Bridge auch Gastadresse und Gateway anpassen. Es gibt keinen DHCP-Server und kein Proxmox-SDN-Objekt.

Der separate Dienst natlatch-bridge@ wird bei Bedarf über natlatch-bridge.socket gestartet. Er sperrt die Konfiguration mit der Proxmox-Dateisperre und sichert sie vor Änderungen in /var/lib/natlatch-bridge/. Ausstehende Proxmox-Änderungen in interfaces.new blockieren Schreibvorgänge. Der Dienst entfernt nur unveränderte NatLatch-Blöcke. Der Webdienst selbst hat keinen Schreibzugriff auf /etc/network. Bestehende NatLatch-Bridges werden beim Start nachregistriert. Falls die Registrierung scheitert, zeigt journalctl -u natlatch den Fehler. Es erfolgt kein globaler Netzwerk-Reload.

SNAT ist keine Netzisolation. Firewall, Weiterleitung und Rückrouten separat prüfen. Vor dem Löschen alle Nutzer der Bridge trennen. Weiterleitungen von einem anderen Gerät testen.

## Entwicklung

`python3 preview.py` erzeugt die statische Demo mit erfundenen Daten. Die Dateien in docs sind die Quelle für den separaten gh-pages-Branch. Für den Integrationstest mit Python 3.13 nach Installation der Python-Abhängigkeiten als root `python3 test.py` ausführen. Der Test verwendet einen eigenen Netzwerk-Namespace, simulierte API-Antworten und temporäre Dateien. Er benötigt Kernelunterstützung für Bridges, nftables und iptables-legacy.

NatLatch ist ein unabhängiges Community-Projekt. Die lokal eingebetteten Tailwind-CSS-Hilfsklassen unterliegen den [Lizenzhinweisen](THIRD_PARTY_NOTICES.md).

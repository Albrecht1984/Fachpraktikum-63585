# SIP-Tunnel

Ein einfacher SIP-basierter SOCKS5-Tunnel in Python.

Das Projekt implementiert einen SOCKS5-Proxy, der TCP-Daten über SIP-Nachrichten transportiert. Der Browser verbindet sich mit einem lokalen SOCKS5-Proxy. Die Daten werden anschließend über einen SIP-Tunnel zu einem entfernten Server übertragen, der die Verbindung zum eigentlichen Zielsystem herstellt.

---

## Aufbau

```text
Browser
   │
   ▼
localhost:1080
   │
   ▼
sip_socks_client.py
   │  SIP über TCP
   ▼
Port 5060 des entfernten Servers
   │
   ▼
sip_socks_server.py
   │
   ▼
beliebiges Zielsystem
(z.B. example.com:443)
```

---

## Features

* SOCKS5-Proxy
* SIP-Nachrichten über TCP
* HTTPS-Traffic-Tunneling
* Base64-Encoding für Binärdaten
* Authentifizierung über Tunnel-Token
* Unterstützung für beliebige TCP-Ziele
* DNS-Auflösung über den Proxy möglich

---

## Voraussetzungen

* Python 3
* zwei Rechner oder VMs
* öffentliche Erreichbarkeit des SIP-Servers
* identisches Authentifizierungs-Token auf Client und Server
* identischer Fernet-Schlüssel auf Client und Server

Getestet unter:

* Ubuntu 24.04
* Python 3.12
* Firefox

---

## Dateien

| Datei                  | Beschreibung                           |
| ---------------------- | -------------------------------------- |
| `sip_socks_client.py`  | Lokaler SOCKS5-Proxy                   |
| `sip_socks_server.py`  | SIP-Server                             |
| `sip_tunnel_common.py` | Gemeinsame SIP- und Framing-Funktionen |

---

## Konfiguration

### Server

Der Server lauscht standardmäßig auf:

```text
Port 5060
```

### Client

Die gewünschte IP-Adresse des entfernten Servers muss in sip_socks_client.py in Zeile 22 festgelegt werden.
Der Client lauscht standardmäßig auf:

```text
Port 1080
```

### Authentifizierung

Auf Client und Server müssen dieselben Umgebungsvariablen gesetzt sein:

```bash
export SIP_TUNNEL_AUTH="mein_geheimes_token"
export KEY_TOKEN="mein_geheimer_Fernet_key"
```
Der Fernet-key muss mit der Methode generate_key() von cryptography.fernet.Fernet selbst erstellt werden.

---

## Starten

### 1. Server starten

```bash
python3 sip_socks_server.py
```

### 2. Client starten

```bash
python3 sip_socks_client.py
```

Der Client stellt anschließend einen lokalen SOCKS5-Proxy bereit:

```text
127.0.0.1:1080
```

---

## Browser konfigurieren

In den Browser-Einstellungen des Clients wird festgelegt:

```text
SOCKS Host: 127.0.0.1
Port:       1080
SOCKS v5
```

Zusätzlich aktivieren:

```text
DNS über SOCKS v5 Proxy auflösen
```

---

## Testen

Nach dem Start von Server und Client können Webseiten direkt im Browser aufgerufen werden.

Alternativ:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

---

## Sicherheitsmaßnahmen

Der Tunnel verwendet:

* Authentifizierung über einen Authentifizierungstoken, der symmetrisch mit Fernet verschlüsselt wird
* Eine zeitlich Begrenzung: Der time stamp von Fernet wird überprüft und nur 10s lang akzeptiert
* Mit dem Token wird auch ein randomisierter Nonce verschickt. Die Empfangenen Nonces werden für 15s gespeichert und in dieser Zeit nicht mehrmals akzeptiert. So kann derselbe Nachrichtenheader nicht abgefangenen und mehrmals verwendet werden.
* Firewall-Regeln (UFW)
* Lokale Bindung des SOCKS-Proxys an 127.0.0.1

Der Proxy ist damit nicht direkt aus dem Netzwerk erreichbar.

---

## Detaillierter Tunnel-Ablauf

<img width="3307" height="3464" alt="Tunnel_Ablauf" src="./docs/Tunnel_Ablauf.png" />
<img width="3307" height="4677" alt="Tunnel_Ablauf_Legende" src="./docs/Tunnel_Ablauf_Legende.png" />

---

## Hinweise

Das Projekt ist ein Lern- und Demonstrationsprojekt.

Der Tunnel implementiert nur die für den Browserbetrieb notwendigen Teile von SOCKS5 und SIP.

Es handelt sich nicht um eine vollständige SIP-Implementierung und nicht um einen produktionsreifen Proxy.

---

## Lizenz

MIT License

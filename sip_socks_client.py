#!/usr/bin/env python3
"""
Lokaler SOCKS5-Client für den SIP-SOCKS-Tunnel mit Authentifizierung.

Der Client:
- lauscht lokal auf 127.0.0.1:1080
- spricht minimal SOCKS5 mit Firefox
- baut eine SIP-ähnliche Tunnelverbindung zum Server auf
- sendet in jeder Tunnel-Nachricht X-Tunnel-Auth
- leitet TCP-Nutzdaten in beide Richtungen weiter
"""

import socket
import struct
import threading

from sip_socks_common import BUFFER_SIZE, SipMessageReader, build_sip_message, get_auth_token

LOCAL_HOST = "127.0.0.1"
LOCAL_PORT = 1080

SIP_SERVER_HOST = "178.104.157.103"
if SIP_SERVER_HOST == "IP-Adresse des Servers setzen":
    raise ValueError("Die IP-Adresse des Servers wurde noch nicht festgelegt. Bitte in sip_socks_client.py in Zeile 22 einfügen.")
SIP_SERVER_PORT = 5060
CONNECT_TIMEOUT_SECONDS = 10

# Token schon beim Programmstart prüfen. Dann fällt ein fehlender Token sofort auf.
AUTH_TOKEN = get_auth_token()

SOCKS_VERSION = 0x05
SOCKS_NO_AUTH = 0x00
SOCKS_NO_ACCEPTABLE_METHOD = 0xFF
SOCKS_CMD_CONNECT = 0x01
SOCKS_ATYP_IPV4 = 0x01
SOCKS_ATYP_DOMAIN = 0x03
SOCKS_ATYP_IPV6 = 0x04

SOCKS_REP_SUCCESS = 0x00
SOCKS_REP_GENERAL_FAILURE = 0x01
SOCKS_REP_COMMAND_NOT_SUPPORTED = 0x07
SOCKS_REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08


# ---------------------------------------------------------------------------
# Kleine Socket-Hilfsfunktionen
# ---------------------------------------------------------------------------


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Liest exakt n Bytes aus einem TCP-Socket."""

    data = b""

    while len(data) < n:
        chunk = sock.recv(n - len(data))

        if not chunk:
            raise ConnectionError("Verbindung vorzeitig beendet")

        data += chunk

    return data


def safe_close(sock: socket.socket | None) -> None:
    """Schließt einen Socket, ohne dass ein Fehler beim Schließen stört."""

    if sock is None:
        return

    try:
        sock.close()
    except OSError:
        pass


# ---------------------------------------------------------------------------
# SOCKS5
# ---------------------------------------------------------------------------


def send_socks5_reply(browser_socket: socket.socket, rep: int) -> None:
    """
    Sendet eine SOCKS5-Antwort an Firefox.

    Format:
      VER REP RSV ATYP BND.ADDR    BND.PORT
      05  xx  00  01   00 00 00 00 00 00
    """

    reply = bytes([SOCKS_VERSION, rep, 0x00, SOCKS_ATYP_IPV4])
    reply += b"\x00\x00\x00\x00\x00\x00"
    browser_socket.sendall(reply)


def send_socks5_failure(
    browser_socket: socket.socket,
    rep: int = SOCKS_REP_GENERAL_FAILURE,
) -> None:
    """Sendet eine SOCKS5-Fehlermeldung, falls der Socket noch offen ist."""

    try:
        send_socks5_reply(browser_socket, rep)
    except OSError:
        pass


def negotiate_socks5_authentication(browser_socket: socket.socket) -> None:
    """SOCKS5-Phase 1: Methodenaushandlung."""

    version, nmethods = recv_exact(browser_socket, 2)

    if version != SOCKS_VERSION:
        raise ValueError("Nur SOCKS5 wird unterstützt")

    methods = recv_exact(browser_socket, nmethods)

    if SOCKS_NO_AUTH not in methods:
        browser_socket.sendall(bytes([SOCKS_VERSION, SOCKS_NO_ACCEPTABLE_METHOD]))
        raise ValueError("SOCKS5-Client bietet keine No-Auth-Methode an")

    browser_socket.sendall(bytes([SOCKS_VERSION, SOCKS_NO_AUTH]))


def read_socks5_connect_request(browser_socket: socket.socket) -> tuple[str, int]:
    """SOCKS5-Phase 2: CONNECT-Request lesen."""

    version, cmd, _rsv, atyp = recv_exact(browser_socket, 4)

    if version != SOCKS_VERSION:
        raise ValueError("Ungültige SOCKS-Version im Request")

    if cmd != SOCKS_CMD_CONNECT:
        send_socks5_failure(browser_socket, SOCKS_REP_COMMAND_NOT_SUPPORTED)
        raise ValueError("Nur SOCKS5 CONNECT wird unterstützt")

    if atyp == SOCKS_ATYP_IPV4:
        target_host = socket.inet_ntoa(recv_exact(browser_socket, 4))

    elif atyp == SOCKS_ATYP_DOMAIN:
        length = recv_exact(browser_socket, 1)[0]
        target_host = recv_exact(browser_socket, length).decode(
            "utf-8",
            errors="replace",
        )

    elif atyp == SOCKS_ATYP_IPV6:
        raw_addr = recv_exact(browser_socket, 16)
        target_host = socket.inet_ntop(socket.AF_INET6, raw_addr)

    else:
        send_socks5_failure(browser_socket, SOCKS_REP_ADDRESS_TYPE_NOT_SUPPORTED)
        raise ValueError("Unbekannter SOCKS5-Adresstyp")

    target_port = struct.unpack("!H", recv_exact(browser_socket, 2))[0]
    return target_host, target_port


def handle_socks5_handshake(browser_socket: socket.socket) -> tuple[str, int]:
    """Führt den minimalen SOCKS5-Handshake mit Firefox durch."""

    negotiate_socks5_authentication(browser_socket)
    return read_socks5_connect_request(browser_socket)


# ---------------------------------------------------------------------------
# SIP-Tunnel
# ---------------------------------------------------------------------------


def open_tunnel_for_target(
    browser_socket: socket.socket,
    target_host: str,
    target_port: int,
) -> tuple[socket.socket, SipMessageReader] | None:
    """
    Baut die SIP-Verbindung zum Tunnelserver auf und fordert das Ziel an.

    build_sip_message() fügt automatisch X-Tunnel-Auth ein.
    Der Server antwortet nur bei erfolgreicher Authentifizierung und erfolgreichem
    Ziel-connect() mit OK.
    """

    sip_socket_client = socket.create_connection(
        (SIP_SERVER_HOST, SIP_SERVER_PORT),
        timeout=CONNECT_TIMEOUT_SECONDS,
    )
    sip_socket_client.settimeout(None)

    print(f"[+] SIP-Verbindung zu {SIP_SERVER_HOST}:{SIP_SERVER_PORT}")

    sip_socket_client.sendall(
        build_sip_message(
            payload=b"",
            message_type="CONNECT",
            target_host=target_host,
            target_port=target_port,
        )
    )

    reader = SipMessageReader(sip_socket_client)
    response = reader.read_sip_message()

    if response is None:
        send_socks5_failure(browser_socket)
        print("[!] Keine Antwort vom SIP-Server")
        safe_close(sip_socket_client)
        return None

    if response["type"] == "ERROR":
        error_text = response["payload"].decode("utf-8", errors="replace")
        send_socks5_failure(browser_socket)
        print(f"[!] SIP-Server meldet Fehler: {error_text}")
        safe_close(sip_socket_client)
        return None

    if response["type"] != "OK":
        send_socks5_failure(browser_socket)
        print(f"[!] Unerwartete Antwort vom SIP-Server: {response['type']}")
        safe_close(sip_socket_client)
        return None

    return sip_socket_client, reader


def send_sip_close(sip_socket_client: socket.socket | None) -> None:
    """Signalisiert dem SIP-Server, dass diese Tunnelverbindung endet."""

    if sip_socket_client is None:
        return

    try:
        sip_socket_client.sendall(build_sip_message(b"", "CLOSE"))
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Datenweiterleitung
# ---------------------------------------------------------------------------


def forward_local_to_sip(
    browser_socket: socket.socket,
    sip_socket_client: socket.socket,
) -> None:
    """
    Hinrichtung:
    Firefox -> SOCKS-Client -> SIP-Server -> Zielserver
    """

    while True:
        data = browser_socket.recv(BUFFER_SIZE)

        if not data:
            break

        sip_socket_client.sendall(
            build_sip_message(
                payload=data,
                message_type="DATA",
            )
        )


def forward_sip_to_local(
    reader: SipMessageReader,
    browser_socket: socket.socket,
) -> None:
    """
    Rückrichtung:
    SIP-Server -> SOCKS-Client -> Firefox
    """

    try:
        while True:
            msg = reader.read_sip_message()

            if msg is None:
                break

            msg_type = msg["type"]
            payload = msg["payload"]

            if msg_type == "DATA":
                if payload:
                    browser_socket.sendall(payload)

            elif msg_type == "CLOSE":
                break

            elif msg_type == "ERROR":
                error_text = payload.decode("utf-8", errors="replace")
                print(f"[!] Server-Fehler: {error_text}")
                break

            else:
                print(f"[!] Unerwarteter Nachrichtentyp vom Server: {msg_type}")
                break

    except (OSError, ValueError, PermissionError) as e:
        print(f"[!] Fehler beim Lesen vom SIP-Tunnel: {e}")

    finally:
        try:
            browser_socket.shutdown(socket.SHUT_WR)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Ablauf einer einzelnen Browser-Verbindung
# ---------------------------------------------------------------------------


def handle_established_tunnel(
    browser_socket: socket.socket,
    sip_socket_client: socket.socket,
    reader: SipMessageReader,
) -> None:
    """Startet beide Datenrichtungen für eine aufgebaute Tunnelverbindung."""

    threading.Thread(
        target=forward_sip_to_local,
        args=(reader, browser_socket),
        daemon=True,
    ).start()

    forward_local_to_sip(browser_socket, sip_socket_client)


def cleanup_connection(
    browser_socket: socket.socket,
    sip_socket_client: socket.socket | None,
) -> None:
    """Räumt eine lokale SOCKS-Verbindung und die SIP-Verbindung auf."""

    send_sip_close(sip_socket_client)
    safe_close(browser_socket)
    safe_close(sip_socket_client)
    print("[-] Lokale SOCKS-Verbindung beendet")


def handle_local_client(browser_socket: socket.socket, addr) -> None:
    """Bearbeitet genau eine Firefox/SOCKS-Verbindung."""

    print(f"[+] SOCKS-Client verbunden: {addr}")

    sip_socket_client = None

    try:
        target_host, target_port = handle_socks5_handshake(browser_socket)
        print(f"[+] SOCKS CONNECT zu {target_host}:{target_port}")

        tunnel = open_tunnel_for_target(browser_socket, target_host, target_port)
        if tunnel is None:
            return

        sip_socket_client, reader = tunnel

        send_socks5_reply(browser_socket, SOCKS_REP_SUCCESS)
        print("[+] SOCKS-Verbindung bestätigt")

        handle_established_tunnel(browser_socket, sip_socket_client, reader)

    except Exception as e:
        print(f"[!] Fehler: {e}")
        send_socks5_failure(browser_socket)

    finally:
        cleanup_connection(browser_socket, sip_socket_client)


# ---------------------------------------------------------------------------
# Server-Loop des lokalen SOCKS-Clients
# ---------------------------------------------------------------------------


def create_listener() -> socket.socket:
    """Erzeugt den lokalen TCP-Listener für Firefox."""

    listener_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener_socket.bind((LOCAL_HOST, LOCAL_PORT))
    listener_socket.listen(20)
    return listener_socket


def serve_forever(listener_socket: socket.socket) -> None:
    """Nimmt dauerhaft neue Firefox/SOCKS-Verbindungen an."""

    while True:
        browser_socket, addr = listener_socket.accept()

        threading.Thread(
            target=handle_local_client,
            args=(browser_socket, addr),
            daemon=True,
        ).start()


def main() -> None:
    """Startet den lokalen SOCKS5-Proxy."""

    listener_socket = create_listener()

    print(f"[+] SOCKS5-Proxy lauscht auf {LOCAL_HOST}:{LOCAL_PORT}")
    print(f"[+] Weiterleitung über SIP an {SIP_SERVER_HOST}:{SIP_SERVER_PORT}")

    serve_forever(listener_socket)


if __name__ == "__main__":
    main()

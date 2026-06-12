#!/usr/bin/env python3
"""
Serverseite des SIP-SOCKS-Tunnels mit Authentifizierung.

Ablauf:
1. Server lauscht auf TCP-Port 5060.
2. Ein Client verbindet sich.
3. Die erste SIP-ähnliche Nachricht muss CONNECT sein und einen gültigen
   X-Tunnel-Auth-Header enthalten.
4. Erst nach erfolgreicher Authentifizierung baut der Server die Verbindung zum
   Zielserver auf.
5. Danach werden DATA-Nachrichten zwischen Client und Zielserver weitergeleitet.
"""

import socket
import threading

from sip_socks_common import BUFFER_SIZE, SipMessageReader, build_sip_message, get_auth_token

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 5060
AUTH_TIMEOUT_SECONDS = 30
CONNECT_TIMEOUT_SECONDS = 10

# Token schon beim Programmstart prüfen. Dann fällt ein fehlender Token sofort auf.
AUTH_TOKEN = get_auth_token()


def send_error(sip_socket_server: socket.socket, message: str) -> None:
    """Sendet eine authentifizierte ERROR-Nachricht an den Client."""

    try:
        sip_socket_server.sendall(
            build_sip_message(
                payload=message.encode("utf-8"),
                message_type="ERROR",
            )
        )
    except OSError:
        pass


def close_socket(sock: socket.socket | None) -> None:
    """Schließt einen Socket sicher."""

    if sock is None:
        return

    try:
        sock.close()
    except OSError:
        pass


def read_connect_message(reader: SipMessageReader) -> dict:
    """
    Liest die erste Nachricht des Clients.

    reader.read_sip_message() prüft bereits X-Tunnel-Auth. Bei falschem oder
    fehlendem Token wird PermissionError geworfen.
    """

    msg = reader.read_sip_message()

    if msg is None:
        raise ValueError("Client hat keine CONNECT-Nachricht gesendet")

    if msg["type"] != "CONNECT":
        raise ValueError("Erste Nachricht war kein CONNECT")

    return msg


def extract_target(msg: dict) -> tuple[str, int]:
    """Extrahiert und prüft Zielhost und Zielport aus der CONNECT-Nachricht."""

    target_host = msg["target_host"]
    target_port = msg["target_port"]

    if not target_host:
        raise ValueError("CONNECT ohne Zielhost")

    if not (1 <= target_port <= 65535):
        raise ValueError("CONNECT mit ungültigem Zielport")

    return target_host, target_port


def connect_to_target(target_host: str, target_port: int) -> socket.socket:
    """Baut die TCP-Verbindung zum eigentlichen Zielserver auf."""

    print(f"[+] Ziel angefordert: {target_host}:{target_port}")

    target_socket = socket.create_connection(
        (target_host, target_port),
        timeout=CONNECT_TIMEOUT_SECONDS,
    )
    target_socket.settimeout(None)

    print(f"[+] Verbindung zum Ziel aufgebaut: {target_host}:{target_port}")

    return target_socket


def send_ok(sip_socket_server: socket.socket) -> None:
    """Meldet dem Client den erfolgreichen Ziel-Verbindungsaufbau."""

    sip_socket_server.sendall(build_sip_message(b"", "OK"))


def handle_data_message(msg: dict, target_socket: socket.socket) -> bool:
    """
    Verarbeitet eine SIP-ähnliche Tunnel-Nachricht.

    Rückgabe:
    - True: weiterlaufen
    - False: Verbindung beenden
    """

    msg_type = msg["type"]
    payload = msg["payload"]

    if msg_type == "DATA":
        if payload:
            target_socket.sendall(payload)
        return True

    if msg_type == "CLOSE":
        return False

    if msg_type == "ERROR":
        print(
            "[!] Client meldet Fehler: "
            f"{payload.decode('utf-8', errors='replace')}"
        )
        return False

    print(f"[!] Unbekannter Nachrichtentyp vom Client: {msg_type}")
    return False


def forward_target_to_client(
    target_socket: socket.socket,
    sip_socket_server: socket.socket,
) -> None:
    """
    Rückrichtung:
    Zielserver -> SIP-Server -> SIP-Client
    """

    try:
        while True:
            data = target_socket.recv(BUFFER_SIZE)

            if not data:
                break

            sip_socket_server.sendall(
                build_sip_message(
                    payload=data,
                    message_type="DATA",
                )
            )

    except OSError:
        pass

    finally:
        try:
            sip_socket_server.sendall(build_sip_message(b"", "CLOSE"))
        except OSError:
            pass


def forward_client_to_target(
    reader: SipMessageReader,
    target_socket: socket.socket,
) -> None:
    """
    Hinrichtung:
    SIP-Client -> SIP-Server -> Zielserver
    """

    while True:
        msg = reader.read_sip_message()

        if msg is None:
            break

        if not handle_data_message(msg, target_socket):
            break


def cleanup(
    sip_socket_server: socket.socket,
    target_socket: socket.socket | None,
) -> None:
    """Schließt alle verbindungsbezogenen Sockets."""

    close_socket(sip_socket_server)
    close_socket(target_socket)
    print("[-] Verbindung beendet")


def handle_client(
    sip_socket_server: socket.socket,
    addr,
) -> None:
    """Bearbeitet genau eine SIP-Tunnelverbindung."""

    print(f"[+] SIP-Tunnel-Client verbunden: {addr}")

    target_socket: socket.socket | None = None

    try:
        # Wichtig: Vor der Authentifizierung darf ein Client den Socket nicht
        # unbegrenzt offenhalten, ohne eine gültige erste Nachricht zu senden.
        sip_socket_server.settimeout(AUTH_TIMEOUT_SECONDS)

        reader = SipMessageReader(sip_socket_server)
        connect_msg = read_connect_message(reader)

        # Ab hier ist die erste Nachricht authentifiziert.
        sip_socket_server.settimeout(None)

        target_host, target_port = extract_target(connect_msg)
        target_socket = connect_to_target(target_host, target_port)

        send_ok(sip_socket_server)

        threading.Thread(
            target=forward_target_to_client,
            args=(target_socket, sip_socket_server),
            daemon=True,
        ).start()

        forward_client_to_target(reader, target_socket)

    except PermissionError as e:
        print(f"[!] Authentifizierung fehlgeschlagen für {addr}: {e}")
        # Kein send_error(): Ein nicht authentifizierter Client soll keine
        # bestätigte Tunnel-Antwort erhalten.

    except Exception as e:
        print(f"[!] Fehler: {e}")
        send_error(sip_socket_server, str(e))

    finally:
        cleanup(sip_socket_server, target_socket)


def create_listener() -> socket.socket:
    """Erzeugt den Listening-Socket des Servers."""

    listener_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener_socket.bind((LISTEN_HOST, LISTEN_PORT))
    listener_socket.listen(20)
    return listener_socket


def serve_forever(listener_socket: socket.socket) -> None:
    """Nimmt dauerhaft neue SIP-Tunnelverbindungen an."""

    while True:
        sip_socket_server, addr = listener_socket.accept()

        threading.Thread(
            target=handle_client,
            args=(sip_socket_server, addr),
            daemon=True,
        ).start()


def main() -> None:
    """Startet den SIP-SOCKS-Tunnelserver."""

    listener_socket = create_listener()

    print(f"[+] SIP-SOCKS-Tunnel-Server lauscht auf {LISTEN_HOST}:{LISTEN_PORT}")

    serve_forever(listener_socket)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Gemeinsame Hilfsfunktionen für den SIP-SOCKS-Tunnel.

- baut SIP-ähnliche MESSAGE-Nachrichten
- kapselt beliebige TCP-Nutzdaten als Base64-Body
- liest aus einem TCP-Bytestrom vollständige SIP-ähnliche Nachrichten
- prüft pro Nachricht den Header X-Tunnel-Auth

Der Authentifizierungstoken wird aus der Umgebungsvariable SIP_TUNNEL_TOKEN
 gelesen. Client und Server müssen denselben Wert verwenden.
"""

import base64
import os
import socket
from typing import Optional
from cryptography.fernet import Fernet
import secrets
from cachetools import TTLCache
import json

BUFFER_SIZE = 4096
HEADER_SEPARATOR = b"\r\n\r\n"
DEFAULT_MESSAGE_TYPE = "DATA"

"""Entscheidet, ob Verschlüsselung genutzt werden soll"""
ENCRYPT = True
"""Cache, der verwendete nonces für 15 Sekunden speichert"""
used_nonces = TTLCache(maxsize=10000, ttl=15)

def get_auth_token() -> str:
    """Liest den Tunnel-Token aus der Umgebungsvariable."""

    value = os.environ.get("SIP_TUNNEL_TOKEN", "").strip()

    if not value:
        raise RuntimeError("Umgebungsvariable SIP_TUNNEL_TOKEN fehlt oder ist leer")

    return value
 
def get_key() -> bytes:
    """
    Holt den Fernet-key aus der Umgebungsvariable.
    """

    value = os.environ.get("KEY_TOKEN", b"").strip().encode("ascii")

    if not value:
        raise RuntimeError(f"Fernet-key fehlt oder ist leer")

    return value

def encrypt(plaintext:str) -> bytes:

    """Verschlüsselung mit Fernet.
    Secret key Verfahren mit vorher ausgetauschtem Schlüssel.
    Ein time-stamp ist integriert, bis zu 10s Verzögerung wird erlaubt. 
    Durch die Verwendung von nonce kann dieselbe Verschlüsselung nicht zweimal verwendet werden."""

    key = get_key()
    f = Fernet(key)
    plain_nonce ={
        "plain":plaintext,
        "nonce":secrets.token_urlsafe(16)
    }
    ciphertext = f.encrypt(json.dumps(plain_nonce).encode())

    return ciphertext
 
def decrypt(ciphertext: bytes) -> str:

    key = get_key()
    f = Fernet(key)
    plain_nonce = json.loads(f.decrypt(ciphertext,ttl=10))
    nonce = plain_nonce["nonce"]
    if nonce in used_nonces:
        raise ValueError("Der nonce wurde schon verwendet. Möglicher Angriff erkannt!")
    else:
        used_nonces[nonce] = None

    return plain_nonce["plain"]


def encode_payload(payload: bytes) -> bytes:
    """Wandelt beliebige Nutzdaten in Base64-Bytes um."""

    return base64.b64encode(payload)


def decode_payload(body_b64: bytes) -> bytes:
    """Wandelt den Base64-Body zurück in die ursprünglichen Nutzdaten."""

    return base64.b64decode(body_b64, validate=True)


def build_header_text(
    message_type: str,
    target_host: str,
    target_port: int,
    content_length: int,
) -> str:
    """
    Baut den SIP-artigen Headerteil als Text.

    X-Tunnel-Auth ist der eigene Authentifizierungsheader des Tunnels.
    Er gehört nicht zum echten SIP-Protokoll.
    """

    token = get_auth_token()

    if ENCRYPT:
        """der Token wird verschlüsselt"""
        token = encrypt(token)

    return (
        "MESSAGE sip:tunnel@peer SIP/2.0\r\n"
        "Via: SIP/2.0/TCP tunnel:5060;branch=z9hG4bK-simple\r\n"
        "From: <sip:tunnel@local>;tag=local\r\n"
        "To: <sip:tunnel@peer>\r\n"
        "Call-ID: socks-sip-tunnel\r\n"
        "CSeq: 1 MESSAGE\r\n"
        f"X-Tunnel-Type: {message_type}\r\n"
        f"X-Target-Host: {target_host}\r\n"
        f"X-Target-Port: {target_port}\r\n"
        f"X-Tunnel-Auth: {token.decode()}\r\n"
        "Content-Type: application/octet-stream\r\n"
        f"Content-Length: {content_length}\r\n"
        "\r\n"
    )


def build_sip_message(
    payload: bytes,
    message_type: str = DEFAULT_MESSAGE_TYPE,
    target_host: str = "",
    target_port: int = 0,
) -> bytes:
    """Baut eine SIP-ähnliche Tunnel-Nachricht."""

    body = encode_payload(payload)
    headers = build_header_text(
        message_type=message_type,
        target_host=target_host,
        target_port=target_port,
        content_length=len(body),
    )

    return headers.encode("utf-8") + body


def parse_header_lines(header_part: bytes) -> dict[str, str]:
    """Extrahiert Headerzeilen aus dem SIP-artigen Headerblock."""

    headers_text = header_part.decode("utf-8", errors="replace")
    headers: dict[str, str] = {}

    for line in headers_text.split("\r\n"):
        if ":" not in line:
            continue

        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()

    return headers


def get_content_length(headers: dict[str, str]) -> int:
    """Liest und prüft den Content-Length-Header."""

    try:
        content_length = int(headers.get("content-length", "0"))
    except ValueError:
        raise ValueError("Ungültige Content-Length in SIP-Nachricht")

    if content_length < 0:
        raise ValueError("Negative Content-Length in SIP-Nachricht")

    return content_length


def get_tunnel_type(headers: dict[str, str]) -> str:
    """Liest den Nachrichtentyp aus X-Tunnel-Type."""

    return headers.get("x-tunnel-type", DEFAULT_MESSAGE_TYPE) or DEFAULT_MESSAGE_TYPE


def get_target_host(headers: dict[str, str]) -> str:
    """Liest den Zielhost aus X-Target-Host."""

    return headers.get("x-target-host", "") or ""


def get_target_port(headers: dict[str, str]) -> int:
    """Liest den Zielport aus X-Target-Port."""

    target_port_text = headers.get("x-target-port", "0") or "0"

    try:
        return int(target_port_text)
    except ValueError:
        return 0


def get_tunnel_auth(headers: dict[str, str]) -> str:
    """Liest den Authentifizierungstoken aus X-Tunnel-Auth."""

    token = headers.get("x-tunnel-auth", "") or ""
    if ENCRYPT:
        """Entschlüsselung des Tokens:"""
        token = decrypt(token.encode("ascii"))
    return token


def check_auth(auth_header: str) -> None:
    """
    Prüft den Authentifizierungsheader.
    """

    expected_token = get_auth_token()

    if auth_header != expected_token:
        raise PermissionError(
            "Ungültiger oder fehlender X-Tunnel-Auth-Header"
        )


def build_message_dict(headers: dict[str, str], payload: bytes, auth_token: str) -> dict:
    """Baut das Dictionary, das der übrige Tunnel-Code erwartet."""

    return {
        "type": get_tunnel_type(headers),
        "target_host": get_target_host(headers),
        "target_port": get_target_port(headers),
        "auth_token": auth_token,
        "payload": payload,
        "headers": headers,
    }


class SipMessageReader:
    """
    Gepufferter Reader für SIP-ähnliche MESSAGE-Nachrichten.

    TCP ist ein Bytestrom und besitzt keine Nachrichtengrenzen. Deshalb sammelt
    der Reader Bytes in self.buffer und schneidet daraus jeweils genau eine
    vollständige SIP-ähnliche Nachricht heraus.
    """

    def __init__(self, conn: socket.socket, buffer_size: int = BUFFER_SIZE):
        self.conn = conn
        self.buffer = b""
        self.buffer_size = buffer_size

    def _recv_more(self) -> bool:
        """Liest weitere Bytes vom Socket in den internen Buffer."""

        chunk = self.conn.recv(self.buffer_size)

        if not chunk:
            return False

        self.buffer += chunk
        return True

    def _wait_for_header(self) -> Optional[bytes]:
        """Wartet, bis der komplette Header im Buffer liegt."""

        while HEADER_SEPARATOR not in self.buffer:
            if not self._recv_more():
                return None

        header_part, rest = self.buffer.split(HEADER_SEPARATOR, 1)
        self.buffer = rest
        return header_part

    def _wait_for_body(self, content_length: int) -> Optional[bytes]:
        """Wartet, bis der vollständige Body im Buffer liegt."""

        while len(self.buffer) < content_length:
            if not self._recv_more():
                return None

        body = self.buffer[:content_length]
        self.buffer = self.buffer[content_length:]
        return body

    def read_sip_message(self) -> Optional[dict]:
        """
        Liest genau eine vollständige SIP-ähnliche Nachricht.

        Rückgabe:
        - dict mit type, target_host, target_port, auth_token, payload, headers
        - None, wenn die Verbindung vorher beendet wurde

        Exceptions:
        - PermissionError bei falschem oder fehlendem Auth-Token
        - ValueError bei ungültigen Headern oder ungültigem Base64-Body
        - OSError bei Socketfehlern
        """

        header_part = self._wait_for_header()
        if header_part is None:
            return None

        headers = parse_header_lines(header_part)
        auth_token = get_tunnel_auth(headers)
        check_auth(auth_token)

        content_length = get_content_length(headers)
        body_b64 = self._wait_for_body(content_length)
        if body_b64 is None:
            return None

        payload = decode_payload(body_b64)
        return build_message_dict(headers, payload, auth_token)

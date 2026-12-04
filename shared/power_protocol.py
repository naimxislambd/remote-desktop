"""MyControl Section 19 — shared power-management protocol library.

Reference implementation of the BINDING protocol in
``~/workspace/mycontrol-power/PROTOCOL.md``.

Python standard library only. Used by the Windows agent, the WoL gateway
and the Android client (as the JSON/HMAC spec; this file is the Python
reference both server-side components import).

Rules implemented here (do not weaken them in callers):

* MAC: ``AA:BB:CC:DD:EE:FF``, ``AA-BB-...`` or bare hex; 6 bytes, else
  ``ValueError``.
* Magic Packet: 6 x 0xFF followed by 16 x the 6 MAC bytes = 102 bytes.
* HMAC auth: key = pairing secret; message =
  ``device_id + "\\n" + timestamp + "\\n" + nonce + "\\n" + METHOD + "\\n"
  + path + "\\n" + sha256_hex(body)``; header
  ``X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>``;
  reject skew > 300 s; reject a reused nonce.
* Status honesty: ``online`` ONLY when the agent answered an authenticated
  ``GET /status`` within the last 30 s. After a wake command the state is
  ``waking_up`` until ``online`` is verified by polling; on timeout it
  becomes ``unknown`` — NEVER ``online``, NEVER ``offline`` presented as
  "powered off". ``offline`` is a connectivity statement, not "PC is off".
* Audit entries never contain secrets, HMACs or pairing codes.
"""

__all__ = [
    "parse_mac",
    "build_magic_packet",
    "send_magic_packet",
    "subnet_broadcast_addresses",
    "sha256_hex",
    "sign_request",
    "build_auth_headers",
    "verify_request",
    "PowerState",
    "PowerStatus",
    "initial_state",
    "transition_after_wake_timeout",
    "transition_after_shutdown_ack",
    "transition_after_agent_lost",
    "transition_after_sleep_ack",
    "is_verified_online",
    "audit_entry",
    "status_payload",
    "AUDIT_RESULTS",
    "POWER_STATES",
    "VERSION",
]

import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

VERSION = "19.1"

POWER_STATES = ("online", "offline", "sleeping", "waking_up", "shutting_down", "unknown")

AUDIT_RESULTS = ("accepted", "rejected", "failed", "verified", "timeout")

# Ports the WoL Magic Packet is sent to (PROTOCOL.md: 9 and also 7).
DEFAULT_WOL_PORTS = (9, 7)
LIMITED_BROADCAST = "255.255.255.255"


# ---------------------------------------------------------------------------
# MAC address / Magic Packet
# ---------------------------------------------------------------------------

def parse_mac(value):
    """Parse a MAC address into 6 raw bytes.

    Accepts ``AA:BB:CC:DD:EE:FF``, ``AA-BB-CC-DD-EE-FF`` or bare hex
    (``AABBCCDDEEFF``), upper- or lower-case. Accepts ``bytes`` of length 6
    unchanged. Raises ``ValueError`` for anything else.
    """
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 6:
            raise ValueError("MAC address must be 6 bytes, got %d" % len(raw))
        return raw
    if not isinstance(value, str):
        raise ValueError("MAC address must be a string or 6 bytes, got %r" % type(value).__name__)
    text = value.strip()
    if not text:
        raise ValueError("MAC address is empty")
    # Only ':' and '-' separators are accepted (PROTOCOL.md). Anything else
    # (e.g. Cisco dotted form, spaces inside) is rejected.
    if any(ch not in "0123456789abcdefABCDEF:-" for ch in text):
        raise ValueError("invalid character in MAC address: %r" % value)
    cleaned = text.replace(":", "").replace("-", "")
    if len(cleaned) != 12:
        raise ValueError("MAC address must have 12 hex digits, got %d in %r" % (len(cleaned), value))
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError("MAC address is not valid hex: %r" % value) from None


def build_magic_packet(mac):
    """Build the 102-byte Wake-on-LAN Magic Packet for *mac*.

    6 x 0xFF followed by 16 repetitions of the 6 MAC bytes.
    ``mac`` may be a string in any accepted format or 6 raw bytes.
    """
    mac_bytes = parse_mac(mac)
    packet = b"\xff" * 6 + mac_bytes * 16
    assert len(packet) == 102, "magic packet must be 102 bytes"
    return packet


def subnet_broadcast_addresses():
    """Best-effort list of subnet directed broadcast addresses.

    Linux: reads each non-loopback interface's IPv4 address + netmask via
    ioctl (SIOCGIFADDR / SIOCGIFNETMASK) and computes ``ip | ~netmask``.
    Other platforms / failure: falls back to the outbound interface's IP
    with an assumed /24. Returns [] if nothing can be determined — the
    caller still sends to 255.255.255.255, so WoL is never blocked on this.
    """
    broadcasts = []
    try:
        import fcntl  # Unix only; ImportError on Windows is expected.

        SIOCGIFADDR = 0x8915
        SIOCGIFNETMASK = 0x891B
        for _index, ifname in socket.if_nameindex():
            if ifname == "lo":
                continue
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    packed = struct.pack("256s", ifname.encode("utf-8")[:15])
                    ip = socket.inet_ntoa(fcntl.ioctl(sock, SIOCGIFADDR, packed)[20:24])
                    mask = socket.inet_ntoa(fcntl.ioctl(sock, SIOCGIFNETMASK, packed)[20:24])
                finally:
                    sock.close()
                if ip.startswith("127.") or ip == "0.0.0.0":
                    continue
                network = ipaddress.IPv4Network("%s/%s" % (ip, mask), strict=False)
                bc = str(network.broadcast_address)
                if bc not in broadcasts:
                    broadcasts.append(bc)
            except OSError:
                continue
    except Exception:
        pass
    if not broadcasts:
        # Fallback: outbound IP, assume /24.
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.connect(("8.8.8.8", 80))
                ip = sock.getsockname()[0]
            finally:
                sock.close()
            if not ip.startswith("127.") and ip != "0.0.0.0":
                network = ipaddress.IPv4Network(ip + "/24", strict=False)
                broadcasts.append(str(network.broadcast_address))
        except OSError:
            pass
    return broadcasts


def _destinations(broadcast):
    """Ordered broadcast destinations for a WoL send.

    255.255.255.255 first, then each subnet directed broadcast, then the
    optional configured ``broadcast`` from the request/registry.
    """
    dests = [LIMITED_BROADCAST]
    for bc in subnet_broadcast_addresses():
        if bc not in dests:
            dests.append(bc)
    if broadcast:
        bc = str(broadcast).strip()
        if bc and bc not in dests:
            dests.append(bc)
    return dests


def send_magic_packet(mac, broadcast=None, ports=DEFAULT_WOL_PORTS,
                      repeats=3, delay=0.1, destinations=None,
                      socket_factory=None):
    """Send the Magic Packet and return the number of packets sent.

    For every destination, ``repeats`` packets are sent to EACH port in
    ``ports`` (default 9 and 7), ``delay`` seconds apart (PROTOCOL.md:
    "3 packets per destination, 100 ms apart", to UDP 9 and also 7).
    Destinations (default): 255.255.255.255, the subnet directed
    broadcast(s), and the optional ``broadcast`` argument.

    ``destinations`` overrides destination discovery — used by the
    loopback capture test (pass ``["127.0.0.1"]``) and by callers that
    already know the broadcast address. ``socket_factory`` (a callable
    returning a socket-like object with ``setsockopt`` / ``sendto`` /
    ``close``) is a test seam: unit tests inject a recording fake so the
    exact bytes and count are verified without touching the network.
    A destination that fails (unreachable network, bad address, or a
    sandbox that blocks UDP sends) is skipped, never fatal; the returned
    count is the number actually handed to the socket.

    The count is packets *sent*, not PCs woken — callers must never
    report "PC is on" from this return value alone.
    """
    packet = build_magic_packet(mac)
    dests = list(destinations) if destinations is not None else _destinations(broadcast)
    sent = 0
    if socket_factory is not None:
        sock = socket_factory(socket.AF_INET, socket.SOCK_DGRAM)
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for dest in dests:
            for port in ports:
                for _ in range(int(repeats)):
                    try:
                        sock.sendto(packet, (dest, int(port)))
                        sent += 1
                    except OSError:
                        continue
                    if delay:
                        time.sleep(float(delay))
    finally:
        sock.close()
    return sent


# ---------------------------------------------------------------------------
# HMAC auth (identical on agent + gateway + Android client)
# ---------------------------------------------------------------------------

def _hmac_key(secret):
    """Normalise the pairing secret to HMAC key bytes.

    ``bytes`` are used as-is; ``str`` is UTF-8 encoded. Both sides of a
    pairing must pass the secret in the same representation — the stored
    base64url string is the canonical form, so servers/clients keep it
    as that string and this function encodes it identically everywhere.
    """
    if isinstance(secret, (bytes, bytearray)):
        return bytes(secret)
    if isinstance(secret, str):
        return secret.encode("utf-8")
    raise TypeError("secret must be str or bytes")


def sha256_hex(body_bytes):
    """Hex SHA-256 of the request body (``b""`` for an empty body)."""
    if body_bytes is None:
        body_bytes = b""
    if isinstance(body_bytes, str):
        body_bytes = body_bytes.encode("utf-8")
    return hashlib.sha256(bytes(body_bytes)).hexdigest()


def sign_request(secret, device_id, method, path, body_bytes=None):
    """Sign a request. Returns ``(timestamp, nonce, signature_hex)``.

    Message (PROTOCOL.md):
    ``device_id + "\\n" + timestamp + "\\n" + nonce + "\\n" + METHOD
    + "\\n" + path + "\\n" + sha256_hex(body)``,
    HMAC-SHA256 with the pairing secret as key. Timestamp is unix seconds;
    nonce is 32 random hex characters.
    """
    timestamp = int(time.time())
    nonce = secrets.token_hex(16)
    body_hash = sha256_hex(body_bytes)
    message = "%s\n%d\n%s\n%s\n%s\n%s" % (
        device_id, timestamp, nonce, method.upper(), path, body_hash)
    signature = hmac.new(_hmac_key(secret), message.encode("utf-8"),
                         hashlib.sha256).hexdigest()
    return timestamp, nonce, signature


def build_auth_headers(secret, device_id, method, path, body_bytes=None):
    """Convenience: the two auth headers for an outgoing request."""
    timestamp, nonce, signature = sign_request(secret, device_id, method, path, body_bytes)
    return {
        "Authorization": "Bearer %s" % device_id,
        "X-MyControl-Signature": "%d:%s:%s" % (timestamp, nonce, signature),
    }


def _get_header(headers, name):
    """Case-insensitive header lookup; returns ``None`` if absent."""
    if not headers:
        return None
    lowered = name.lower()
    for key, value in headers.items():
        if str(key).lower() == lowered:
            return value
    return None


def verify_request(secret, headers, method, path, body_bytes=None,
                   seen_nonces=None, max_skew=300, now=None):
    """Verify a signed request. Returns ``True`` only if ALL checks pass.

    Checks: ``Authorization: Bearer <device_id>`` present;
    ``X-MyControl-Signature: <timestamp>:<nonce>:<hex>`` well-formed;
    ``|now - timestamp| <= max_skew`` (default 300 s, PROTOCOL.md);
    nonce not seen before (``seen_nonces`` is the server's persistent
    in-memory set/dict — pass the SAME object on every call, or replay
    protection does not work; a ``dict`` maps nonce -> timestamp and is
    pruned of entries older than 600 s); HMAC matches (constant-time).

    On success the nonce is recorded in ``seen_nonces``. On ANY failure
    returns ``False`` (never raises) and records nothing. ``secret`` here
    is the secret stored for the device named in the Authorization
    header — the caller looks it up by device_id first; a device with
    no stored secret must be rejected by the caller before calling this
    (or by passing a secret that cannot match, which this returns False
    for anyway if the lookup yields nothing — callers: pass the stored
    secret, and 401 when there is none).
    """
    if now is None:
        now = int(time.time())
    try:
        auth = _get_header(headers, "Authorization")
        if not auth or not str(auth).startswith("Bearer "):
            return False
        device_id = str(auth)[len("Bearer "):].strip()
        if not device_id:
            return False
        sig_header = _get_header(headers, "X-MyControl-Signature")
        if not sig_header:
            return False
        parts = str(sig_header).split(":")
        if len(parts) != 3:
            return False
        timestamp_s, nonce, signature = parts
        timestamp = int(timestamp_s)
        if abs(now - timestamp) > int(max_skew):
            return False
        if seen_nonces is not None and nonce in seen_nonces:
            return False
        if not nonce or len(signature) != 64:
            return False
        body_hash = sha256_hex(body_bytes)
        message = "%s\n%d\n%s\n%s\n%s\n%s" % (
            device_id, timestamp, nonce, method.upper(), path, body_hash)
        expected = hmac.new(_hmac_key(secret), message.encode("utf-8"),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature.lower()):
            return False
    except (ValueError, TypeError):
        return False
    # Success: record the nonce so it cannot be replayed.
    if seen_nonces is not None:
        try:
            if isinstance(seen_nonces, dict):
                cutoff = now - 600
                for old in [n for n, t in seen_nonces.items() if t < cutoff]:
                    del seen_nonces[old]
                seen_nonces[nonce] = timestamp
            else:
                seen_nonces.add(nonce)
        except Exception:
            pass
    return True


# ---------------------------------------------------------------------------
# Power states — honesty rules (PROTOCOL.md)
# ---------------------------------------------------------------------------

def initial_state():
    """State before any verified contact: ``"unknown"`` (never offline)."""
    return "unknown"


def transition_after_wake_timeout():
    """After a wake command + polling timeout (120 s, no verified online).

    Returns ``"unknown"`` — NEVER ``"online"`` (packets sent is not proof
    the PC woke) and NEVER ``"offline"`` presented as "powered off".
    """
    return "unknown"


def transition_after_shutdown_ack():
    """After an acknowledged shutdown/restart: ``"shutting_down"``."""
    return "shutting_down"


def transition_after_agent_lost():
    """Agent stopped responding after a shutdown/restart was acknowledged.

    ``"unknown"`` — the PC may be off, or the network/agent may have died.
    """
    return "unknown"


def transition_after_sleep_ack():
    """After an acknowledged sleep/hibernate: ``"sleeping"``.

    Basis is the last command only (``verified: False``); sleep vs. off
    cannot be distinguished remotely without a gateway ARP/link check.
    """
    return "sleeping"


def is_verified_online(state, verified=False):
    """True ONLY when state is ``"online"`` AND it was verified.

    Verification = the agent answered an authenticated ``GET /status``
    within the last 30 s. Anything else — including "we sent the packet"
    — is not verified online.
    """
    return state == "online" and bool(verified)


class PowerState:
    """Namespace for the exact power-state strings + transitions."""

    ONLINE = "online"
    OFFLINE = "offline"
    SLEEPING = "sleeping"
    WAKING_UP = "waking_up"
    SHUTTING_DOWN = "shutting_down"
    UNKNOWN = "unknown"
    ALL = POWER_STATES

    @staticmethod
    def initial():
        return initial_state()

    @staticmethod
    def after_wake_timeout():
        return transition_after_wake_timeout()

    @staticmethod
    def after_shutdown_ack():
        return transition_after_shutdown_ack()

    @staticmethod
    def after_agent_lost():
        return transition_after_agent_lost()

    @staticmethod
    def after_sleep_ack():
        return transition_after_sleep_ack()

    @staticmethod
    def is_verified_online(state, verified=False):
        return is_verified_online(state, verified)


@dataclass
class PowerStatus:
    """One desktop's status as shown on the Power Management dashboard.

    ``verified`` is False unless the state rests on a fresh authenticated
    heartbeat. ``basis`` is one of ``heartbeat | last_command |
    gateway_probe | unknown`` (PROTOCOL.md).
    """
    desktop_name: str
    state: str = "unknown"
    verified: bool = False
    basis: str = "unknown"
    last_seen: str = None
    wol_available: bool = False

    def is_online_verified(self):
        return is_verified_online(self.state, self.verified)

    def mark_wake_timeout(self):
        """Apply the wake-timeout rule: state -> unknown, never online."""
        self.state = transition_after_wake_timeout()
        self.verified = False
        self.basis = "unknown"
        return self

    def to_dict(self):
        return {
            "desktop_name": self.desktop_name,
            "state": self.state,
            "verified": self.verified,
            "basis": self.basis,
            "last_seen": self.last_seen,
            "wol_available": self.wol_available,
        }


def status_payload(desktop_name, state, verified, basis, last_seen, wol_available):
    """Build a status payload dict (PROTOCOL.md field set)."""
    if state not in POWER_STATES:
        raise ValueError("unknown power state: %r" % state)
    return {
        "desktop_name": desktop_name,
        "state": state,
        "verified": bool(verified),
        "basis": basis,
        "last_seen": last_seen,
        "wol_available": bool(wol_available),
    }


# ---------------------------------------------------------------------------
# Audit log (JSONL, one entry per line — PROTOCOL.md)
# ---------------------------------------------------------------------------

def audit_entry(device_id, actor, action, target, result, detail="", ip=""):
    """Build one audit-log entry dict.

    Fields: ``ts`` (ISO-8601 UTC), ``device_id``, ``actor``, ``action``,
    ``target``, ``result`` (accepted|rejected|failed|verified|timeout),
    ``detail``, ``ip``. There is deliberately NO secret/HMAC/pairing-code
    parameter — never log secrets. Raises ``ValueError`` on an unknown
    ``result`` so a typo cannot silently create a new result vocabulary.
    """
    if result not in AUDIT_RESULTS:
        raise ValueError("audit result must be one of %s, got %r" % (AUDIT_RESULTS, result))
    return {
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "device_id": device_id,
        "actor": actor,
        "action": action,
        "target": target,
        "result": result,
        "detail": detail,
        "ip": ip,
    }


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

def _demo():
    print("MyControl power_protocol %s — demo" % VERSION)
    mac = parse_mac("AA:BB:CC:DD:EE:FF")
    print("parse_mac('AA:BB:CC:DD:EE:FF') ->", mac.hex(":"))
    packet = build_magic_packet(mac)
    print("magic packet: %d bytes, header=%s, mac repeats=%d"
          % (len(packet), packet[:6].hex(), len(packet[6:]) // 6))
    secret = "test-secret-do-not-use-in-production"
    device_id = "demo-device-001"
    body = json.dumps({"mac": "AA:BB:CC:DD:EE:FF"}).encode()
    headers = build_auth_headers(secret, device_id, "POST", "/api/v1/wake", body)
    seen = set()
    print("verify round-trip:", verify_request(secret, headers, "POST", "/api/v1/wake", body, seen))
    print("verify replay (same headers again):",
          verify_request(secret, headers, "POST", "/api/v1/wake", body, seen))
    sent = send_magic_packet(mac, destinations=["127.0.0.1"], ports=(9,), repeats=1, delay=0)
    print("loopback magic packet sent (destinations=['127.0.0.1'], 1 packet):", sent)
    if sent == 0:
        print("(0 here means this VM blocks UDP sends — on a real LAN this is 1)")
    status = PowerStatus(desktop_name="Demo-PC", state="waking_up", verified=False, basis="last_command")
    status.mark_wake_timeout()
    print("after wake timeout: state=%s verified=%s (never 'online')" % (status.state, status.verified))
    print("is_verified_online('online', False):", is_verified_online("online", False))
    print("audit:", json.dumps(audit_entry(device_id, "android", "wake", "Demo-PC",
                                           "accepted", "magic packet sent", "127.0.0.1")))


if __name__ == "__main__":
    _demo()

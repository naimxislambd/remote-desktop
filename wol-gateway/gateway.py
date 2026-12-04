#!/usr/bin/env python3
"""MyControl Section 19 — WoL gateway (wol-gateway/gateway.py).

A tiny always-on device on the home LAN (Raspberry Pi / NAS / mini-PC)
that wakes a fully powered-off Windows desktop on behalf of an Android
phone that is NOT on the home LAN.

Why a gateway exists at all: a powered-off PC runs no Windows code, so
no internet command can reach it directly. The phone talks authenticated
HTTPS to this gateway; the gateway sends the Wake-on-LAN Magic Packet
on the LAN. This is the ONLY component that may wake a fully-off PC
from outside the home (the other remote path is a VPN onto the LAN).

Python standard library only. HTTPS on port 18742, LAN-only:
NEVER port-forward 18742 (or UDP 9) from the internet — the gateway is
reachable from outside only via the LAN itself or via a VPN; if remote
access is needed without a VPN, put the gateway behind an authenticated
reverse proxy / Tailscale / WireGuard, never a raw port forward.

Endpoints (all responses carry ``X-MyControl-Version: 19.1``):
  GET  /api/v1/health   no auth   -> {"status": "ok", "version": "19.1", ...}
  GET  /api/v1/status   HMAC auth -> probe of registered desktops:
                         {"desktops": [{"name", "mac", "probe":
                         "reachable|arp_seen|unseen", "ip", "last_seen"}]}
                         The probe NEVER claims a power state beyond
                         what ping/ARP actually observed.
  POST /api/v1/wake     HMAC auth, body {"mac", "broadcast"?}
                         -> {"accepted": true, "packets_sent": n}
                         "accepted" means packets were SENT on the LAN,
                         NOT that the PC woke. The phone must poll the
                         agent afterwards; on timeout the state is
                         "unknown" (see shared/power_protocol.py).

Auth is identical to the Windows agent (PROTOCOL.md): pairing secret
per device_id, ``Authorization: Bearer <device_id>`` +
``X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>``,
skew <= 300 s, nonce replay rejected. Missing/invalid auth -> 401,
no action, audit entry ``auth_failed``.

Config: config.json next to this file (see config.example.json):
registered desktops (name, mac, broadcast, ip, last_seen) and
paired_devices {device_id: secret}. Audit: JSONL audit.log next to
this file. Self-signed TLS cert (cert.pem / key.pem) is generated on
first run with openssl; if openssl is absent, the server refuses to
start in cleartext rather than silently serving HTTP.
"""

import argparse
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "shared"))

from power_protocol import (  # noqa: E402
    VERSION,
    audit_entry,
    build_magic_packet,  # noqa: F401  (re-exported for tests/callers)
    parse_mac,
    send_magic_packet,
    verify_request,
)

DEFAULT_PORT = 18742
HERE = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def default_config_path():
    return os.path.join(HERE, "config.json")


def load_config(path):
    """Load config.json; create a minimal one from the example if absent."""
    if not os.path.exists(path):
        example = os.path.join(HERE, "config.example.json")
        if os.path.exists(example):
            with open(example, encoding="utf-8") as fh:
                cfg = json.load(fh)
        else:
            cfg = {"host": "0.0.0.0", "port": DEFAULT_PORT,
                   "desktops": [], "paired_devices": {}}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
            fh.write("\n")
        return cfg
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save_config(path, cfg):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# TLS cert (self-signed, generated on first run)
# ---------------------------------------------------------------------------

def ensure_cert(cert_file, key_file):
    """Generate a self-signed cert with openssl if either file is missing.

    Returns (cert_file, key_file). Raises RuntimeError if openssl is
    unavailable or generation fails — the gateway will not serve HTTP.
    """
    if os.path.exists(cert_file) and os.path.exists(key_file):
        return cert_file, key_file
    proc = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", key_file, "-out", cert_file, "-days", "825",
         "-nodes", "-subj", "/CN=mycontrol-wol"],
        capture_output=True, text=True, timeout=120)
    if proc.returncode != 0 or not os.path.exists(cert_file):
        raise RuntimeError("failed to generate self-signed certificate "
                           "(openssl required): %s" % proc.stderr.strip())
    os.chmod(key_file, 0o600)
    return cert_file, key_file


# ---------------------------------------------------------------------------
# Probing: ping + ARP (never claims a power state beyond what it saw)
# ---------------------------------------------------------------------------

_MAC_RE = re.compile(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}")


def _arp_macs():
    """MAC addresses currently in the LAN ARP/neighbour table (lowercase)."""
    macs = set()
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    macs.add(parts[3].lower().replace("-", ":"))
    except OSError:
        pass
    try:
        proc = subprocess.run(["ip", "neigh", "show"], capture_output=True,
                              text=True, timeout=5)
        for match in _MAC_RE.finditer(proc.stdout.lower()):
            macs.add(match.group(0).replace("-", ":"))
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True,
                              text=True, timeout=5)
        for match in _MAC_RE.finditer(proc.stdout.lower()):
            macs.add(match.group(0).replace("-", ":"))
    except (OSError, subprocess.SubprocessError):
        pass
    return macs


def _ping_ok(ip, timeout_s=1):
    if not ip:
        return False
    try:
        proc = subprocess.run(["ping", "-c", "1", "-W", str(timeout_s), ip],
                              capture_output=True, timeout=timeout_s + 2)
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def probe_desktop(desktop):
    """Probe one registered desktop.

    Returns "reachable" (ping answered), "arp_seen" (MAC in the ARP /
    neighbour table but no ping reply — NIC may be awake in a low-power
    state, or the entry is stale), or "unseen" (neither). This is a
    network observation, NOT a power state: "arp_seen" does not mean
    "on", and "unseen" does not mean "off".
    """
    mac = str(desktop.get("mac", "")).lower().replace("-", ":")
    ip = desktop.get("ip")
    if ip and _ping_ok(ip):
        return "reachable"
    if mac and mac in _arp_macs():
        return "arp_seen"
    return "unseen"


# ---------------------------------------------------------------------------
# Gateway state (shared by handler instances)
# ---------------------------------------------------------------------------

class Gateway:
    def __init__(self, config_path):
        self.config_path = os.path.abspath(config_path)
        self.base_dir = os.path.dirname(self.config_path)
        self.cfg = load_config(self.config_path)
        self.seen_nonces = {}          # nonce -> timestamp (replay store)
        self.lock = threading.Lock()
        self.audit_path = os.path.join(self.base_dir, "audit.log")

    @property
    def host(self):
        return self.cfg.get("host", "0.0.0.0")

    @property
    def port(self):
        return int(self.cfg.get("port", DEFAULT_PORT))

    @property
    def wol_ports(self):
        ports = self.cfg.get("wol_ports", [9, 7])
        return tuple(int(p) for p in ports)

    def paired_secret(self, device_id):
        return (self.cfg.get("paired_devices") or {}).get(device_id)

    def find_desktop(self, mac_bytes):
        mac = mac_bytes.hex(":").lower()
        for desktop in self.cfg.get("desktops", []):
            try:
                if parse_mac(desktop.get("mac", "")).hex(":").lower() == mac:
                    return desktop
            except ValueError:
                continue
        return None

    def audit(self, device_id, actor, action, target, result, detail="", ip=""):
        entry = audit_entry(device_id, actor, action, target, result, detail, ip)
        with self.lock:
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        return entry

    def record_wake_attempt(self, desktop):
        """Record a wake attempt WITHOUT touching last_seen.

        last_seen means "last verified online"; a wake attempt is not
        evidence the PC is online, so it gets its own field.
        """
        if desktop is None:
            return
        desktop["last_wake_attempt"] = utc_now()
        with self.lock:
            save_config(self.config_path, self.cfg)

    def wake(self, mac, broadcast=None):
        """Send the Magic Packet. Returns packets_sent (int).

        Broadcast precedence: explicit request value, else the
        registered desktop's configured broadcast, else the shared
        library's defaults (255.255.255.255 + subnet directed).
        """
        mac_bytes = parse_mac(mac)
        desktop = self.find_desktop(mac_bytes)
        effective_broadcast = broadcast or (desktop or {}).get("broadcast")
        sent = send_magic_packet(mac_bytes, broadcast=effective_broadcast,
                                 ports=self.wol_ports)
        self.record_wake_attempt(desktop)
        return sent


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

def make_handler(gateway):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        # -- helpers ------------------------------------------------------
        def log_message(self, fmt, *args):  # keep stdout quiet
            pass

        def _send_json(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-MyControl-Version", VERSION)
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self):
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length else b""

        def _device_id(self):
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                return auth[len("Bearer "):].strip()
            return ""

        def _authenticate(self, method, path, body):
            """Returns (device_id, secret) on success, else (None, None)
            after writing a 401 + an auth_failed audit entry."""
            device_id = self._device_id()
            secret = gateway.paired_secret(device_id) if device_id else None
            if not secret:
                gateway.audit(device_id or "unknown", "android", "auth_failed",
                              "gateway", "rejected",
                              "unknown device or missing Authorization",
                              self.client_address[0])
                self._send_json(401, {"error": "unauthorized"})
                return None, None
            headers = dict(self.headers.items())
            if not verify_request(secret, headers, method, path, body,
                                  gateway.seen_nonces):
                gateway.audit(device_id, "android", "auth_failed", "gateway",
                              "rejected", "bad signature, expired timestamp "
                              "or replayed nonce", self.client_address[0])
                self._send_json(401, {"error": "unauthorized"})
                return None, None
            return device_id, secret

        # -- routes -------------------------------------------------------
        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == "/api/v1/health":
                self._send_json(200, {"status": "ok", "version": VERSION,
                                      "service": "mycontrol-wol"})
                return
            if path == "/api/v1/status":
                device_id, _secret = self._authenticate("GET", "/api/v1/status", b"")
                if device_id is None:
                    return
                query = parse_qs(parsed.query)
                mac_filter = (query.get("mac") or [None])[0]
                desktops = []
                for desktop in gateway.cfg.get("desktops", []):
                    if mac_filter:
                        try:
                            if parse_mac(desktop.get("mac", "")).hex() != \
                                    parse_mac(mac_filter).hex():
                                continue
                        except ValueError:
                            continue
                    desktops.append({
                        "name": desktop.get("name"),
                        "mac": desktop.get("mac"),
                        "ip": desktop.get("ip"),
                        "probe": probe_desktop(desktop),
                        "last_seen": desktop.get("last_seen"),
                    })
                self._send_json(200, {"desktops": desktops})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path != "/api/v1/wake":
                self._send_json(404, {"error": "not_found"})
                return
            body = self._read_body()
            device_id, _secret = self._authenticate("POST", "/api/v1/wake", body)
            if device_id is None:
                return
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(data, dict):
                    raise ValueError("body must be a JSON object")
                mac = data.get("mac")
                if not mac:
                    raise ValueError("missing 'mac'")
                mac_bytes = parse_mac(mac)  # raises ValueError if invalid
                broadcast = data.get("broadcast")
                if broadcast is not None and not isinstance(broadcast, str):
                    raise ValueError("'broadcast' must be a string")
            except (ValueError, UnicodeDecodeError) as exc:
                gateway.audit(device_id, "android", "wake", "gateway",
                              "rejected", "invalid request: %s" % exc,
                              self.client_address[0])
                self._send_json(400, {"error": "invalid_request", "detail": str(exc)})
                return
            try:
                sent = gateway.wake(mac_bytes, broadcast=broadcast)
            except Exception as exc:  # noqa: BLE001 - report, don't crash
                gateway.audit(device_id, "android", "wake",
                              mac_bytes.hex(":"), "failed", str(exc),
                              self.client_address[0])
                self._send_json(500, {"error": "wake_failed", "detail": str(exc)})
                return
            desktop = gateway.find_desktop(mac_bytes)
            target = (desktop or {}).get("name") or mac_bytes.hex(":")
            if sent == 0:
                # Honesty rule: "accepted" means packets were sent. If
                # the OS refused every send (firewall, sandbox, bad
                # interface), that is a failure, not an accepted wake.
                gateway.audit(device_id, "android", "wake", target, "failed",
                              "no magic packets could be sent (0 packets)",
                              self.client_address[0])
                self._send_json(500, {"error": "wake_failed",
                                      "detail": "no magic packets could be sent"})
                return
            gateway.audit(device_id, "android", "wake", target, "accepted",
                          "magic packet sent, packets_sent=%d" % sent,
                          self.client_address[0])
            # "accepted" = packets sent on the LAN, NOT "PC is awake".
            self._send_json(200, {"accepted": True, "packets_sent": sent})

    return Handler


# ---------------------------------------------------------------------------
# Pairing helper + server entry point
# ---------------------------------------------------------------------------

def add_device(gateway, device_id=None):
    """Generate a pairing credential and store it in config.json.

    Prints the device_id + secret ONCE — the operator copies it into the
    Android app's pairing step. The secret is never printed again and
    never written to the audit log.
    """
    device_id = device_id or str(secrets.token_hex(8) + "-" + secrets.token_hex(4))
    import base64
    secret = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    gateway.cfg.setdefault("paired_devices", {})[device_id] = secret
    save_config(gateway.config_path, gateway.cfg)
    print("device_id: %s" % device_id)
    print("secret:    %s" % secret)
    print("Copy both into the Android app pairing screen, then keep the")
    print("secret private — anyone holding it can wake your desktops.")
    return device_id, secret


def serve(gateway, cert_file=None, key_file=None):
    cert_file = cert_file or os.path.join(gateway.base_dir, "cert.pem")
    key_file = key_file or os.path.join(gateway.base_dir, "key.pem")
    ensure_cert(cert_file, key_file)
    handler = make_handler(gateway)
    server = ThreadingHTTPServer((gateway.host, gateway.port), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print("MyControl WoL gateway %s listening on https://%s:%d (LAN only — "
          "do NOT port-forward this port)" % (VERSION, gateway.host, gateway.port))
    print("Registered desktops: %d, paired devices: %d"
          % (len(gateway.cfg.get("desktops", [])),
             len(gateway.cfg.get("paired_devices") or {})))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="MyControl WoL gateway — wakes a powered-off PC on the LAN.")
    parser.add_argument("--config", default=default_config_path(),
                        help="path to config.json (default: %(default)s)")
    parser.add_argument("--host", help="override config host (LAN IP or 0.0.0.0)")
    parser.add_argument("--port", type=int, help="override config port")
    parser.add_argument("--cert", help="TLS certificate file (default: cert.pem)")
    parser.add_argument("--key", help="TLS private key file (default: key.pem)")
    parser.add_argument("--add-device", nargs="?", const="", metavar="DEVICE_ID",
                        help="generate a pairing device_id + secret, store it "
                             "in config.json, print it once, and exit")
    parser.add_argument("--generate-cert", action="store_true",
                        help="generate the self-signed cert and exit")
    args = parser.parse_args(argv)

    gateway = Gateway(args.config)
    if args.host:
        gateway.cfg["host"] = args.host
    if args.port:
        gateway.cfg["port"] = args.port
    if args.generate_cert:
        cert, key = ensure_cert(
            args.cert or os.path.join(gateway.base_dir, "cert.pem"),
            args.key or os.path.join(gateway.base_dir, "key.pem"))
        print("certificate: %s" % cert)
        print("private key: %s" % key)
        return 0
    if args.add_device is not None:
        add_device(gateway, args.add_device or None)
        return 0
    serve(gateway, cert_file=args.cert, key_file=args.key)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
MyControl — Section 19: Desktop Power Management
Windows agent (agent.py)

Python 3.10+ stdlib + ctypes ONLY (no pip dependencies).

HTTPS server on 0.0.0.0:18741 (self-signed cert generated on first run via
openssl when available; falls back to plain HTTP on the LAN with a loud
warning when openssl/cert generation is unavailable).

Implements the binding protocol in ../PROTOCOL.md exactly:
  GET  /api/v1/status         -> desktop status (authenticated)
  POST /api/v1/power          -> shutdown/restart/sleep/hibernate/lock/
                                 force_shutdown (authenticated)
  GET  /api/v1/power/history  -> last 50 audit entries, newest first
  POST /api/v1/pair           -> exchange a one-time 6-digit pairing code
                                 for device_id + secret
  GET/POST /api/v1/local/pairing-code -> loopback-only, for the Tkinter GUI

Auth (identical on all three MyControl parts):
  Authorization: Bearer <device_id>
  X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>
  HMAC key = pairing secret; message =
    device_id + "\\n" + timestamp + "\\n" + nonce + "\\n" + METHOD + "\\n"
    + path + "\\n" + sha256_hex(body)
  Timestamp skew > 300 s rejected; nonce reuse within 10 min rejected.
  Missing/invalid auth -> 401, no action, audit entry `auth_failed`.

Power execution (real calls, no simulation):
  shutdown       shutdown /s /t 0
  restart        shutdown /r /t 0
  sleep          powrprof.SetSuspendState(False, True, False)
  hibernate      powrprof.SetSuspendState(True, False, False)
  lock           user32.LockWorkStation()
  force_shutdown shutdown /s /f /t 0  (only under the force gate)

Modes:
  --dry-run   print the exact OS command instead of executing it
              (safe testing on any machine; this is the default)
  --execute   actually perform the power action (Windows only)

Usage:
  python3 agent.py [--dry-run | --execute] [--port 18741]
                   [--data-dir DIR] [--plain-http] [--host 0.0.0.0]
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

VERSION = "19.1"
DEFAULT_PORT = 18741
MAX_SKEW_SECONDS = 300          # HMAC timestamp skew tolerance
NONCE_WINDOW_SECONDS = 600      # nonce replay cache window (10 min)
PAIRING_CODE_TTL_SECONDS = 300  # 6-digit code expires in 5 min
GRACEFUL_WINDOW_SECONDS = 300   # force gate: graceful attempt in last 5 min
HISTORY_LIMIT = 50

POWER_STATES = ("online", "offline", "sleeping", "waking_up",
                "shutting_down", "unknown")

# action -> resulting power_state reported in the success payload
ACTION_STATES = {
    "shutdown": "shutting_down",
    "restart": "shutting_down",
    "sleep": "sleeping",
    "hibernate": "sleeping",
    "lock": "online",
    "force_shutdown": "shutting_down",
}

ACTIONS = tuple(ACTION_STATES)
CONFIRM_REQUIRED = ("shutdown", "restart", "force_shutdown")


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def utcnow_iso() -> str:
    """ISO-8601 UTC timestamp, e.g. 2026-12-04T04:01:46Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def default_data_dir() -> str:
    """%APPDATA%\\MyControl on Windows, ~/.mycontrol elsewhere (dev/test)."""
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "MyControl")
    return os.path.join(os.path.expanduser("~"), ".mycontrol")


def is_windows() -> bool:
    return os.name == "nt" or platform.system() == "Windows"


# --------------------------------------------------------------------------
# MAC address / Wake-on-LAN helpers (protocol-identical everywhere)
# --------------------------------------------------------------------------

_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{12}$")


def parse_mac(mac: str) -> bytes:
    """Accept AA:BB:CC:DD:EE:FF, AA-BB-... or bare hex; validate 6 bytes."""
    mac = mac.strip()
    if not _MAC_RE.match(mac):
        raise ValueError(f"invalid MAC address: {mac!r}")
    hexpart = re.sub(r"[^0-9A-Fa-f]", "", mac)
    return bytes.fromhex(hexpart)


def format_mac(mac_bytes: bytes) -> str:
    return ":".join(f"{b:02X}" for b in mac_bytes)


def build_magic_packet(mac_bytes: bytes) -> bytes:
    """6 x 0xFF followed by 16 x the 6 MAC bytes = 102 bytes."""
    if len(mac_bytes) != 6:
        raise ValueError("MAC must be exactly 6 bytes")
    return b"\xff" * 6 + mac_bytes * 16


_VIRTUAL_PREFIXES = ("veth", "docker", "virbr", "vmnet", "vboxnet", "wsl",
                     "tailscale", "tun", "tap", "br-", "flannel", "cni")


def _is_virtual_iface(name: str) -> bool:
    lname = name.lower()
    return lname.startswith(_VIRTUAL_PREFIXES) or "virtual" in lname


def detect_primary_mac() -> tuple[str | None, bool]:
    """Return (mac, wol_available).

    First non-loopback, non-virtual Ethernet adapter. On Linux this reads
    /sys/class/net (physical adapters have a `device` symlink); on Windows
    it parses `getmac /v /fo csv`. Falls back to uuid.getnode() when no
    adapter enumeration works (wol_available=False then).
    """
    system = platform.system()
    if system == "Linux":
        try:
            netdir = "/sys/class/net"
            for name in sorted(os.listdir(netdir)):
                if name == "lo" or _is_virtual_iface(name):
                    continue
                addr_path = os.path.join(netdir, name, "address")
                try:
                    with open(addr_path) as fh:
                        mac = fh.read().strip()
                except OSError:
                    continue
                if not mac or mac == "00:00:00:00:00:00":
                    continue
                physical = os.path.exists(os.path.join(netdir, name, "device"))
                wakeup = None
                try:
                    with open(os.path.join(netdir, name, "device",
                                           "power", "wakeup")) as fh:
                        wakeup = fh.read().strip()
                except OSError:
                    pass
                # Prefer a physical adapter; record the first usable one.
                if physical:
                    wol = wakeup != "disabled"
                    return mac.upper(), bool(wol)
            # No physical adapter found: fall back to any non-virtual one.
            for name in sorted(os.listdir(netdir)):
                if name == "lo" or _is_virtual_iface(name):
                    continue
                try:
                    with open(os.path.join(netdir, name, "address")) as fh:
                        mac = fh.read().strip()
                except OSError:
                    continue
                if mac and mac != "00:00:00:00:00:00":
                    return mac.upper(), False
        except OSError:
            pass
    elif system == "Windows":
        try:
            out = subprocess.run(
                ["getmac", "/v", "/fo", "csv"], capture_output=True,
                text=True, timeout=10, check=False)
            for line in out.stdout.splitlines():
                # CSV: "Connection Name","Network Adapter","Physical Address","Transport Name"
                parts = [p.strip().strip('"') for p in line.split('","')]
                if len(parts) >= 3 and _MAC_RE.match(parts[2] or ""):
                    conn = parts[0].lower()
                    if "ethernet" in conn or "lan" in conn:
                        return parts[2].upper(), True
            for line in out.stdout.splitlines():
                parts = [p.strip().strip('"') for p in line.split('","')]
                if len(parts) >= 3 and _MAC_RE.match(parts[2] or ""):
                    return parts[2].upper(), False
        except (OSError, subprocess.SubprocessError):
            pass
    # Last resort: uuid.getnode() (may be a random locally-administered MAC).
    node = uuid.getnode()
    mac = ":".join(f"{(node >> (8 * i)) & 0xFF:02X}" for i in range(5, -1, -1))
    return mac, False


def local_ip() -> str:
    """Best-effort primary LAN IP (no traffic is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


# --------------------------------------------------------------------------
# Hibernation check
# --------------------------------------------------------------------------

def hibernate_enabled() -> bool:
    """True when the OS reports hibernation available/enabled.

    Windows: `powercfg /a` — hibernation off prints a line like
    "Hibernation has not been enabled" / lists Hibernate as unavailable.
    Non-Windows dev machines: False unless MYCONTROL_HIBERNATE_ENABLED=1
    (lets the enabled path be exercised in tests).
    """
    if os.environ.get("MYCONTROL_HIBERNATE_ENABLED") == "1":
        return True
    if not is_windows():
        return False
    try:
        out = subprocess.run(["powercfg", "/a"], capture_output=True,
                             text=True, timeout=15, check=False)
        text = (out.stdout + out.stderr).lower()
        if "hibernation has not been enabled" in text:
            return False
        if "hibernate" in text and "not available" in text:
            return False
        return "hibernate" in text
    except (OSError, subprocess.SubprocessError):
        return False


# --------------------------------------------------------------------------
# The agent
# --------------------------------------------------------------------------

class Agent:
    def __init__(self, data_dir: str | None = None, dry_run: bool = True,
                 port: int = DEFAULT_PORT, host: str = "0.0.0.0"):
        self.data_dir = data_dir or os.environ.get("MYCONTROL_DATA_DIR") \
            or default_data_dir()
        os.makedirs(self.data_dir, exist_ok=True)
        self.dry_run = dry_run
        self.port = port
        self.host = host
        self.desktop_name = platform.node() or socket.gethostname()
        self.mac, self.wol_available = detect_primary_mac()
        self._paired_path = os.path.join(self.data_dir, "paired_devices.json")
        self._audit_path = os.path.join(self.data_dir, "audit.log")
        self._code_path = os.path.join(self.data_dir, "pairing_code.json")
        self._paired: dict[str, str] = self._load_paired()
        self._nonces: dict[str, float] = {}   # nonce -> first-seen unix time
        self._nonce_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._last_graceful_attempt: float | None = None
        self._pairing_code: str | None = None
        self._pairing_expires: float = 0.0
        self._httpd: ThreadingHTTPServer | None = None
        self._mdns_thread: threading.Thread | None = None
        self._generate_pairing_code()

    # -- persistence ------------------------------------------------------

    def _load_paired(self) -> dict[str, str]:
        try:
            with open(self._paired_path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items()}
        except (OSError, ValueError):
            pass
        return {}

    def _save_paired(self) -> None:
        tmp = self._paired_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._paired, fh, indent=2)
        os.replace(tmp, self._paired_path)
        if os.name != "nt":
            try:
                os.chmod(self._paired_path, 0o600)
            except OSError:
                pass

    # -- audit ------------------------------------------------------------

    def audit(self, device_id: str | None, actor: str, action: str,
              target: str, result: str, detail: str = "",
              ip: str = "") -> dict:
        """Append one JSONL audit entry. Never log secrets/HMACs/codes."""
        entry = {
            "ts": utcnow_iso(),
            "device_id": device_id or "",
            "actor": actor,
            "action": action,
            "target": target,
            "result": result,
            "detail": detail,
            "ip": ip,
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._audit_lock:
            with open(self._audit_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return entry

    def history(self, limit: int = HISTORY_LIMIT) -> list[dict]:
        entries: list[dict] = []
        try:
            with open(self._audit_path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entries.append(json.loads(line))
                    except ValueError:
                        continue
        except OSError:
            pass
        return entries[-limit:][::-1]  # newest first

    # -- pairing ----------------------------------------------------------

    def _generate_pairing_code(self) -> str:
        """Generate (and persist for the GUI) a fresh 6-digit one-time code."""
        self._pairing_code = f"{secrets.randbelow(900000) + 100000:06d}"
        self._pairing_expires = time.time() + PAIRING_CODE_TTL_SECONDS
        try:
            with open(self._code_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "code": self._pairing_code,
                    "expires_at": utcnow_iso(),
                    "expires_unix": self._pairing_expires,
                }, fh)
            if os.name != "nt":
                os.chmod(self._code_path, 0o600)
        except OSError:
            pass
        return self._pairing_code

    def current_pairing_code(self) -> tuple[str | None, float]:
        if self._pairing_code and time.time() < self._pairing_expires:
            return self._pairing_code, self._pairing_expires
        return None, self._pairing_expires

    def pair(self, code: str) -> tuple[dict | None, str]:
        """Exchange a pairing code for device_id + secret. Single use."""
        code = (code or "").strip()
        if not self._pairing_code or time.time() >= self._pairing_expires:
            return None, "code_expired"
        if not secrets.compare_digest(code, self._pairing_code):
            return None, "code_invalid"
        # Single use: invalidate immediately.
        self._pairing_code = None
        self._pairing_expires = 0.0
        try:
            os.remove(self._code_path)
        except OSError:
            pass
        device_id = str(uuid.uuid4())
        secret = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
        self._paired[device_id] = secret
        self._save_paired()
        self.audit(device_id, "pairing", "pair", self.desktop_name,
                   "accepted", "device paired")
        return {"device_id": device_id, "secret": secret}, "ok"

    # -- HMAC auth --------------------------------------------------------

    def sign_message(self, device_id: str, timestamp: str, nonce: str,
                     method: str, path: str, body: bytes) -> str:
        """Reference signer (same formula the Android client uses)."""
        secret = self._paired[device_id]
        msg = "\n".join([device_id, timestamp, nonce, method, path,
                         sha256_hex(body)])
        return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()

    def verify_auth(self, headers, method: str, path: str,
                    body: bytes) -> tuple[str | None, str | None]:
        """Return (device_id, error). error None means authenticated."""
        auth = headers.get("Authorization", "") or ""
        if not auth.startswith("Bearer "):
            return None, "missing_authorization"
        device_id = auth[len("Bearer "):].strip()
        secret = self._paired.get(device_id)
        if not secret:
            return None, "unknown_device"
        sig = headers.get("X-MyControl-Signature", "") or ""
        parts = sig.split(":")
        if len(parts) != 3:
            return None, "malformed_signature"
        timestamp_s, nonce, provided = parts
        try:
            timestamp = int(timestamp_s)
        except ValueError:
            return None, "malformed_signature"
        if abs(time.time() - timestamp) > MAX_SKEW_SECONDS:
            return None, "timestamp_skew"
        now = time.time()
        with self._nonce_lock:
            seen_at = self._nonces.get(nonce)
            if seen_at is not None and now - seen_at < NONCE_WINDOW_SECONDS:
                return None, "nonce_replay"
            # Prune stale nonces.
            self._nonces = {n: t for n, t in self._nonces.items()
                            if now - t < NONCE_WINDOW_SECONDS}
            self._nonces[nonce] = now
        msg = "\n".join([device_id, timestamp_s, nonce, method, path,
                         sha256_hex(body)])
        expected = hmac.new(secret.encode(), msg.encode(),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided, expected):
            return None, "bad_signature"
        return device_id, None

    # -- power execution ---------------------------------------------------

    def power_command(self, action: str) -> str:
        """The exact OS command / call issued for an action (dry-run text)."""
        return {
            "shutdown": "shutdown /s /t 0",
            "restart": "shutdown /r /t 0",
            "sleep": "powrprof.SetSuspendState(False, True, False)",
            "hibernate": "powrprof.SetSuspendState(True, False, False)",
            "lock": "user32.LockWorkStation()",
            "force_shutdown": "shutdown /s /f /t 0",
        }[action]

    def _execute_real(self, action: str) -> tuple[bool, str]:
        """Actually perform the power action. Windows only."""
        if not is_windows():
            return False, "real power execution is Windows-only"
        try:
            if action in ("shutdown", "restart", "force_shutdown"):
                args = {"shutdown": ["/s", "/t", "0"],
                        "restart": ["/r", "/t", "0"],
                        "force_shutdown": ["/s", "/f", "/t", "0"]}[action]
                proc = subprocess.run(["shutdown", *args], capture_output=True,
                                      text=True, timeout=30, check=False)
                return proc.returncode == 0, \
                    f"shutdown.exe exit={proc.returncode}"
            if action in ("sleep", "hibernate"):
                hibernate = action == "hibernate"
                ok = ctypes.windll.powrprof.SetSuspendState(
                    hibernate, True, False)
                return bool(ok), f"SetSuspendState returned {ok}"
            if action == "lock":
                ok = ctypes.windll.user32.LockWorkStation()
                return bool(ok), f"LockWorkStation returned {ok}"
        except (OSError, subprocess.SubprocessError, ctypes.WinError) as exc:
            return False, f"{type(exc).__name__}: {exc}"
        return False, "unknown action"

    def execute_power(self, action: str, device_id: str | None,
                      actor: str, ip: str) -> tuple[bool, str, str]:
        """Issue the OS call (or print it in dry-run).

        Returns (ok, detail, command). Runs in a short delayed thread so the
        HTTP response is delivered before the machine sleeps/shuts down.
        """
        command = self.power_command(action)

        def _run() -> None:
            if self.dry_run:
                print(f"[dry-run] would execute: {command}", flush=True)
                self.audit(device_id, actor, action, self.desktop_name,
                           "accepted", f"dry-run: {command}", ip)
                return
            ok, detail = self._execute_real(action)
            self.audit(device_id, actor, action, self.desktop_name,
                       "accepted" if ok else "failed",
                       f"{command} -> {detail}", ip)

        threading.Timer(0.5, _run).start()
        return True, command, command

    # -- power request handling --------------------------------------------

    def handle_power(self, body: dict, device_id: str,
                     ip: str) -> tuple[int, dict]:
        """Validate + accept a power request. Returns (http_status, payload)."""
        action = body.get("action")
        if action not in ACTIONS:
            self.audit(device_id, device_id, "power", self.desktop_name,
                       "rejected", f"unknown action: {action!r}", ip)
            return 400, {"error": "unknown_action", "action": action}

        if action in CONFIRM_REQUIRED and body.get("confirm") is not True:
            self.audit(device_id, device_id, action, self.desktop_name,
                       "rejected", "confirm=true required", ip)
            return 400, {"error": "confirm_required",
                         "detail": f"{action} requires confirm: true"}

        if action == "hibernate" and not hibernate_enabled():
            self.audit(device_id, device_id, action, self.desktop_name,
                       "rejected", "hibernation disabled (powercfg)", ip)
            return 409, {"error": "hibernate_disabled",
                         "detail": "Hibernation is disabled on this PC. "
                                   "Enable it with: powercfg /hibernate on "
                                   "(run as administrator)."}

        if action == "force_shutdown":
            if body.get("force") is not True:
                self.audit(device_id, device_id, action, self.desktop_name,
                           "rejected", "force=true required", ip)
                return 400, {"error": "force_required",
                             "detail": "force_shutdown requires force: true"}
            if not body.get("reason"):
                self.audit(device_id, device_id, action, self.desktop_name,
                           "rejected", "reason required", ip)
                return 400, {"error": "reason_required",
                             "detail": "force_shutdown requires a non-empty "
                                       "reason"}
            if body.get("require_reauth") is not True:
                self.audit(device_id, device_id, action, self.desktop_name,
                           "rejected", "require_reauth=true required", ip)
                return 400, {"error": "reauth_required",
                             "detail": "force_shutdown requires "
                                       "require_reauth: true"}
            last = self._last_graceful_attempt
            if last is None or time.time() - last > GRACEFUL_WINDOW_SECONDS:
                self.audit(device_id, device_id, action, self.desktop_name,
                           "rejected",
                           "no graceful shutdown/restart in last 5 min", ip)
                return 409, {"error": "graceful_first",
                             "detail": "Force shutdown is only allowed after "
                                       "a graceful shutdown/restart was "
                                       "attempted in the last 5 minutes and "
                                       "did not take effect. Issue a graceful "
                                       "shutdown or restart first."}

        if action in ("shutdown", "restart"):
            self._last_graceful_attempt = time.time()

        ok, detail, command = self.execute_power(
            action, device_id, device_id, ip)
        state = ACTION_STATES[action]
        self.audit(device_id, device_id, action, self.desktop_name,
                   "accepted",
                   f"{command} | reason={body.get('reason', '')}".strip(),
                   ip)
        return 200, {"accepted": True, "action": action, "state": state,
                     "effective_at": utcnow_iso(),
                     "detail": detail if self.dry_run else
                     "OS call issued; poll /status to verify the end state"}

    # -- status -------------------------------------------------------------

    def status_payload(self) -> dict:
        return {
            "desktop_name": self.desktop_name,
            "power_state": "online",
            "state": "online",
            "verified": True,
            "basis": "heartbeat",
            "last_seen": utcnow_iso(),
            "wol_available": bool(self.wol_available),
            "mac": self.mac,
            "ip": local_ip(),
            "version": VERSION,
        }

    # -- TLS cert -----------------------------------------------------------

    def ensure_cert(self) -> tuple[str | None, str | None]:
        """Generate a self-signed cert with openssl if missing.

        Returns (cert_path, key_path) or (None, None) when generation is
        unavailable — the server then falls back to plain HTTP with a loud
        warning (LAN only; never expose the port publicly).
        """
        cert = os.path.join(self.data_dir, "cert.pem")
        key = os.path.join(self.data_dir, "key.pem")
        if os.path.exists(cert) and os.path.exists(key):
            return cert, key
        try:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", key, "-out", cert, "-days", "3650", "-nodes",
                 "-subj", "/CN=MyControl"], check=True, capture_output=True,
                timeout=60)
            if os.name != "nt":
                os.chmod(key, 0o600)
            print(f"[agent] self-signed certificate generated: {cert}",
                  flush=True)
            return cert, key
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[agent] WARNING: could not generate TLS certificate "
                  f"({exc}); falling back to plain HTTP on the LAN. "
                  f"Do NOT expose port {self.port} to the internet.",
                  flush=True)
            return None, None

    # -- mDNS advertisement -------------------------------------------------

    def _mdns_responder(self) -> None:
        """Best-effort mDNS advertisement of _mycontrol._tcp (stdlib only).

        Answers PTR queries for _mycontrol._tcp.local with SRV/TXT/A
        records. If the socket cannot be bound (e.g. port 5353 unavailable)
        this logs a warning and the agent keeps running — discovery then
        relies on manual IP entry (see README.md).
        """
        service = "_mycontrol._tcp.local"
        instance = f"{self.desktop_name}._mycontrol._tcp.local"
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                                 socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("224.0.0.251", 5353))
            mreq = struct.pack("4s4s", socket.inet_aton("224.0.0.251"),
                               socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.settimeout(1.0)
        except OSError as exc:
            print(f"[agent] mDNS unavailable ({exc}); discovery via manual "
                  f"IP entry only.", flush=True)
            return
        print("[agent] mDNS advertising _mycontrol._tcp.local", flush=True)
        while True:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                resp = self._mdns_response(data, service, instance)
            except Exception:
                continue
            if resp:
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass

    @staticmethod
    def _dns_name(data: bytes, off: int) -> tuple[str, int]:
        labels, jumped = [], False
        end = off
        while True:
            ln = data[off]
            if ln == 0:
                off += 1
                if not jumped:
                    end = off
                break
            if ln & 0xC0 == 0xC0:
                ptr = ((ln & 0x3F) << 8) | data[off + 1]
                if not jumped:
                    end = off + 2
                off = ptr
                jumped = True
                continue
            off += 1
            labels.append(data[off:off + ln].decode("utf-8", "replace"))
            off += ln
        return ".".join(labels), end

    def _mdns_response(self, data: bytes, service: str,
                       instance: str) -> bytes | None:
        if len(data) < 12:
            return None
        tid, flags, qd, _, _, _ = struct.unpack(">HHHHHH", data[:12])
        if qd < 1:
            return None
        off = 12
        qname, off = self._dns_name(data, off)
        if off + 4 > len(data):
            return None
        qtype, _qclass = struct.unpack(">HH", data[off:off + 4])
        if qname.rstrip(".").lower() != service.rstrip(".").lower():
            return None
        if qtype not in (12, 33, 16, 255):  # PTR, SRV, TXT, ANY
            return None
        ip = local_ip()

        def name_bytes(name: str) -> bytes:
            out = b""
            for part in name.rstrip(".").split("."):
                out += bytes([len(part)]) + part.encode()
            return out + b"\x00"

        def rr(name: str, rtype: int, rdata: bytes, ttl: int = 120) -> bytes:
            return (name_bytes(name) + struct.pack(">HHIH", rtype, 1, ttl,
                                                  len(rdata)) + rdata)

        answers = b""
        if qtype in (12, 255):
            answers += rr(service, 12, name_bytes(instance))
        if qtype in (33, 255):
            answers += rr(instance, 33, struct.pack(">HHH", 0, 0, self.port)
                          + name_bytes(f"{self.desktop_name}.local"))
        if qtype in (16, 255):
            txt = b"\x0bversion=19.1"
            answers += rr(instance, 16, txt)
        if qtype in (1, 255):
            answers += rr(f"{self.desktop_name}.local", 1,
                          socket.inet_aton(ip))
        if not answers:
            return None
        ancount = (1 if qtype in (12, 255) else 0) \
            + (1 if qtype in (33, 255) else 0) \
            + (1 if qtype in (16, 255) else 0) \
            + (1 if qtype in (1, 255) else 0)
        header = struct.pack(">HHHHHH", tid, 0x8400, 0, ancount, 0, 0)
        question = data[12:off + 4]
        return header + question + answers

    # -- server -------------------------------------------------------------

    def serve(self, plain_http: bool = False) -> None:
        handler = _make_handler(self)
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self._httpd.daemon_threads = True
        use_tls = False
        if not plain_http:
            cert, key = self.ensure_cert()
            if cert and key:
                import ssl
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                self._httpd.socket = ctx.wrap_socket(self._httpd.socket,
                                                     server_side=True)
                use_tls = True
        scheme = "https" if use_tls else "http"
        self.tls_active = use_tls
        self.scheme = scheme
        # Record the real serving mode so the GUI (same or another process)
        # can show it honestly instead of assuming TLS.
        try:
            with open(os.path.join(self.data_dir, "server_status.json"),
                      "w", encoding="utf-8") as f:
                json.dump({"scheme": scheme, "tls": use_tls,
                           "port": self.port,
                           "dry_run": self.dry_run,
                           "updated": utcnow_iso()}, f)
        except OSError:
            pass
        print(f"[agent] MyControl agent v{VERSION} on "
              f"{scheme}://{self.host}:{self.port} "
              f"({'dry-run' if self.dry_run else 'EXECUTE'} mode)",
              flush=True)
        print(f"[agent] desktop={self.desktop_name} mac={self.mac} "
              f"wol_available={self.wol_available} data_dir={self.data_dir}",
              flush=True)
        if not use_tls:
            print("[agent] WARNING: plain HTTP — LAN only, never expose "
                  f"port {self.port} to the public internet.", flush=True)
        self._mdns_thread = threading.Thread(target=self._mdns_responder,
                                             daemon=True)
        self._mdns_thread.start()
        try:
            self._httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self._httpd.server_close()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------

def _make_handler(agent: Agent):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep stdout clean
            pass

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-MyControl-Version", VERSION)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length > 0 else b""

        def _client_ip(self) -> str:
            return self.client_address[0] if self.client_address else ""

        def _auth_or_401(self, body: bytes):
            device_id, err = agent.verify_auth(
                self.headers, self.command, urlparse(self.path).path, body)
            if err is not None:
                agent.audit(None, "anonymous", "auth", agent.desktop_name,
                            "rejected",
                            f"auth_failed: {err} {self.command} "
                            f"{urlparse(self.path).path}", self._client_ip())
                self._send_json(401, {"error": "unauthorized",
                                      "detail": f"auth_failed: {err}"})
                return None
            return device_id

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/api/v1/status":
                device_id = self._auth_or_401(b"")
                if device_id is None:
                    return
                self._send_json(200, agent.status_payload())
            elif path == "/api/v1/power/history":
                device_id = self._auth_or_401(b"")
                if device_id is None:
                    return
                self._send_json(200, {"history": agent.history()})
            elif path == "/api/v1/local/pairing-code":
                if self._client_ip() not in ("127.0.0.1", "::1"):
                    self._send_json(403, {"error": "loopback_only"})
                    return
                code, expires = agent.current_pairing_code()
                if code is None:
                    code = agent._generate_pairing_code()
                    _, expires = agent.current_pairing_code()
                self._send_json(200, {"code": code,
                                      "expires_at": datetime.fromtimestamp(
                                          expires, tz=timezone.utc
                                      ).strftime("%Y-%m-%dT%H:%M:%SZ")})
            else:
                self._send_json(404, {"error": "not_found", "path": path})

        def do_POST(self):
            path = urlparse(self.path).path
            body = self._read_body()
            if path == "/api/v1/pair":
                try:
                    data = json.loads(body or b"{}")
                except ValueError:
                    self._send_json(400, {"error": "invalid_json"})
                    return
                result, err = agent.pair(str(data.get("pairing_code", "")))
                if result is None:
                    agent.audit(None, "anonymous", "pair",
                                agent.desktop_name, "rejected",
                                f"pairing failed: {err}", self._client_ip())
                    self._send_json(401, {"error": err,
                                          "detail": "pairing code invalid or "
                                                    "expired"})
                    return
                self._send_json(200, result)
                return
            if path == "/api/v1/local/pairing-code":
                if self._client_ip() not in ("127.0.0.1", "::1"):
                    self._send_json(403, {"error": "loopback_only"})
                    return
                code = agent._generate_pairing_code()
                _, expires = agent.current_pairing_code()
                self._send_json(200, {
                    "code": code,
                    "expires_at": datetime.fromtimestamp(
                        expires, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
                return
            if path == "/api/v1/power":
                device_id = self._auth_or_401(body)
                if device_id is None:
                    return
                try:
                    data = json.loads(body or b"{}")
                except ValueError:
                    self._send_json(400, {"error": "invalid_json"})
                    return
                status, payload = agent.handle_power(
                    data, device_id, self._client_ip())
                self._send_json(status, payload)
                return
            self._send_json(404, {"error": "not_found", "path": path})

    return Handler


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        description="MyControl Windows agent — Section 19 power management")
    parser.add_argument("--dry-run", action="store_true", default=True,
                        help="print the OS command instead of executing "
                             "(default; safe testing)")
    parser.add_argument("--execute", action="store_true",
                        help="actually perform power actions (Windows only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--plain-http", action="store_true",
                        help="serve plain HTTP (no TLS); LAN only")
    args = parser.parse_args(argv)
    dry_run = not args.execute
    agent = Agent(data_dir=args.data_dir, dry_run=dry_run,
                  port=args.port, host=args.host)
    agent.serve(plain_http=args.plain_http)
    return 0


if __name__ == "__main__":
    sys.exit(main())

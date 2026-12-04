"""Tests for the MyControl WoL gateway (wol-gateway/gateway.py).

Runnable with plain stdlib (no pytest needed):

    python3 test_gateway.py
    python3 -m unittest discover -s . -p "test_gateway.py" -v

The gateway is started in-process on 127.0.0.1 with a throwaway
self-signed cert (openssl) and a throwaway config, and spoken to over
real HTTPS with an unverified client context. The Magic Packet sender
is monkeypatched to a recording fake for the deterministic assertions
(G6), so the suite passes even in sandboxes that block UDP sends; a
separate real-socket loopback test is included and skips itself when
UDP is blocked (EPERM) — run it on a real host, where it must pass.
"""

import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

import gateway as gw  # noqa: E402
from power_protocol import build_auth_headers, parse_mac  # noqa: E402
from power_protocol import send_magic_packet as real_send_magic_packet  # noqa: E402

MAC = "AA:BB:CC:DD:EE:FF"
DEVICE_ID = "11111111-2222-3333-4444-555555555555"
SECRET = "gateway-test-secret-do-not-use"


def _free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class GatewayTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mycontrol-gw-test-")
        cls.port = _free_port()
        cfg = {
            "host": "127.0.0.1",
            "port": cls.port,
            "wol_ports": [9, 7],
            "desktops": [{"name": "Test-PC", "mac": MAC,
                          "broadcast": "127.0.0.1", "ip": "127.0.0.1",
                          "last_seen": None}],
            "paired_devices": {DEVICE_ID: SECRET},
        }
        cls.config_path = os.path.join(cls.tmp, "config.json")
        with open(cls.config_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        cls.cert = os.path.join(cls.tmp, "cert.pem")
        cls.key = os.path.join(cls.tmp, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048",
             "-keyout", cls.key, "-out", cls.cert, "-days", "1",
             "-nodes", "-subj", "/CN=127.0.0.1"],
            capture_output=True, check=True, timeout=120)
        cls.gateway = gw.Gateway(cls.config_path)
        # Recording fake for the Magic Packet sender (deterministic,
        # no real UDP): records (mac, broadcast, ports), returns 6.
        cls.sent_calls = []
        cls._real_send = gw.send_magic_packet

        def fake_send(mac, broadcast=None, ports=(9, 7), **_kw):
            cls.sent_calls.append({"mac": bytes(mac), "broadcast": broadcast,
                                   "ports": tuple(ports)})
            return 6

        gw.send_magic_packet = fake_send
        handler = gw.make_handler(cls.gateway)
        cls.server = ThreadingHTTPServer(("127.0.0.1", cls.port), handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=cls.cert, keyfile=cls.key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        gw.send_magic_packet = cls._real_send
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        type(self).sent_calls.clear()

    # -- HTTP helpers ----------------------------------------------------
    def _request(self, method, path, body=None, headers=None):
        context = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection("127.0.0.1", self.port,
                                          context=context, timeout=10)
        raw = json.dumps(body).encode() if body is not None else b""
        hdrs = dict(headers or {})
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw if body is not None else None,
                     headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, resp.getheader("X-MyControl-Version"), data

    def _signed(self, method, path, body=None):
        if isinstance(body, (bytes, bytearray)):
            raw = bytes(body)
        elif body is not None:
            raw = json.dumps(body).encode()
        else:
            raw = b""
        return build_auth_headers(SECRET, DEVICE_ID, method, path, raw)

    def _audit_entries(self):
        path = os.path.join(self.tmp, "audit.log")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    # -- tests ------------------------------------------------------------
    def test_health_no_auth(self):
        status, version, data = self._request("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(version, "19.1")
        self.assertEqual(json.loads(data)["status"], "ok")

    def test_authenticated_wake_sends_packet_and_reports_accepted(self):
        """G6 (gateway level): authenticated wake -> packet sent on the
        LAN, response {accepted: true, packets_sent} — accepted means
        packets sent, NOT 'PC is awake' (no power-state claim)."""
        body = {"mac": MAC, "broadcast": "127.0.0.1"}
        status, _v, data = self._request(
            "POST", "/api/v1/wake", body,
            headers=self._signed("POST", "/api/v1/wake", body))
        self.assertEqual(status, 200)
        payload = json.loads(data)
        self.assertTrue(payload["accepted"])
        self.assertEqual(payload["packets_sent"], 6)
        self.assertNotIn("power_state", payload)
        self.assertNotIn("online", json.dumps(payload))
        self.assertEqual(len(self.sent_calls), 1)
        self.assertEqual(self.sent_calls[0]["mac"], parse_mac(MAC))
        self.assertEqual(self.sent_calls[0]["broadcast"], "127.0.0.1")

    def test_wake_uses_registered_broadcast_when_request_omits_it(self):
        body = {"mac": MAC}
        status, _v, data = self._request(
            "POST", "/api/v1/wake", body,
            headers=self._signed("POST", "/api/v1/wake", body))
        self.assertEqual(status, 200)
        self.assertEqual(self.sent_calls[0]["broadcast"], "127.0.0.1")

    def test_wake_does_not_set_last_seen(self):
        """A wake attempt is not evidence the PC is online."""
        body = {"mac": MAC}
        self._request("POST", "/api/v1/wake", body,
                      headers=self._signed("POST", "/api/v1/wake", body))
        with open(self.config_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        desktop = cfg["desktops"][0]
        self.assertIsNone(desktop.get("last_seen"))
        self.assertIn("last_wake_attempt", desktop)

    def test_unauthenticated_wake_is_401_and_sends_nothing(self):
        """G8 (gateway level): no auth -> 401, no packet, audit
        entry auth_failed."""
        before = len(self._audit_entries())
        status, _v, _data = self._request("POST", "/api/v1/wake",
                                          {"mac": MAC})
        self.assertEqual(status, 401)
        self.assertEqual(self.sent_calls, [])
        entries = self._audit_entries()[before:]
        self.assertTrue(any(e["action"] == "auth_failed" and
                            e["result"] == "rejected" for e in entries),
                        "expected an auth_failed audit entry, got %r" % entries)

    def test_tampered_body_wake_is_401_and_sends_nothing(self):
        body = {"mac": MAC}
        headers = self._signed("POST", "/api/v1/wake", body)
        tampered = {"mac": "11:22:33:44:55:66"}
        status, _v, _data = self._request("POST", "/api/v1/wake", tampered,
                                          headers=headers)
        self.assertEqual(status, 401)
        self.assertEqual(self.sent_calls, [])

    def test_replayed_wake_is_401(self):
        body = {"mac": MAC}
        headers = self._signed("POST", "/api/v1/wake", body)
        status, _v, _d = self._request("POST", "/api/v1/wake", body, headers=headers)
        self.assertEqual(status, 200)
        status, _v, _d = self._request("POST", "/api/v1/wake", body, headers=headers)
        self.assertEqual(status, 401)
        self.assertEqual(len(self.sent_calls), 1)

    def test_zero_packets_sent_is_a_failure_not_accepted(self):
        """Honesty: if the OS refused every send (packets_sent would be
        0), the gateway must NOT report accepted:true."""
        real_fake = gw.send_magic_packet
        gw.send_magic_packet = lambda *a, **k: 0
        try:
            body = {"mac": MAC}
            status, _v, data = self._request(
                "POST", "/api/v1/wake", body,
                headers=self._signed("POST", "/api/v1/wake", body))
        finally:
            gw.send_magic_packet = real_fake
        self.assertEqual(status, 500)
        self.assertFalse(json.loads(data).get("accepted", False))
        entries = [e for e in self._audit_entries()
                   if e["action"] == "wake" and e["result"] == "failed"]
        self.assertTrue(entries, "expected a failed wake audit entry")

    def test_invalid_mac_is_400_and_sends_nothing(self):
        body = {"mac": "not-a-mac"}
        status, _v, _data = self._request(
            "POST", "/api/v1/wake", body,
            headers=self._signed("POST", "/api/v1/wake", body))
        self.assertEqual(status, 400)
        self.assertEqual(self.sent_calls, [])

    def test_status_probe_never_claims_power_state(self):
        status, _v, data = self._request(
            "GET", "/api/v1/status",
            headers=self._signed("GET", "/api/v1/status", b""))
        self.assertEqual(status, 200)
        payload = json.loads(data)
        self.assertIn("desktops", payload)
        self.assertEqual(len(payload["desktops"]), 1)
        desktop = payload["desktops"][0]
        self.assertIn(desktop["probe"], ("reachable", "arp_seen", "unseen"))
        self.assertNotIn("power_state", desktop)
        self.assertNotIn("state", desktop)

    def test_status_requires_auth(self):
        status, _v, _data = self._request("GET", "/api/v1/status")
        self.assertEqual(status, 401)

    def test_unknown_path_is_404(self):
        status, _v, _data = self._request("GET", "/nope")
        self.assertEqual(status, 404)

    def test_audit_log_never_contains_secret(self):
        body = {"mac": MAC}
        self._request("POST", "/api/v1/wake", body,
                      headers=self._signed("POST", "/api/v1/wake", body))
        self._request("POST", "/api/v1/wake", {"mac": MAC})  # 401
        blob = ""
        path = os.path.join(self.tmp, "audit.log")
        with open(path, encoding="utf-8") as fh:
            blob = fh.read()
        self.assertNotIn(SECRET, blob)
        for entry in self._audit_entries():
            self.assertNotIn("secret", entry)
            self.assertNotIn("signature", json.dumps(entry).lower())

    def test_real_loopback_magic_packet_capture(self):
        """Real-socket end to end: the gateway's own sender, pointed at
        127.0.0.1, is captured byte-for-byte. Skipped where UDP sends
        are blocked (EPERM in sandboxes); must pass on a real host."""
        received = []

        def listener():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 19009))
            sock.settimeout(2)
            try:
                data, _addr = sock.recvfrom(2048)
                received.append(data)
            except socket.timeout:
                pass
            finally:
                sock.close()

        thread = threading.Thread(target=listener, daemon=True)
        thread.start()
        time.sleep(0.1)
        sent = real_send_magic_packet(parse_mac(MAC), destinations=["127.0.0.1"],
                                      ports=(19009,), repeats=1, delay=0)
        thread.join(timeout=3)
        if sent == 0:
            self.skipTest("UDP send blocked in this sandbox (EPERM, sent=0); "
                          "run on a real host — see TESTS.md G5/G6")
        self.assertEqual(sent, 1)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0], b"\xff" * 6 + parse_mac(MAC) * 16)


if __name__ == "__main__":
    unittest.main(verbosity=2)

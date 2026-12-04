#!/usr/bin/env python3
"""
MyControl — Section 19: Windows agent tests.

Runnable two ways (no extra dependencies):
    python3 -m pytest test_agent.py -v
    python3 test_agent.py

All tests run against a live agent server started in-process on 127.0.0.1
with --dry-run, so they are safe on any machine (Linux dev VM included):
dry-run prints the exact OS command instead of executing it, and all
Windows-only calls are guarded by the agent's platform checks.

Covers (per PROTOCOL.md acceptance mapping):
  G1-G4  power actions accepted in dry-run (shutdown/restart/sleep/lock)
  G5     magic-packet bytes + MAC parsing
  G7     status payload honesty (exact fields, verified/basis)
  G8     unauthenticated request -> 401 + audit auth_failed, no action
  + nonce replay, force-shutdown gate, hibernate-disabled path, pairing flow
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import agent as agent_mod
from agent import Agent, build_magic_packet, format_mac, parse_mac


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sign(device_id: str, secret: str, method: str, path: str,
         body: bytes = b"", timestamp: int | None = None,
         nonce: str | None = None) -> dict:
    """Build the exact HMAC headers from PROTOCOL.md."""
    ts = str(timestamp if timestamp is not None else int(time.time()))
    nonce = nonce or secrets.token_hex(8)
    msg = "\n".join([device_id, ts, nonce, method, path,
                     hashlib.sha256(body).hexdigest()])
    sig = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
    return {
        "Authorization": f"Bearer {device_id}",
        "X-MyControl-Signature": f"{ts}:{nonce}:{sig}",
    }


class AgentServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.port = free_port()
        cls.agent = Agent(data_dir=cls.tmp.name, dry_run=True,
                          port=cls.port, host="127.0.0.1")
        cls.thread = threading.Thread(
            target=cls.agent.serve, kwargs={"plain_http": True}, daemon=True)
        cls.thread.start()
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", cls.port),
                                             timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("agent server did not start")
        # Pair one device for the authenticated tests.
        code, _ = cls.agent.current_pairing_code()
        assert code, "no pairing code generated"
        result, err = cls.agent.pair(code)
        assert result is not None, f"pairing failed: {err}"
        cls.device_id = result["device_id"]
        cls.secret = result["secret"]

    @classmethod
    def tearDownClass(cls):
        cls.agent.stop()
        cls.tmp.cleanup()

    # -- HTTP helpers ------------------------------------------------------

    def request(self, method: str, path: str, body: dict | None = None,
                headers: dict | None = None):
        raw = json.dumps(body).encode() if body is not None else b""
        hdrs = dict(headers or {})
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        try:
            payload = json.loads(data) if data else {}
        except ValueError:
            payload = {}
        return resp.status, dict(resp.getheaders()), payload

    def auth_headers(self, method: str, path: str,
                     body: dict | None = None, **sign_kwargs) -> dict:
        raw = json.dumps(body).encode() if body is not None else b""
        return sign(self.device_id, self.secret, method, path, raw,
                    **sign_kwargs)

    def authed(self, method: str, path: str, body: dict | None = None):
        return self.request(method, path, body,
                            self.auth_headers(method, path, body))

    # -- status ------------------------------------------------------------

    def test_status_payload_shape(self):
        """G7: status carries the exact fields; never claims more than it knows."""
        status, headers, payload = self.authed("GET", "/api/v1/status")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-MyControl-Version"), "19.2")
        for field in ("desktop_name", "power_state", "last_seen",
                      "wol_available", "mac", "ip", "version"):
            self.assertIn(field, payload, f"missing field {field}")
        self.assertEqual(payload["power_state"], "online")
        self.assertEqual(payload["version"], "19.2")
        self.assertIsInstance(payload["wol_available"], bool)
        if payload["mac"]:
            parse_mac(payload["mac"])  # must be a valid MAC

    def test_status_requires_auth(self):
        status, _, payload = self.request("GET", "/api/v1/status")
        self.assertEqual(status, 401)
        self.assertIn("auth_failed", payload.get("detail", ""))

    # -- auth ---------------------------------------------------------------

    def test_auth_missing_rejected_and_audited(self):
        """G8: unauthenticated request -> 401 + audit auth_failed, no action."""
        before = len(self.agent.history())
        status, _, _ = self.request(
            "POST", "/api/v1/power", {"action": "lock"})
        self.assertEqual(status, 401)
        entries = self.agent.history()
        self.assertGreater(len(entries), before)
        auth_failures = [e for e in entries
                         if e.get("action") == "auth"
                         and "auth_failed" in e.get("detail", "")]
        self.assertTrue(auth_failures, "no auth_failed audit entry found")

    def test_auth_bad_signature_rejected(self):
        headers = self.auth_headers("GET", "/api/v1/status")
        ts, nonce, _sig = headers["X-MyControl-Signature"].split(":")
        headers["X-MyControl-Signature"] = f"{ts}:{nonce}:{'0' * 64}"
        status, _, _ = self.request("GET", "/api/v1/status", headers=headers)
        self.assertEqual(status, 401)

    def test_auth_unknown_device_rejected(self):
        headers = sign(str(__import__("uuid").uuid4()),
                       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                       "GET", "/api/v1/status")
        status, _, _ = self.request("GET", "/api/v1/status", headers=headers)
        self.assertEqual(status, 401)

    def test_auth_stale_timestamp_rejected(self):
        headers = self.auth_headers(
            "GET", "/api/v1/status",
            timestamp=int(time.time()) - 3600)  # 1 hour old, skew limit 300 s
        status, _, payload = self.request("GET", "/api/v1/status",
                                          headers=headers)
        self.assertEqual(status, 401)
        self.assertIn("timestamp_skew", payload.get("detail", ""))

    def test_nonce_replay_rejected(self):
        headers = self.auth_headers("GET", "/api/v1/status")
        status1, _, _ = self.request("GET", "/api/v1/status", headers=headers)
        self.assertEqual(status1, 200)
        status2, _, payload = self.request("GET", "/api/v1/status",
                                           headers=headers)
        self.assertEqual(status2, 401)
        self.assertIn("nonce_replay", payload.get("detail", ""))

    # -- pairing --------------------------------------------------------------

    def test_pairing_flow_single_use(self):
        code = self.agent._generate_pairing_code()
        status, _, payload = self.request(
            "POST", "/api/v1/pair", {"pairing_code": code})
        self.assertEqual(status, 200)
        self.assertIn("device_id", payload)
        self.assertIn("secret", payload)
        self.assertEqual(len(payload["secret"]), 44)  # 32 bytes base64url
        # Reusing the same code must fail (single use).
        status2, _, _ = self.request(
            "POST", "/api/v1/pair", {"pairing_code": code})
        self.assertEqual(status2, 401)
        # The newly paired device can authenticate.
        headers = sign(payload["device_id"], payload["secret"],
                       "GET", "/api/v1/status")
        status3, _, _ = self.request("GET", "/api/v1/status", headers=headers)
        self.assertEqual(status3, 200)

    def test_pairing_wrong_code_rejected(self):
        status, _, _ = self.request(
            "POST", "/api/v1/pair", {"pairing_code": "000000"})
        self.assertEqual(status, 401)

    # -- power actions ---------------------------------------------------------

    def test_power_confirm_required(self):
        status, _, payload = self.authed(
            "POST", "/api/v1/power", {"action": "shutdown"})
        self.assertEqual(status, 400)
        self.assertEqual(payload.get("error"), "confirm_required")

    def test_power_unknown_action(self):
        status, _, payload = self.authed(
            "POST", "/api/v1/power", {"action": "explode", "confirm": True})
        self.assertEqual(status, 400)
        self.assertEqual(payload.get("error"), "unknown_action")

    def test_power_lock_accepted_dry_run(self):
        """G4: lock accepted; dry-run prints the exact OS call, executes nothing."""
        status, _, payload = self.authed(
            "POST", "/api/v1/power", {"action": "lock"})
        self.assertEqual(status, 200)
        self.assertTrue(payload.get("accepted"))
        self.assertEqual(payload["action"], "lock")
        self.assertEqual(payload["state"], "online")
        self.assertIn("effective_at", payload)

    def test_power_sleep_accepted_dry_run(self):
        """G3 (dry-run): sleep accepted with state 'sleeping'."""
        status, _, payload = self.authed(
            "POST", "/api/v1/power", {"action": "sleep"})
        self.assertEqual(status, 200)
        self.assertTrue(payload.get("accepted"))
        self.assertEqual(payload["state"], "sleeping")

    def test_power_shutdown_accepted_dry_run(self):
        """G1 (dry-run): shutdown accepted with state 'shutting_down'."""
        status, _, payload = self.authed(
            "POST", "/api/v1/power",
            {"action": "shutdown", "confirm": True})
        self.assertEqual(status, 200)
        self.assertTrue(payload.get("accepted"))
        self.assertEqual(payload["state"], "shutting_down")

    def test_power_restart_accepted_dry_run(self):
        """G2 (dry-run): restart accepted with state 'shutting_down'."""
        status, _, payload = self.authed(
            "POST", "/api/v1/power",
            {"action": "restart", "confirm": True})
        self.assertEqual(status, 200)
        self.assertTrue(payload.get("accepted"))
        self.assertEqual(payload["state"], "shutting_down")

    def test_hibernate_disabled_path(self):
        """409 hibernate_disabled when powercfg reports hibernation off."""
        if agent_mod.hibernate_enabled():
            self.skipTest("hibernation is enabled on this machine")
        status, _, payload = self.authed(
            "POST", "/api/v1/power", {"action": "hibernate"})
        self.assertEqual(status, 409)
        self.assertEqual(payload.get("error"), "hibernate_disabled")

    def test_force_shutdown_gate(self):
        """Force gate: 409 graceful_first without a prior graceful attempt,
        allowed after one (with force + reason + require_reauth)."""
        # Fresh agent state for the gate: reset the graceful timestamp.
        self.agent._last_graceful_attempt = None
        body = {"action": "force_shutdown", "confirm": True, "force": True,
                "reason": "PC unresponsive after graceful shutdown",
                "require_reauth": True}
        status, _, payload = self.authed("POST", "/api/v1/power", body)
        self.assertEqual(status, 409)
        self.assertEqual(payload.get("error"), "graceful_first")
        # Graceful attempt first…
        status, _, _ = self.authed(
            "POST", "/api/v1/power", {"action": "shutdown", "confirm": True})
        self.assertEqual(status, 200)
        # …then force is allowed.
        status, _, payload = self.authed("POST", "/api/v1/power", body)
        self.assertEqual(status, 200)
        self.assertTrue(payload.get("accepted"))
        self.assertEqual(payload["state"], "shutting_down")

    def test_force_shutdown_requires_reason_and_reauth(self):
        self.agent._last_graceful_attempt = time.time()
        base = {"action": "force_shutdown", "confirm": True, "force": True,
                "reason": "stuck", "require_reauth": True}
        for missing in ("reason", "require_reauth", "force"):
            body = {k: v for k, v in base.items() if k != missing}
            status, _, _ = self.authed("POST", "/api/v1/power", body)
            self.assertEqual(status, 400, f"missing {missing} should be 400")

    # -- audit / history ------------------------------------------------------

    def test_audit_entry_written_and_history_shape(self):
        self.authed("POST", "/api/v1/power", {"action": "lock"})
        status, _, payload = self.authed("GET", "/api/v1/power/history")
        self.assertEqual(status, 200)
        history = payload.get("history", [])
        self.assertLessEqual(len(history), 50)
        self.assertTrue(history, "history is empty after a power action")
        entry = history[0]
        for field in ("ts", "device_id", "actor", "action", "target",
                      "result", "detail", "ip"):
            self.assertIn(field, entry, f"audit entry missing {field}")
        lock_entries = [e for e in history
                        if e.get("action") == "lock"
                        and e.get("result") == "accepted"]
        self.assertTrue(lock_entries, "no accepted lock audit entry")
        # Newest first.
        self.assertEqual(history, sorted(history, key=lambda e: e["ts"],
                                         reverse=True))

    # -- protocol primitives ---------------------------------------------------

    def test_magic_packet_bytes(self):
        """G5: 6 x 0xFF + 16 x MAC = 102 bytes, exact layout."""
        mac = parse_mac("AA:BB:CC:DD:EE:FF")
        pkt = build_magic_packet(mac)
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:], mac * 16)

    def test_parse_mac_formats(self):
        for text in ("AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff",
                     "AABBCCDDEEFF"):
            self.assertEqual(format_mac(parse_mac(text)), "AA:BB:CC:DD:EE:FF")
        for bad in ("AA:BB:CC", "GG:BB:CC:DD:EE:FF", "", "AA:BB:CC:DD:EE:FF:00"):
            with self.assertRaises(ValueError, msg=bad):
                parse_mac(bad)

    def test_power_command_strings(self):
        self.assertEqual(self.agent.power_command("shutdown"),
                         "shutdown /s /t 0")
        self.assertEqual(self.agent.power_command("restart"),
                         "shutdown /r /t 0")
        self.assertEqual(self.agent.power_command("force_shutdown"),
                         "shutdown /s /f /t 0")
        self.assertEqual(self.agent.power_command("sleep"),
                         "powrprof.SetSuspendState(False, True, False)")
        self.assertEqual(self.agent.power_command("hibernate"),
                         "powrprof.SetSuspendState(True, False, False)")
        self.assertEqual(self.agent.power_command("lock"),
                         "user32.LockWorkStation()")


if __name__ == "__main__":
    unittest.main(verbosity=2)

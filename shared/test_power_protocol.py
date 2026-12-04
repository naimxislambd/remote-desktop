"""Tests for MyControl Section 19 shared protocol (power_protocol.py).

Runnable two ways (no third-party dependencies):

    python3 -m pytest shared/test_power_protocol.py   # if pytest is installed
    python3 shared/test_power_protocol.py             # plain stdlib unittest
    python3 -m unittest discover -s shared -p "test_*.py" -v

Covers PROTOCOL.md: MAC parsing, exact Magic Packet bytes, HMAC
sign/verify round-trip + tamper / expiry / replay rejection, wake-timeout
honesty, and audit entries containing no secret.
"""

import hashlib
import hmac
import json
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from power_protocol import (  # noqa: E402
    AUDIT_RESULTS,
    POWER_STATES,
    PowerState,
    PowerStatus,
    audit_entry,
    build_auth_headers,
    build_magic_packet,
    initial_state,
    is_verified_online,
    parse_mac,
    send_magic_packet,
    sign_request,
    status_payload,
    transition_after_agent_lost,
    transition_after_shutdown_ack,
    transition_after_sleep_ack,
    transition_after_wake_timeout,
    verify_request,
)

MAC_STR = "AA:BB:CC:DD:EE:FF"
MAC_BYTES = bytes.fromhex("AABBCCDDEEFF")
SECRET = "test-pairing-secret-base64url-placeholder"
DEVICE_ID = "11111111-2222-3333-4444-555555555555"


class TestParseMac(unittest.TestCase):
    def test_colon_format(self):
        self.assertEqual(parse_mac("AA:BB:CC:DD:EE:FF"), MAC_BYTES)

    def test_hyphen_format(self):
        self.assertEqual(parse_mac("AA-BB-CC-DD-EE-FF"), MAC_BYTES)

    def test_bare_hex(self):
        self.assertEqual(parse_mac("AABBCCDDEEFF"), MAC_BYTES)

    def test_lowercase_and_mixed_case(self):
        self.assertEqual(parse_mac("aa:bb:cc:dd:ee:ff"), MAC_BYTES)
        self.assertEqual(parse_mac("AaBbCcDdEeFf"), MAC_BYTES)

    def test_whitespace_trimmed(self):
        self.assertEqual(parse_mac("  AA:BB:CC:DD:EE:FF\n"), MAC_BYTES)

    def test_raw_bytes_accepted(self):
        self.assertEqual(parse_mac(MAC_BYTES), MAC_BYTES)
        self.assertEqual(parse_mac(bytearray(MAC_BYTES)), MAC_BYTES)

    def test_too_short_rejected(self):
        for bad in ("AA:BB:CC:DD:EE", "AABBCCDDEE", "AA:BB:CC"):
            with self.assertRaises(ValueError, msg=bad):
                parse_mac(bad)

    def test_too_long_rejected(self):
        for bad in ("AA:BB:CC:DD:EE:FF:00", "AABBCCDDEEFF00"):
            with self.assertRaises(ValueError, msg=bad):
                parse_mac(bad)

    def test_non_hex_rejected(self):
        for bad in ("GG:BB:CC:DD:EE:FF", "ZZZZZZZZZZZZ", "AA:BB:CC:DD:EE:FG"):
            with self.assertRaises(ValueError, msg=bad):
                parse_mac(bad)

    def test_wrong_separator_rejected(self):
        # PROTOCOL.md accepts only ':' , '-' and bare hex.
        for bad in ("AA.BB.CC.DD.EE.FF", "AA BB CC DD EE FF", "AABB.CCDD.EEFF"):
            with self.assertRaises(ValueError, msg=bad):
                parse_mac(bad)

    def test_empty_and_wrong_type_rejected(self):
        for bad in ("", "   ", None, 12345, ["AA:BB:CC:DD:EE:FF"]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                parse_mac(bad)

    def test_short_bytes_rejected(self):
        with self.assertRaises(ValueError):
            parse_mac(b"\xaa\xbb\xcc")


class TestMagicPacket(unittest.TestCase):
    def test_length_is_102(self):
        self.assertEqual(len(build_magic_packet(MAC_STR)), 102)
        self.assertEqual(len(build_magic_packet(MAC_BYTES)), 102)

    def test_header_is_six_ff(self):
        packet = build_magic_packet(MAC_STR)
        self.assertEqual(packet[:6], b"\xff" * 6)

    def test_mac_repeated_16_times(self):
        packet = build_magic_packet(MAC_STR)
        body = packet[6:]
        self.assertEqual(len(body), 96)
        for i in range(16):
            self.assertEqual(body[i * 6:(i + 1) * 6], MAC_BYTES,
                             "repeat %d differs" % i)

    def test_exact_bytes(self):
        expected = b"\xff" * 6 + MAC_BYTES * 16
        self.assertEqual(build_magic_packet(MAC_STR), expected)
        self.assertEqual(build_magic_packet("aa-bb-cc-dd-ee-ff"), expected)
        self.assertEqual(build_magic_packet("AABBCCDDEEFF"), expected)

    def test_invalid_mac_raises(self):
        with self.assertRaises(ValueError):
            build_magic_packet("not-a-mac")

    def test_send_exact_bytes_and_count_via_fake_socket(self):
        """Deterministic packet test (no network): a recording fake
        socket proves the exact bytes, destinations, ports and count
        (1 dest x 2 ports x 2 repeats = 4). Runs everywhere, including
        sandboxes that block UDP sends."""
        calls = []

        class FakeSocket:
            def setsockopt(self, *args):
                pass

            def sendto(self, data, addr):
                calls.append((data, addr))
                return len(data)

            def close(self):
                pass

        sent = send_magic_packet(
            MAC_STR, destinations=["127.0.0.1"], ports=(19009, 19007),
            repeats=2, delay=0,
            socket_factory=lambda *a: FakeSocket())
        self.assertEqual(sent, 4)
        self.assertEqual(len(calls), 4)
        expected = b"\xff" * 6 + MAC_BYTES * 16
        for data, addr in calls:
            self.assertEqual(data, expected)
        self.assertEqual([addr for _d, addr in calls],
                         [("127.0.0.1", 19009), ("127.0.0.1", 19009),
                          ("127.0.0.1", 19007), ("127.0.0.1", 19007)])

    def test_send_returns_count_and_skips_bad_destination(self):
        # Unroutable destination is skipped, not fatal; count reflects
        # only packets actually sent. Uses a fake socket so the bad
        # address is the only failure mode under test.
        class FailingSocket:
            def setsockopt(self, *args):
                pass

            def sendto(self, data, addr):
                raise OSError("bad address")

            def close(self):
                pass

        sent_bad = send_magic_packet(
            MAC_STR, destinations=["256.256.256.256"],
            ports=(9,), repeats=3, delay=0,
            socket_factory=lambda *a: FailingSocket())
        self.assertEqual(sent_bad, 0)

    def test_loopback_capture_real_socket(self):
        """G5 (packet level, real network): a packet sent to 127.0.0.1
        is captured byte-for-byte by a UDP listener. Uses high ports so
        the test needs no privileges. SKIPPED in sandboxes that block
        UDP sends (EPERM — this VM does); run it on a real LAN host,
        Raspberry Pi or dev PC, where it must pass."""
        received = []
        stop = threading.Event()

        def listener(port):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            sock.settimeout(0.5)
            try:
                while not stop.is_set():
                    try:
                        data, _addr = sock.recvfrom(2048)
                        received.append((port, data))
                    except socket.timeout:
                        continue
            finally:
                sock.close()

        threads = [threading.Thread(target=listener, args=(p,), daemon=True)
                   for p in (19009, 19007)]
        for t in threads:
            t.start()
        time.sleep(0.1)
        try:
            sent = send_magic_packet(MAC_STR, destinations=["127.0.0.1"],
                                     ports=(19009, 19007), repeats=2, delay=0)
        finally:
            time.sleep(0.3)
            stop.set()
            for t in threads:
                t.join(timeout=2)
        if sent == 0:
            self.skipTest("UDP send blocked in this sandbox (EPERM, sent=0); "
                          "run on a real host — see TESTS.md G5")
        # 1 destination x 2 ports x 2 repeats = 4 packets.
        self.assertEqual(sent, 4)
        self.assertEqual(len(received), 4)
        for _port, data in received:
            self.assertEqual(data, b"\xff" * 6 + MAC_BYTES * 16)


class TestHmacAuth(unittest.TestCase):
    def _headers(self, secret=SECRET, device_id=DEVICE_ID,
                 method="POST", path="/api/v1/wake", body=b"{}"):
        return build_auth_headers(secret, device_id, method, path, body)

    def test_sign_verify_round_trip(self):
        body = json.dumps({"mac": MAC_STR}).encode()
        headers = self._headers(body=body)
        self.assertTrue(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                      body, seen_nonces=set()))

    def test_signature_header_format(self):
        headers = self._headers()
        sig = headers["X-MyControl-Signature"]
        parts = sig.split(":")
        self.assertEqual(len(parts), 3)
        int(parts[0])  # timestamp parses as int
        self.assertEqual(len(parts[1]), 32)  # nonce: 32 hex chars
        self.assertEqual(len(parts[2]), 64)  # HMAC-SHA256 hex
        self.assertEqual(headers["Authorization"], "Bearer " + DEVICE_ID)

    def test_signature_matches_protocol_message(self):
        # Independent recomputation of the PROTOCOL.md message string.
        body = b'{"mac": "AA:BB:CC:DD:EE:FF"}'
        timestamp, nonce, signature = sign_request(SECRET, DEVICE_ID,
                                                   "POST", "/api/v1/wake", body)
        message = "%s\n%d\n%s\n%s\n%s\n%s" % (
            DEVICE_ID, timestamp, nonce, "POST", "/api/v1/wake",
            hashlib.sha256(body).hexdigest())
        expected = hmac.new(SECRET.encode(), message.encode(),
                            hashlib.sha256).hexdigest()
        self.assertEqual(signature, expected)

    def test_tampered_body_rejected(self):
        body = b'{"mac": "AA:BB:CC:DD:EE:FF"}'
        headers = self._headers(body=body)
        tampered = b'{"mac": "11:22:33:44:55:66"}'
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       tampered, seen_nonces=set()))

    def test_tampered_path_rejected(self):
        headers = self._headers(path="/api/v1/wake")
        self.assertFalse(verify_request(SECRET, headers, "POST",
                                       "/api/v1/power", b"{}", seen_nonces=set()))

    def test_tampered_method_rejected(self):
        headers = self._headers(method="POST")
        self.assertFalse(verify_request(SECRET, headers, "GET", "/api/v1/wake",
                                       b"{}", seen_nonces=set()))

    def test_wrong_secret_rejected(self):
        headers = self._headers()
        self.assertFalse(verify_request("a-different-secret", headers,
                                       "POST", "/api/v1/wake", b"{}",
                                       seen_nonces=set()))

    def test_wrong_device_id_rejected(self):
        headers = self._headers()
        # Signature was made for DEVICE_ID; presenting another Bearer id
        # changes the signed message, so verification must fail.
        headers["Authorization"] = "Bearer 99999999-8888-7777-6666-555555555555"
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       b"{}", seen_nonces=set()))

    def test_missing_auth_rejected(self):
        self.assertFalse(verify_request(SECRET, {}, "POST", "/api/v1/wake",
                                       b"{}", seen_nonces=set()))
        headers = self._headers()
        del headers["Authorization"]
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       b"{}", seen_nonces=set()))
        headers = self._headers()
        del headers["X-MyControl-Signature"]
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       b"{}", seen_nonces=set()))

    def test_expired_timestamp_rejected(self):
        body = b"{}"
        old_ts = int(time.time()) - 301  # 1 s past the 300 s skew limit
        nonce = "a" * 32
        message = "%s\n%d\n%s\n%s\n%s\n%s" % (
            DEVICE_ID, old_ts, nonce, "POST", "/api/v1/wake",
            hashlib.sha256(body).hexdigest())
        sig = hmac.new(SECRET.encode(), message.encode(),
                       hashlib.sha256).hexdigest()
        headers = {"Authorization": "Bearer " + DEVICE_ID,
                   "X-MyControl-Signature": "%d:%s:%s" % (old_ts, nonce, sig)}
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       body, seen_nonces=set()))

    def test_future_timestamp_rejected(self):
        body = b"{}"
        future_ts = int(time.time()) + 301
        nonce = "b" * 32
        message = "%s\n%d\n%s\n%s\n%s\n%s" % (
            DEVICE_ID, future_ts, nonce, "POST", "/api/v1/wake",
            hashlib.sha256(body).hexdigest())
        sig = hmac.new(SECRET.encode(), message.encode(),
                       hashlib.sha256).hexdigest()
        headers = {"Authorization": "Bearer " + DEVICE_ID,
                   "X-MyControl-Signature": "%d:%s:%s" % (future_ts, nonce, sig)}
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       body, seen_nonces=set()))

    def test_timestamp_within_skew_accepted(self):
        body = b"{}"
        ts = int(time.time()) - 299
        nonce = "c" * 32
        message = "%s\n%d\n%s\n%s\n%s\n%s" % (
            DEVICE_ID, ts, nonce, "POST", "/api/v1/wake",
            hashlib.sha256(body).hexdigest())
        sig = hmac.new(SECRET.encode(), message.encode(),
                       hashlib.sha256).hexdigest()
        headers = {"Authorization": "Bearer " + DEVICE_ID,
                   "X-MyControl-Signature": "%d:%s:%s" % (ts, nonce, sig)}
        self.assertTrue(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                      body, seen_nonces=set()))

    def test_replayed_nonce_rejected(self):
        body = b"{}"
        headers = self._headers(body=body)
        seen = set()
        self.assertTrue(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                      body, seen_nonces=seen))
        # Exact same signed request again: same nonce -> replay.
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       body, seen_nonces=seen))

    def test_replay_rejected_with_dict_seen_store(self):
        body = b"{}"
        headers = self._headers(body=body)
        seen = {}
        self.assertTrue(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                      body, seen_nonces=seen))
        self.assertFalse(verify_request(SECRET, headers, "POST", "/api/v1/wake",
                                       body, seen_nonces=seen))

    def test_header_names_case_insensitive(self):
        headers = self._headers()
        lowered = {k.lower(): v for k, v in headers.items()}
        self.assertTrue(verify_request(SECRET, lowered, "POST", "/api/v1/wake",
                                      b"{}", seen_nonces=set()))

    def test_empty_body_signs_as_empty_hash(self):
        for body in (b"", None):
            headers = build_auth_headers(SECRET, DEVICE_ID, "GET",
                                         "/api/v1/health", body)
            self.assertTrue(verify_request(SECRET, headers, "GET",
                                          "/api/v1/health", body,
                                          seen_nonces=set()))


class TestPowerStates(unittest.TestCase):
    def test_state_strings_exact(self):
        self.assertEqual(tuple(POWER_STATES),
                         ("online", "offline", "sleeping", "waking_up",
                          "shutting_down", "unknown"))

    def test_initial_state_is_unknown_not_offline(self):
        self.assertEqual(initial_state(), "unknown")
        self.assertEqual(PowerState.initial(), "unknown")
        self.assertNotEqual(initial_state(), "offline")

    def test_wake_timeout_is_unknown_never_online(self):
        # G7 / status honesty: the core rule this library exists to enforce.
        self.assertEqual(transition_after_wake_timeout(), "unknown")
        self.assertEqual(PowerState.after_wake_timeout(), "unknown")
        self.assertNotEqual(transition_after_wake_timeout(), "online")
        self.assertNotEqual(transition_after_wake_timeout(), "offline")

    def test_wake_timeout_on_status_object(self):
        status = PowerStatus(desktop_name="PC", state="waking_up",
                             verified=False, basis="last_command")
        status.mark_wake_timeout()
        self.assertEqual(status.state, "unknown")
        self.assertFalse(status.verified)
        self.assertFalse(status.is_online_verified())

    def test_is_verified_online_requires_both(self):
        self.assertTrue(is_verified_online("online", True))
        self.assertTrue(PowerState.is_verified_online("online", True))
        self.assertFalse(is_verified_online("online", False))
        self.assertFalse(is_verified_online("waking_up", True))
        self.assertFalse(is_verified_online("unknown", True))
        self.assertFalse(is_verified_online("offline", True))

    def test_shutdown_and_sleep_transitions(self):
        self.assertEqual(transition_after_shutdown_ack(), "shutting_down")
        self.assertEqual(transition_after_agent_lost(), "unknown")
        self.assertEqual(transition_after_sleep_ack(), "sleeping")

    def test_status_payload_field_set(self):
        payload = status_payload("My-PC", "online", True, "heartbeat",
                                 "2026-12-04T04:00:00Z", True)
        self.assertEqual(payload, {
            "desktop_name": "My-PC", "state": "online", "verified": True,
            "basis": "heartbeat", "last_seen": "2026-12-04T04:00:00Z",
            "wol_available": True})
        with self.assertRaises(ValueError):
            status_payload("My-PC", "powered_off", True, "heartbeat", None, True)

    def test_power_status_to_dict(self):
        status = PowerStatus(desktop_name="PC", state="sleeping",
                             verified=False, basis="last_command",
                             last_seen="2026-12-04T04:00:00Z", wol_available=True)
        self.assertEqual(status.to_dict()["state"], "sleeping")
        self.assertFalse(status.is_online_verified())


class TestAuditEntry(unittest.TestCase):
    def test_entry_has_protocol_fields(self):
        entry = audit_entry(DEVICE_ID, "android", "wake", "My-PC",
                            "accepted", "magic packet sent", "192.168.1.10")
        self.assertEqual(entry["device_id"], DEVICE_ID)
        self.assertEqual(entry["actor"], "android")
        self.assertEqual(entry["action"], "wake")
        self.assertEqual(entry["target"], "My-PC")
        self.assertEqual(entry["result"], "accepted")
        self.assertEqual(entry["detail"], "magic packet sent")
        self.assertEqual(entry["ip"], "192.168.1.10")
        self.assertIn("ts", entry)
        self.assertTrue(entry["ts"].endswith("Z"))

    def test_entry_has_no_secret_field(self):
        entry = audit_entry(DEVICE_ID, "android", "wake", "My-PC", "accepted")
        forbidden = ("secret", "hmac", "signature", "pairing_code", "password")
        blob = json.dumps(entry).lower()
        for key in forbidden:
            self.assertNotIn(key, entry)
            self.assertNotIn(SECRET.lower(), blob)
        self.assertNotIn("secret", blob)

    def test_all_audit_results_allowed(self):
        for result in AUDIT_RESULTS:
            entry = audit_entry(DEVICE_ID, "gateway", "wake", "PC", result)
            self.assertEqual(entry["result"], result)

    def test_unknown_result_rejected(self):
        with self.assertRaises(ValueError):
            audit_entry(DEVICE_ID, "android", "wake", "PC", "success")

    def test_entry_is_json_serialisable(self):
        entry = audit_entry(DEVICE_ID, "gateway", "auth_failed", "PC",
                            "rejected", "bad signature", "10.0.0.5")
        json.dumps(entry)  # must not raise


if __name__ == "__main__":
    unittest.main(verbosity=2)

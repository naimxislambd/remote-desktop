# MyControl Section 19 — Acceptance Runbook (TESTS.md)

Maps the PROTOCOL.md acceptance items G1–G8 to concrete steps with
expected results. Run the automated suites first (they are fast and
safe), then the live checks in order. **Status honesty is itself a
test item (G7):** a test that reports success without verification
has failed, even if the packets went out.

## Environment note — this VM

This Linux VM blocks outbound UDP sends (`EPERM`, "Operation not
permitted") — the same sandbox restriction that blocks raw TCP for
Java (see `~/AGENTS.md`). That affects only the *real-socket*
loopback capture tests: they detect the block and **skip** themselves
rather than fail. The deterministic tests (fake-socket packet capture,
HMAC, state rules, gateway HTTP flow with a stubbed sender) run and
pass here. On a real host — a dev PC, a Raspberry Pi, the Windows
desktop's LAN — the skipped tests must be run un-skipped and pass.
`pytest` is not installed in this VM; all suites run with plain
`python3` (stdlib `unittest`) and are also pytest-compatible.

## Automated suites (run first)

```bash
cd ~/workspace/mycontrol-power
python3 shared/test_power_protocol.py   # 49 tests
python3 wol-gateway/test_gateway.py    # 14 tests
# or, if pytest is installed:
python3 -m pytest shared/test_power_protocol.py wol-gateway/test_gateway.py -v
```

| Suite | Result in this VM (2026-12-04) | Skipped (and why) |
|---|---|---|
| `shared/test_power_protocol.py` | 49 tests, OK | 1 — real-socket loopback capture (UDP blocked, EPERM) |
| `wol-gateway/test_gateway.py` | 14 tests, OK | 1 — real-socket loopback capture (UDP blocked, EPERM) |

## G1 — Android can shut down a running Windows PC

**Automated (agent-side, safe on a dev machine):**

```powershell
# In windows-agent/ (agent subagent deliverable):
python agent.py --dry-run shutdown
```

- Expected: prints the exact OS command (`shutdown /s /t 0`) and
  the audit entry it *would* write; **nothing executes**, no state
  changes, exit code 0.
- Then, only with `--execute` on a real test PC: the PC shuts down;
  the agent returns `{accepted: true, action: "shutdown", state:
  "shutting_down"}`; the Android dashboard shows `shutting_down`,
  then `unknown` once the agent stops responding; the audit log has
  the entry with the OS return code.

**Live check (Android):** on home Wi-Fi, PowerDashboard → Shut Down
→ confirmation dialog appears → confirm → PC shuts down.
Expected: dialog before execution; no dialog = fail. Dashboard never
shows `offline` as "powered off" — it shows `shutting_down`, then
`unknown`.

## G2 — Android can restart a running Windows PC

Same as G1, with `restart`:

```powershell
python agent.py --dry-run restart     # expect: shutdown /r /t 0, no execution
python agent.py --execute restart     # real test PC only: PC restarts
```

- Expected: `--dry-run` prints the command only; `--execute`
  restarts the PC; agent response `state: "shutting_down"`; Android
  polls `GET /status` every 5 s and shows `online` (verified) once
  the agent answers again after the reboot; audit entry recorded.
- Live check: PowerDashboard → Restart → confirm → PC restarts →
  dashboard returns to `online` with a fresh `last_seen`.

## G3 — Android can put Windows into Sleep mode

```powershell
python agent.py --dry-run sleep       # expect: SetSuspendState(False, True, False), no execution
python agent.py --execute sleep       # real test PC only: PC sleeps
```

- Expected: `--dry-run` prints the `ctypes` call only; `--execute`
  puts the PC to sleep; agent response `state: "sleeping"`; Android
  shows `sleeping` with the **unverified** badge (`verified: false`,
  basis `last_command`) and the note that sleep vs. off cannot be
  distinguished remotely. Hibernate is the same flow with
  `SetSuspendState(True, False, False)`; if hibernation is disabled
  the agent returns `409 hibernate_disabled` and the app shows that
  error, not a fake success.

## G4 — Android can lock Windows

```powershell
python agent.py --dry-run lock        # expect: LockWorkStation(), no execution
python agent.py --execute lock        # real test PC only: workstation locks
```

- Expected: `--dry-run` prints the call only; `--execute` locks the
  screen immediately (no confirmation dialog required for lock);
  agent returns accepted; Android shows the action in history. The
  PC stays `online` (the agent keeps running behind the lock screen).

## G5 — Android can wake a supported sleeping or powered-off PC using Wake-on-LAN

**Automated — packet bytes (runs anywhere):**

```bash
python3 shared/test_power_protocol.py TestMagicPacket
```

- Expected: `test_exact_bytes` — packet is 102 bytes, header
  `ff ff ff ff ff ff`, MAC repeated 16 times; `test_send_exact_bytes_
  and_count_via_fake_socket` — 1 destination × 2 ports (9, 7) × 2
  repeats = 4 packets, exact bytes on the fake socket.

**Automated — loopback UDP capture (real host only; skips in this VM):**

```bash
python3 shared/test_power_protocol.py TestMagicPacket.test_loopback_capture_real_socket
python3 wol-gateway/test_gateway.py GatewayTestCase.test_real_loopback_magic_packet_capture
```

- Expected on a real host: a UDP listener on 127.0.0.1:19009/19007
  captures the exact 102-byte packet(s). In this VM the test prints
  `skipped — UDP send blocked in this sandbox (EPERM)`; that skip is
  expected here and must NOT be counted as a pass on a real host —
  re-run it there.

**Live check (the real G5):**

1. Complete the README checklists §1–§3 (BIOS WoL, NIC "allow wake
   + magic packet only", Fast Startup OFF) and register the Ethernet
   MAC in the app.
2. Sleep the PC (G3). From the phone on home Wi-Fi: Power On.
3. Expected: dashboard `waking_up`, then `online` (verified) within
   ~30 s; history shows the wake as `accepted`.
4. Shut the PC down fully (G1). Wait 10 s. From the phone on home
   Wi-Fi: Power On.
5. Expected: same — `waking_up` → `online` (verified). If step 4
   fails while step 2 passes, the board likely lacks S5 wake or
   Fast Startup is still on — see README §1/§3, not the app.
6. Negative control: unplug the Ethernet cable, shut down, Power On.
   Expected: poll times out after 120 s → state `unknown` (NOT
   `online`, NOT "powered off"). This is the correct outcome.

## G6 — Remote wake works across networks when the required gateway/network configuration is available

**Automated (gateway level, runs anywhere):**

```bash
python3 wol-gateway/test_gateway.py GatewayTestCase.test_authenticated_wake_sends_packet_and_reports_accepted
```

- Expected: authenticated `POST /api/v1/wake` → `200
  {"accepted": true, "packets_sent": 6}` and the recording sender
  received the exact MAC + broadcast; response contains no
  `power_state` / `online` claim; wake does not set `last_seen`
  (`test_wake_does_not_set_last_seen`).
- The full gateway suite also covers: registered broadcast used when
  the request omits it; `GET /api/v1/status` probe values;
  zero-packets-sent → `500`, never `accepted: true`.

**Live check:**

1. Install the gateway on the Pi (`wol-gateway/install.sh`, README
   §5); pair a device (`--add-device`); verify
   `curl -k https://<gw-ip>:18742/api/v1/health` → `{"status":"ok"}`.
2. Phone on mobile data (NOT home Wi-Fi), no VPN: Power On.
   Expected: app uses the gateway path; gateway `audit.log` shows
   `wake / accepted / packets_sent=12` (default destinations); phone
   polls the agent — reachable only if the agent is up — and shows
   `online` (verified) or `unknown` on timeout.
3. Phone on mobile data + VPN (WireGuard/Tailscale) onto the LAN:
   Power On. Expected: direct WoL path, same verified outcome.
4. Negative control: phone on mobile data, no gateway configured,
   no VPN: Power On. Expected: the app shows the VPN/gateway
   guidance and sends nothing — no fake success, no packet claimed.

## G7 — The app correctly reports success, failure, or unknown status

**Automated:**

```bash
python3 shared/test_power_protocol.py TestPowerStates
```

- Expected: `test_wake_timeout_is_unknown_never_online` —
  `transition_after_wake_timeout()` is `"unknown"`, never `"online"`
  and never `"offline"`; `test_is_verified_online_requires_both` —
  `is_verified_online("online", False)` is False (an unverified
  "online" is not online); initial state is `"unknown"`, not
  `"offline"`.

**Live checks (each must show the stated status, exactly):**

| Scenario | Expected dashboard status |
|---|---|
| Wake sent, agent answers within 120 s | `online` + verified badge |
| Wake sent, no answer within 120 s | `unknown` (NOT `online`, NOT "powered off") |
| Shutdown acknowledged, agent stops responding | `shutting_down` → `unknown` |
| Sleep acknowledged | `sleeping` + unverified badge |
| Agent unreachable, no action in flight | `offline` (connectivity statement only) |
| Gateway wake, 0 packets could be sent | `500 wake_failed`, dashboard shows failure |
| Never contacted this session | `unknown` |

## G8 — Unauthorized users cannot execute power commands

**Automated:**

```bash
python3 shared/test_power_protocol.py TestHmacAuth
python3 wol-gateway/test_gateway.py GatewayTestCase.test_unauthenticated_wake_is_401_and_sends_nothing \
    GatewayTestCase.test_tampered_body_wake_is_401_and_sends_nothing \
    GatewayTestCase.test_replayed_wake_is_401
```

- Expected: tampered body → rejected; tampered path/method →
  rejected; wrong secret / wrong device_id → rejected; missing auth
  → rejected; timestamp 301 s old or 301 s in the future → rejected;
  timestamp 299 s old → accepted; replayed nonce → rejected on the
  second use; gateway unauthenticated wake → `401`, zero packets
  sent, audit entry `auth_failed` / `rejected`.
- Audit check: `grep -c auth_failed wol-gateway/audit.log` grows by
  one per rejected attempt, and the log never contains the secret
  (`test_audit_log_never_contains_secret`).

**Live check (gateway):**

```bash
# No auth at all -> 401, nothing sent:
curl -sk -X POST https://<gw-ip>:18742/api/v1/wake \
  -H 'Content-Type: application/json' -d '{"mac":"AA:BB:CC:DD:EE:FF"}'
# expect: {"error": "unauthorized"} and an auth_failed line in audit.log

# Wrong secret -> 401 (sign with any other secret; use the shared
# library to build the headers and confirm the gateway rejects them).
```

**Live check (agent):** same unauthenticated `POST /api/v1/power`
against `:18741` → `401`, no power action, `auth_failed` in
`%APPDATA%\MyControl\audit.log`. Also verify the destructive-action
guards: Shutdown/Restart without `confirm: true` → `400`;
`force_shutdown` without a prior graceful attempt in the last
5 minutes → `409 graceful_first`; without `force: true` + reason +
re-auth → `400`/`401` as applicable (agent subagent's tests).

## Pre-release checklist

- [ ] Both automated suites pass (modulo the documented UDP skips
      in this VM; zero skips on a real host).
- [ ] G1–G4 `--dry-run` prints exact OS commands, executes nothing.
- [ ] G5 live: wake from Sleep AND from full shutdown on LAN.
- [ ] G6 live: wake via gateway from mobile data; wake via VPN.
- [ ] G7 live: every row of the status table above observed once.
- [ ] G8 live: unauthenticated + tampered + replayed requests all
      `401`, with `auth_failed` audit entries and no action taken.
- [ ] No port forward exists for TCP 18741 / 18742 or UDP 9/7 on
      the router (check the router's port-forwarding page).
- [ ] `config.json` / `paired_devices.json` are not committed to any
      repo and are readable only by their owner/service user.

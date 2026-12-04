# MyControl — Section 19: Desktop Power Management
## Shared protocol (BINDING for all three parts)

Project root: `~/workspace/mycontrol-power/`

### Architecture (the honest core)

A powered-off PC runs **no** Windows code, so no internet command can reach it
directly. Remote wake therefore has exactly three paths, in priority order:

1. **Same LAN** — Android sends the WoL Magic Packet directly (UDP broadcast).
2. **Remote via gateway** — Android → authenticated HTTPS → WoL gateway, a tiny
   always-on device on the home LAN (Raspberry Pi / NAS / mini-PC / router with
   a WoL feature). The gateway sends the Magic Packet on the LAN. The gateway
   is the ONLY component that may wake a fully-off PC from outside the home.
3. **Remote via VPN** — phone joins the home LAN over WireGuard / Tailscale,
   then path 1 applies as if on LAN.

Never expose the Windows agent port or UDP 9 to the public internet. No port
forwarding of the agent or WoL ports. Remote access = gateway HTTPS (with auth)
or VPN only.

### Components

| Part | Location | Language | Owner |
|---|---|---|---|
| `windows-agent/` | Windows desktop | Python 3.10+ stdlib + ctypes (no pip deps at runtime) | Agent subagent |
| `android-app/` | Android phone | Kotlin, Jetpack Compose, minSdk 26, targetSdk 34 | Android subagent |
| `wol-gateway/` | Always-on LAN device | Python 3.10+ stdlib only | Gateway subagent |
| `shared/` | both | JSON spec + Python reference impl (`power_protocol.py`) | Gateway subagent |

### Power states (exact strings, everywhere)

`online | offline | sleeping | waking_up | shutting_down | unknown`

Rules (do not violate):
- `online` ONLY when the Windows agent answered an authenticated `GET /status`
  within the last 30 s.
- After a wake command: state is `waking_up` until `online` is verified by a
  successful authenticated status poll (poll every 5 s, up to 120 s). On
  timeout the state becomes `unknown` — NEVER `online`, NEVER `offline`
  presented as "powered off".
- After an acknowledged shutdown/restart: `shutting_down`, then `unknown`
  once the agent stops responding. `offline` means "agent unreachable and no
  power action is in flight / last known state was online and it vanished
  without a command" — it is a connectivity statement, NOT "PC is off".
- After an acknowledged sleep/hibernate: `sleeping` (basis: last command),
  with `verified: false` and a note that sleep vs. off cannot be distinguished
  remotely without a gateway ARP/link check.
- Every status payload carries: `state`, `verified: bool`,
  `basis: heartbeat | last_command | gateway_probe | unknown`,
  `last_seen` (ISO-8601 UTC), `desktop_name`, `wol_available: bool`.

### Windows agent HTTP API (LAN only, bind 0.0.0.0:18741, TLS self-signed)

- `GET /api/v1/status` → `{desktop_name, power_state:"online",
  last_seen, wol_available, mac, ip, version}`
- `POST /api/v1/power` body `{action, confirm: bool, force: bool,
  reason?: string, require_reauth: bool}` where action ∈
  `shutdown | restart | sleep | hibernate | lock | force_shutdown`.
  - `shutdown`/`restart`/`force_shutdown` REQUIRE `confirm: true`, else 400.
  - `force_shutdown` additionally requires: `force: true`, a non-empty
    `reason`, `require_reauth: true` (already re-authenticated on Android),
    AND a graceful shutdown/restart attempted in the last 5 minutes that did
    not take effect (agent keeps that timestamp; otherwise 409
    `graceful_first`). Executes `shutdown /s /f /t 0` only then.
  - `sleep`/`hibernate`/`lock` need no confirm. Hibernate returns 409
    `hibernate_disabled` when `powercfg` reports hibernation off.
  - Success = `{accepted: true, action, state: "shutting_down"|"sleeping"|...,
    effective_at}`. "Accepted" means the OS call was issued, NOT that the
    end state is reached. Android must poll to verify.
- `GET /api/v1/power/history` → last 50 audit entries (newest first).
- `POST /api/v1/pair` body `{pairing_code}` → `{device_id, secret}` (one-time
  6-digit code shown in the Windows app; code expires in 5 min, single use).
- Every response includes `X-MyControl-Version: 19.1`.

### Auth (all three parts must implement identically)

- Pairing: Windows app shows a 6-digit code; Android enters it once; agent
  returns `device_id` (uuid) + `secret` (32 random bytes, base64url). Android
  stores the secret in EncryptedSharedPreferences; agent stores
  `device_id → secret` in `%APPDATA%\MyControl\paired_devices.json`
  (permissions: current user only). Gateway stores its own copy for wake auth.
- Every request (agent + gateway) carries:
  `Authorization: Bearer <device_id>` and
  `X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>` where the
  HMAC key is the pairing secret and the message is
  `device_id + "\n" + timestamp + "\n" + nonce + "\n" + METHOD + "\n" + path +
  "\n" + sha256_hex(body)`. Timestamp = unix seconds; reject skew > 300 s;
  reject a reused nonce within 10 min (server keeps an in-memory set).
  Missing/invalid auth → 401, no action, audit entry `auth_failed`.
- Gateway wake endpoint: `POST /api/v1/wake` body `{mac, broadcast?: string}`
  (same auth). Response `{accepted: true, packets_sent: n}` — accepted means
  packets were sent on the LAN, NOT that the PC woke. Android then polls.

### Wake-on-LAN (identical packet everywhere)

- MAC: accept `AA:BB:CC:DD:EE:FF`, `AA-BB-...`, or bare hex; validate 6 bytes.
- Magic Packet: 6 × `0xFF` followed by 16 × the 6 MAC bytes = 102 bytes.
- Send to UDP port 9 (and also port 7 as a second packet), to:
  `255.255.255.255`, the subnet directed broadcast (from the interface's
  IP/netmask), and any configured `broadcast` from the request. 3 packets per
  destination, 100 ms apart.
- Windows agent registers its MAC at startup (first non-loopback, non-virtual
  Ethernet adapter with WoL support) and reports it in `/status` and in the
  Windows app's WoL setup screen.

### Windows power execution (real calls, no simulation)

- shutdown: `shutdown /s /t 0`
- restart: `shutdown /r /t 0`
- sleep: `ctypes.windll.powrprof.SetSuspendState(False, True, False)`
- hibernate: `ctypes.windll.powrprof.SetSuspendState(True, False, False)`
- lock: `ctypes.windll.user32.LockWorkStation()`
- force_shutdown: `shutdown /s /f /t 0` (only under the gate above)
- Agent runs as a normal user process + optional "run at startup" registration;
  document that sleep/hibernate need no admin, shutdown needs no admin for the
  local user. Log every execution attempt + OS return code.

### Audit log (both sides, JSONL, one entry per line)

`{ts, device_id, actor, action, target, result: accepted|rejected|failed|verified|timeout,
detail, ip}`. Windows: `%APPDATA%\MyControl\audit.log`. Android: local
Room/SQLite or append-only file, shown in dashboard history. Gateway:
`./audit.log`. Never log secrets, HMACs, or pairing codes.

### Android app (Kotlin/Compose)

- `PowerDashboard` screen: desktop name, status chip (exact state strings
  above + verified/unverified badge), last seen, WoL availability,
  buttons: Power On (WoL), Shut Down, Restart, Sleep, Hibernate, Lock,
  Force Shutdown (hidden behind long-press + extra confirm + reason field).
- Confirmation dialog before Shutdown/Restart/Force Shutdown; optional
  biometric re-auth toggle in settings (default ON for destructive actions).
- State machine in the ViewModel: idle → confirming → sending → waking_up /
  shutting_down → polling → online / unknown / failed. Never set Online from
  "packet sent".
- Direct-LAN WoL (DatagramSocket, broadcast) when on home Wi‑Fi; else
  gateway wake; else show VPN guidance. History list from local audit +
  `GET /power/history` when online.
- No hard-coded IPs/secrets. Discovery: manual IP entry + mDNS `_mycontrol._tcp`
  (agent advertises it; Android lists it). Store per-desktop: name, agent IP,
  MAC, gateway URL, last_seen.

### WoL gateway (Python stdlib only)

- `gateway.py`: HTTPS server (self-signed cert, generated on first run),
  `POST /api/v1/wake`, `GET /api/v1/health`, `GET /api/v1/status` (gateway-side
  probe: ping + ARP check of the registered MAC → `reachable|arp_seen|unseen`,
  never claims power state beyond that), same HMAC auth, JSONL audit,
  `config.json` (registered desktops: name, mac, broadcast, last_seen).
- `install.sh` for Raspberry Pi / Debian (systemd unit, runs as non-root,
  port 18742, LAN-only bind).

### Acceptance mapping (deliver a TESTS.md that runs each)

G1 shutdown, G2 restart, G3 sleep, G4 lock (agent-side scripted test with a
`--dry-run` flag that prints the exact OS command instead of executing, so
tests run safely on a dev machine; real execution only with `--execute`).
G5 WoL packet test (packet bytes verified + loopback UDP capture test).
G6 remote wake via gateway (gateway test: authenticated wake → packet captured
on loopback). G7 status honesty (unit tests: wake timeout → unknown, never
online). G8 unauthenticated request → 401 + audit `auth_failed`, no action.

### Deliverable layout

```
~/workspace/mycontrol-power/
  PROTOCOL.md            (this file)
  README.md              (setup, BIOS/NIC/router/VPN guide, acceptance runbook)
  TESTS.md
  shared/power_protocol.py   (MAC parse, magic packet, HMAC sign/verify, states)
  shared/test_power_protocol.py
  windows-agent/         (agent.py, windows_app.py / GUI notes, install.ps1, requirements: none)
  android-app/           (Gradle project, PowerDashboard + client + WoL sender)
  wol-gateway/           (gateway.py, config.example.json, install.sh, mycontrol-wol.service)
```

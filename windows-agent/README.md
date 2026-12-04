# MyControl — Windows Agent (Section 19: Desktop Power Management)

Python 3.10+ **stdlib + ctypes only** — no pip dependencies. Runs an
authenticated HTTPS server on `0.0.0.0:18741` (LAN only) that lets a paired
Android phone shut down, restart, sleep, hibernate, or lock this Windows
desktop, and advertises itself for discovery via mDNS (`_mycontrol._tcp`).

> **The honest core (see `../PROTOCOL.md`):** a powered-off PC runs no
> Windows code, so no internet command can reach it directly. This agent
> handles power actions **while Windows is running**. Waking a fully-off PC
> is Wake-on-LAN: the Android app sends the Magic Packet on the LAN, or —
> from outside the home — via the always-on **WoL gateway**
> (`../wol-gateway/`) or a **VPN** (WireGuard / Tailscale). The agent
> registers its MAC at startup and reports it in `/status` and in the GUI
> so the phone/gateway know what to wake. Never expose port 18741 or UDP 9
> to the public internet.

## Files

| File | What it is |
|---|---|
| `agent.py` | The agent: HTTPS API, HMAC auth, pairing, power execution, audit log, mDNS |
| `windows_app.py` | Tkinter GUI: dashboard, pairing code, power buttons, WoL checklist, history |
| `install.ps1` | Registers run-at-startup, creates the data dir, prints the WoL checklist |
| `test_agent.py` | Unit + live-server tests (run on Linux or Windows) |

## Install (Windows)

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

This checks Python 3.10+, creates `%APPDATA%\MyControl`, and registers
`HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\MyControlAgent` to
start `pythonw.exe agent.py --execute` at login. No admin rights needed.

Then start it once now:

```powershell
python agent.py --execute
# or open the GUI (it can start the agent for you):
python windows_app.py
```

On first run the agent generates a self-signed TLS certificate
(`%APPDATA%\MyControl\cert.pem` / `key.pem`) using `openssl` if available.
If openssl is missing it falls back to **plain HTTP on the LAN with a loud
warning** — LAN-only use in that case, and never expose the port publicly.
(Windows 10/11 ship `openssl.exe` with the OS in most installs; otherwise
install it or place a `cert.pem`/`key.pem` pair in the data dir.)

## Pairing an Android phone

1. Open `windows_app.py` — the Dashboard shows a 6-digit pairing code
   (expires in 5 minutes, single use; "New pairing code" regenerates it).
2. In the Android app, enter the code once. The agent returns a `device_id`
   + 32-byte secret; the phone stores the secret encrypted, the agent stores
   `device_id → secret` in `%APPDATA%\MyControl\paired_devices.json`
   (current user only).
3. Every later request is HMAC-signed (see `../PROTOCOL.md`): missing or
   invalid auth → `401` + an `auth_failed` audit entry, no action taken.

## API (LAN only, `X-MyControl-Version: 19.1` on every response)

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/status` | `{desktop_name, power_state:"online", last_seen, wol_available, mac, ip, version}` — authenticated |
| `POST` | `/api/v1/power` | `{action, confirm, force, reason, require_reauth}` — authenticated |
| `GET` | `/api/v1/power/history` | Last 50 audit entries, newest first — authenticated |
| `POST` | `/api/v1/pair` | `{pairing_code}` → `{device_id, secret}` |
| `GET/POST` | `/api/v1/local/pairing-code` | Loopback-only, for the GUI |

Power actions: `shutdown | restart | sleep | hibernate | lock | force_shutdown`.

- `shutdown` / `restart` / `force_shutdown` require `confirm: true` (else 400).
- `force_shutdown` additionally requires `force: true`, a non-empty
  `reason`, `require_reauth: true`, **and** a graceful shutdown/restart
  attempted in the last 5 minutes that did not take effect — otherwise
  `409 graceful_first`. It then runs `shutdown /s /f /t 0`.
- `hibernate` returns `409 hibernate_disabled` when `powercfg` reports
  hibernation off (fix: run `powercfg /hibernate on` as administrator).
- Success means **"the OS call was issued"**, not that the end state is
  reached — the phone polls `/status` to verify. After a wake command the
  phone shows `waking_up` until a status poll succeeds (up to 120 s), then
  `unknown` on timeout — never `online` from "packet sent".

Real execution (no simulation):

| Action | OS call |
|---|---|
| shutdown | `shutdown /s /t 0` |
| restart | `shutdown /r /t 0` |
| sleep | `powrprof.SetSuspendState(False, True, False)` |
| hibernate | `powrprof.SetSuspendState(True, False, False)` |
| lock | `user32.LockWorkStation()` |
| force_shutdown | `shutdown /s /f /t 0` (gate above) |

Every execution attempt and its OS return code is written to the audit log
(`%APPDATA%\MyControl\audit.log`, JSONL, one entry per line — never
containing secrets, HMACs, or pairing codes).

## Wake-on-LAN prerequisites (also in the GUI's "WoL Setup" tab)

1. **BIOS/UEFI:** enable Wake-on-LAN (may be named "Power On by PCI-E",
   "Resume by LAN", "Wake on LAN"). Save and exit.
2. **NIC:** Device Manager → Network adapters → Ethernet adapter →
   Properties → Power Management → tick "Allow this device to wake the
   computer" and "Only allow a magic packet to wake the computer";
   Advanced → "Wake on Magic Packet" = Enabled.
3. **Fast Startup OFF:** Power Options → "Choose what the power buttons
   do" → un-tick "Turn on fast startup". Fast Startup leaves the NIC in a
   state that often blocks WoL from a full shutdown (S5).
4. **Wired Ethernet.** WoL over Wi-Fi (WoWLAN) works only on some adapters.
5. **Keep the PC plugged in** — the NIC needs standby power.
6. **Away from home:** use the WoL gateway or a VPN. Never forward UDP 9
   or TCP 18741 to the internet.

The GUI's Dashboard shows the registered MAC and whether WoL looks
available; `/status` reports the same to the phone.

## Testing

Safe testing works on any machine (including this Linux VM) with
`--dry-run` (the default): the agent prints the exact OS command instead
of executing it.

```bash
# run the tests (pytest if installed, else plain python)
python3 -m pytest test_agent.py -v
# or
python3 test_agent.py

# manual smoke test
python3 agent.py --dry-run --plain-http --port 18741 --data-dir /tmp/mc-test &
# pair: read the code from /tmp/mc-test/pairing_code.json, POST /api/v1/pair,
# then call /api/v1/status and /api/v1/power with the HMAC headers
# (see test_agent.py::sign() for the exact signature formula)
```

Real execution is only possible on Windows with `--execute`:

```powershell
python agent.py --execute
```

## mDNS discovery

The agent advertises `_mycontrol._tcp.local` via a stdlib-only mDNS
responder (UDP 224.0.0.251:5353, PTR/SRV/TXT/A). If the socket cannot be
bound (e.g. the port is already in use), the agent logs a warning and keeps
running — the Android app then falls back to manual IP entry. This is a
best-effort advertisement, not a full mDNS stack.

## Data files (`%APPDATA%\MyControl`, or `~/.mycontrol` on dev machines)

- `paired_devices.json` — `device_id → secret` (0600 on POSIX)
- `audit.log` — JSONL audit trail
- `cert.pem` / `key.pem` — self-signed TLS certificate
- `pairing_code.json` — current one-time pairing code (expires in 5 min)

# MyControl — Section 19: Desktop Power Management

Control a Windows desktop's power from an Android phone — on, off,
restart, sleep, hibernate, lock — including waking a fully powered-off
PC, honestly: the app never claims the PC is on until the PC itself
answers.

> **The one fact this whole feature turns on:** a powered-off PC runs
> no Windows code, so no internet command can reach it directly.
> Remote wake therefore has exactly three paths (in priority order):
> same-LAN Magic Packet, the WoL gateway below, or a VPN onto the LAN.
> There is no fourth path, and no button in this project pretends
> otherwise.

## Contents

| Path | What it is |
|---|---|
| `PROTOCOL.md` | **Binding spec** — states, auth, packet format, audit format. Read first. |
| `shared/power_protocol.py` | Python stdlib reference library: MAC parse, Magic Packet, HMAC sign/verify, power-state honesty rules, audit entries |
| `shared/test_power_protocol.py` | Tests for the shared library (49 tests) |
| `windows-agent/` | Windows agent + Windows app (agent subagent) |
| `android-app/` | Android app, PowerDashboard (Android subagent) |
| `wol-gateway/gateway.py` | Always-on LAN gateway: authenticated HTTPS → Magic Packet |
| `wol-gateway/install.sh` | Debian / Raspberry Pi installer (systemd, non-root) |
| `wol-gateway/test_gateway.py` | Gateway tests (14 tests) |
| `TESTS.md` | Acceptance runbook, G1–G8 |

## Architecture

```
                        +------------------+
                        |  Android phone   |
                        |  PowerDashboard  |
                        +--------+---------+
                                 |
              on home Wi-Fi      |      away from home
              (or VPN on LAN)    |      (no VPN)
                                 |
        +------------------------+------------------------+
        |                                                 |
        v                                                 v
  Magic Packet (UDP 9/7,                     HTTPS + HMAC auth
  broadcast, direct)                         to WoL gateway
        |                                    (port 18742, LAN-only)
        |                                                 |
        v                                                 v
  +------------------+                          +------------------+
  | Windows desktop  |                          | WoL gateway      |
  | agent :18741     |  <---- Magic Packet ----- | (Pi / NAS /      |
  | (power actions   |       on the LAN         |  mini-PC)        |
  |  when Windows    |                          +------------------+
  |  is running)     |
  +------------------+
        ^  authenticated GET /status every 5 s while waking_up
        |  (up to 120 s) — "online" ONLY when the agent answers
        |
  Android polls -> online (verified) or unknown (timeout)
```

**What each component can and cannot do:**

| Component | Can | Cannot |
|---|---|---|
| Windows agent (`:18741`, LAN-only) | Shutdown / restart / sleep / hibernate / lock a *running* Windows; report its MAC + status | Wake a PC that is fully off (no code is running) |
| Android direct WoL | Wake a sleeping/off PC *on the same LAN* | Reach a PC across the internet |
| WoL gateway (`:18742`, LAN-only) | Send the Magic Packet on the LAN for a phone anywhere | Know whether the PC actually woke (it only knows packets were sent) |
| VPN (WireGuard / Tailscale) | Make "away" behave exactly like "on the LAN" | Anything by itself — it is a network path, not a wake mechanism |

**State machine (Android ViewModel):**

```
idle -> confirming -> sending -> waking_up / shutting_down -> polling
       -> online (verified by authenticated GET /status)
       -> unknown (poll timeout, 120 s)   <- NEVER "online" from "packet sent"
       -> failed (request rejected / network error)
```

**Power states (exact strings, everywhere):**
`online | offline | sleeping | waking_up | shutting_down | unknown`

- `online` ONLY when the agent answered an authenticated `GET /status`
  within the last 30 s.
- After a wake: `waking_up` until verified `online`; on timeout →
  `unknown` (never `online`, never `offline`-as-"powered off").
- After acknowledged shutdown/restart: `shutting_down`, then
  `unknown` once the agent stops responding.
- `offline` = "agent unreachable and no power action is in flight" —
  a connectivity statement, NOT "the PC is off".
- After acknowledged sleep/hibernate: `sleeping`, `verified: false`
  (sleep vs. off cannot be distinguished remotely without a gateway
  ARP/link check).
- Every status payload carries `state`, `verified`, `basis`
  (`heartbeat | last_command | gateway_probe | unknown`), `last_seen`
  (ISO-8601 UTC), `desktop_name`, `wol_available`.

**Auth (identical on agent + gateway):** pairing once via a 6-digit
code shown in the Windows app → `device_id` (uuid) + `secret` (32
random bytes, base64url). Every request carries
`Authorization: Bearer <device_id>` and
`X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>` where
the HMAC-SHA256 message is
`device_id + "\n" + timestamp + "\n" + nonce + "\n" + METHOD + "\n" +
path + "\n" + sha256_hex(body)`. Skew > 300 s or a reused nonce →
`401`, no action, audit entry `auth_failed`. Reference implementation:
`shared/power_protocol.py` (`sign_request` / `verify_request`).

**Wake-on-LAN packet (identical everywhere):** MAC accepted as
`AA:BB:CC:DD:EE:FF`, `AA-BB-...` or bare hex; Magic Packet = 6 ×
`0xFF` + 16 × MAC = 102 bytes; sent to UDP 9 *and* 7, to
`255.255.255.255`, the subnet directed broadcast, and any configured
`broadcast` — 3 packets per destination per port, 100 ms apart.

## Setup checklists

Do these in order. WoL fails silently when any one item is missed,
and the failure looks identical ("nothing happens") whichever item it
is — so check them off one by one.

### 1. BIOS / UEFI — Wake-on-LAN

Reboot into BIOS/UEFI setup (usually `Del` / `F2` / `F10` at boot).
Settings live under different names per vendor; look for:

- [ ] **Wake on LAN / Wake on PCI-E / Power On By PCI-E** — Enabled.
- [ ] **ErP / EuP Ready / Deep Sleep** — Disabled. (ErP cuts standby
      power to the NIC, which kills WoL.)
- [ ] **Wake on LAN from S5 (soft-off)** — Enabled, if the option
      exists. Some boards only wake from Sleep (S3), not from full
      shutdown (S5) — if yours is one of those, "wake from off" is
      not available on that hardware; sleep-wake still works.
- [ ] **Fast Boot** — Disabled if it offers a "no NIC initialisation"
      mode (some Fast Boot modes skip the NIC, so it never listens).
- [ ] Save, then **shut down from Windows** (not a hard power cut)
      and leave the PSU switch ON and the Ethernet cable plugged in.
      The NIC's link LED should stay lit while the PC is off — if it
      goes dark, the NIC has no standby power and WoL cannot work.

> **Laptops:** WoL over Wi-Fi is unreliable and usually unsupported;
> WoL is an **Ethernet** feature. A laptop on Wi-Fi alone will
> generally not wake. Use a wired dock/Ethernet, or accept that
> laptop wake works only from Sleep, if at all.

### 2. Windows — network adapter (NIC) settings

Device Manager → Network adapters → your Ethernet adapter →
Properties → **Power Management** tab:

- [ ] **Allow this device to wake the computer** — checked.
- [ ] **Only allow a magic packet to wake the computer** — checked
      (so stray traffic doesn't wake the PC; the Magic Packet is
      still the only trigger).
- [ ] **Allow the computer to turn off this device to save power** —
      checked (this is what lets the NIC stay in its low-power
      listening state; unchecking it can *break* WoL on some drivers).

Advanced tab (names vary by driver): set **Wake on Magic Packet** →
Enabled, **Wake on Pattern Match** → Enabled, **Energy Efficient
Ethernet** → Disabled (EEE can drop the link in low-power states),
**Shutdown Wake-On-Lan** → Enabled if present.

Find the MAC to register: `ipconfig /all` → *Physical Address* of the
Ethernet adapter. The Windows agent reports this MAC in
`GET /status` and on its WoL setup screen — use that value in the
Android app and the gateway config, not a Wi-Fi MAC.

### 3. Windows — disable Fast Startup (this is the one everyone misses)

**Why it breaks WoL:** Windows Fast Startup does not do a full
shutdown. It logs you out and then *hibernates the kernel* — the
machine is in a hybrid S4 state, not S5 soft-off. In that state many
NIC drivers never arm the Magic Packet listener (or the BIOS hands
the NIC off differently), so the Magic Packet is ignored and the PC
simply does not wake — with no error anywhere. A full shutdown
(S5) is what WoL is designed for.

- [ ] Control Panel → Power Options → *Choose what the power buttons
      do* → *Change settings that are currently unavailable* →
      **uncheck "Turn on fast startup (recommended)"** → Save.
- [ ] Or, as admin: `powercfg /h off` also disables Fast Startup
      (it disables hibernation entirely — which also disables the
      Hibernate power action; prefer the checkbox if you want to
      keep Hibernate, and check `powercfg /a` to confirm hibernation
      is still available).
- [ ] Verify: shut down, wait 10 s, send a Magic Packet from another
      machine on the LAN (`python3` + `shared/power_protocol.py`
      demo, or the Android app on home Wi-Fi). If it wakes now and
      didn't before, Fast Startup was the cause.

### 4. Windows agent

See `windows-agent/` (agent subagent): install, pair (6-digit code),
enable "run at startup". The agent binds LAN-only on `:18741` with a
self-signed TLS cert. Confirm from the phone on home Wi-Fi:
`GET /api/v1/status` returns `power_state: "online"` and the correct
MAC. Record that MAC in the Android app and in the gateway config.

### 5. WoL gateway (for remote wake)

On an always-on LAN device (Raspberry Pi / NAS / mini-PC):

```bash
sudo ./wol-gateway/install.sh
# edit /opt/mycontrol-wol/config.json (real MAC / broadcast / IP)
sudo -u mycontrol python3 /opt/mycontrol-wol/gateway.py \
  --config /opt/mycontrol-wol/config.json --add-device
sudo systemctl restart mycontrol-wol
curl -k https://<gateway-lan-ip>:18742/api/v1/health
```

Full details: `wol-gateway/README.md`. The gateway is a Python
stdlib HTTPS server on port 18742 with the same HMAC auth as the
agent, a JSONL audit log, and a ping+ARP probe endpoint that reports
`reachable | arp_seen | unseen` — never a power state beyond that.

### 6. Router guidance — what NOT to forward

| Port / service | Forward from the internet? |
|---|---|
| UDP 9 / 7 (WoL) | **NO — never.** A forwarded Magic Packet lets anyone on the internet wake your PC, and broadcast forwarding rarely works anyway. |
| TCP 18741 (Windows agent) | **NO — never.** The agent is LAN-only by design. |
| TCP 18742 (WoL gateway) | **NO — never, as a raw port forward.** Remote access to the gateway is via VPN, or via an authenticated reverse proxy you operate. A raw forward would expose an authenticated-but-internet-facing power-control endpoint. |
| VPN (WireGuard / Tailscale) | **Yes — this is the supported remote path.** The phone joins the LAN, then direct WoL / agent access works exactly as at home. |

Also: some routers have a "WoL" / "wake on LAN" page of their own
(often under LAN tools) — that sends the packet from the router
itself and is a fine substitute for the gateway *while you are logged
into the router*, but it is not a phone-friendly API, so it does not
replace the gateway. If your router has "ARP binding / static ARP"
for the desktop, enable it: after the PC has been off a while, some
routers forget its MAC and the directed broadcast stops reaching it.

## Remote-wake decision table

| Situation | Path | What happens | What "success" means |
|---|---|---|---|
| Phone on home Wi-Fi | Direct WoL (UDP broadcast) | Phone sends the Magic Packet itself | `accepted` = packets sent; then poll agent → `online` or `unknown` |
| Phone away, gateway installed | Gateway wake (`POST /api/v1/wake`) | Phone → HTTPS+HMAC → gateway → Magic Packet on LAN | `accepted` = gateway sent the packets; then poll agent → `online` or `unknown` |
| Phone away, VPN connected | Direct WoL (as if on LAN) | Phone joins the LAN, then direct WoL | Same as home Wi-Fi |
| Phone away, no gateway, no VPN | **No remote wake possible** | App shows VPN/gateway guidance; the Power On button explains why instead of pretending | Nothing is sent; no fake success |
| PC sleeping (S3) | Any WoL path, or gateway probe shows `arp_seen` | Magic Packet wakes from Sleep on most hardware | Poll agent → `online` |
| PC off (S5), WoL-from-S5 unsupported | Any WoL path | Packet sent, PC does not wake | Poll times out → `unknown`; check BIOS S5 option (checklist §1) |
| PC off, Fast Startup on | Any WoL path | Packet likely ignored (hybrid S4) | Poll times out → `unknown`; disable Fast Startup (§3) |
| PC off, Ethernet unplugged / PSU off | Any WoL path | Nothing can wake it | `unknown`; physical action needed |

## Security notes

- **Only paired devices** can execute power commands. Pairing is a
  one-time 6-digit code (5-minute expiry, single use); the secret is
  stored in EncryptedSharedPreferences (Android) and
  `%APPDATA%\MyControl\paired_devices.json` (agent, current user
  only). The gateway keeps its own copy in `config.json` (`0640`,
  `mycontrol` user).
- **Confirmation** is required for Shutdown, Restart and Force
  Shutdown (dialog + optional biometric re-auth, default ON for
  destructive actions). Force Shutdown additionally requires a
  reason, a prior failed graceful attempt within 5 minutes, and
  re-authentication — it runs `shutdown /s /f /t 0` only under that
  gate, never as a first resort.
- **Audit:** every power action and every failed authentication is
  recorded in the JSONL audit log on both sides
  (`%APPDATA%\MyControl\audit.log`, gateway `./audit.log`, Android
  local store). Entries are
  `{ts, device_id, actor, action, target, result, detail, ip}` with
  `result` in `accepted|rejected|failed|verified|timeout`. Secrets,
  HMACs and pairing codes are **never** logged.
- **No unauthenticated execution:** missing/invalid auth → `401`,
  no action, `auth_failed` audit entry. This is tested (G8).
- **No public exposure:** agent `:18741` and gateway `:18742` are
  LAN-only; UDP 9/7 is never forwarded. Both use self-signed TLS
  (generated on first run); the Android app pins/trusts the exact
  certificate for the host — it must not accept arbitrary certs.
- **Ports are not secrets:** hiding a port number is not security.
  The security is the pairing secret + HMAC + nonce + 300 s skew
  window. Rotate the secret (re-pair) if a phone is lost.

## How to run each part

```bash
# Shared library demo (MAC + packet + HMAC round-trip + wake-timeout rule)
python3 shared/power_protocol.py

# Shared library tests (49 tests; pytest also works if installed)
python3 shared/test_power_protocol.py

# WoL gateway tests (14 tests; starts a real HTTPS server on 127.0.0.1)
python3 wol-gateway/test_gateway.py

# WoL gateway (dev run; first run generates cert.pem/key.pem)
cp wol-gateway/config.example.json wol-gateway/config.json  # then edit it
python3 wol-gateway/gateway.py --add-device   # prints device_id + secret once
python3 wol-gateway/gateway.py               # https://<lan-ip>:18742

# Windows agent / Android app: see windows-agent/ and android-app/
# (agent subagent / Android subagent deliverables)
```

## Troubleshooting

| Symptom | Most likely cause | Check |
|---|---|---|
| Wake does nothing, on LAN | Fast Startup on | §3 — uncheck it, retest from full shutdown |
| Wake does nothing, on LAN | BIOS WoL / ErP | §1 — link LED lit while off? S5 wake enabled? ErP disabled? |
| Wake does nothing, on LAN | Wrong MAC / Wi-Fi MAC registered | Use the Ethernet MAC from the agent's `/status` |
| Wake works from Sleep, not from off | Board doesn't support S5 wake | §1 — if no S5 option exists, sleep-wake is the limit of the hardware |
| Wake works on LAN, not via gateway | Gateway on a different subnet/VLAN | Gateway must share the PC's broadcast domain (or use the directed broadcast of the PC's subnet) |
| Wake works on LAN, not via gateway | `broadcast` in gateway config wrong | Set it to the PC subnet's broadcast (e.g. `192.168.1.255`) |
| `401` on wake/status | Clock skew > 300 s, or wrong secret | NTP/time on phone + gateway; re-pair with `--add-device` |
| Dashboard stuck on `waking_up` | PC didn't wake, or agent not reachable | Wait for the 120 s poll timeout → `unknown` is the *correct* outcome; then check the rows above |
| `packets_sent` is 0 / gateway `500` | Gateway host blocks outbound UDP | Firewall on the Pi; check `audit.log` |
| Sleep/Hibernate button returns 409 `hibernate_disabled` | Hibernation off (`powercfg /h off`) | `powercfg /h on` as admin (re-enables Fast Startup's hibernation path too — keep the §3 checkbox off) |

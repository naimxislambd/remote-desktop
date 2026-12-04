# MyControl WoL Gateway

A tiny always-on service on the home LAN that wakes a fully powered-off
Windows desktop on behalf of a phone that is not on the LAN. Python
standard library only — no pip packages.

## Why this exists

A powered-off PC runs no Windows code, so no internet command can reach
it directly. Remote wake has exactly three paths (in priority order):

1. **Same LAN** — the phone sends the Magic Packet directly.
2. **Remote via this gateway** — phone → authenticated HTTPS → gateway →
   Magic Packet on the LAN. This is the *only* component that may wake a
   fully-off PC from outside the home.
3. **Remote via VPN** — the phone joins the home LAN (WireGuard /
   Tailscale), then path 1 applies as if on LAN.

Never expose the Windows agent port (18741) or UDP 9 to the public
internet. No port forwarding of either. Remote access = this gateway's
authenticated HTTPS (LAN-reachable only) or a VPN.

## Files

| File | Purpose |
|---|---|
| `gateway.py` | HTTPS server, port 18742 (LAN-only), HMAC auth, audit log |
| `config.example.json` | Example registry: desktops + paired devices |
| `config.json` | Your real config (created from the example; never commit secrets) |
| `mycontrol-wol.service` | systemd unit (runs as non-root user `mycontrol`) |
| `install.sh` | Debian / Raspberry Pi installer |
| `test_gateway.py` | Tests (run with plain `python3 test_gateway.py`) |
| `cert.pem` / `key.pem` | Self-signed TLS cert, generated on first run |
| `audit.log` | JSONL audit log (one entry per line) |

## Quick start (Raspberry Pi / Debian)

```bash
sudo ./install.sh
# 1. Edit /opt/mycontrol-wol/config.json: real name / MAC / broadcast / IP.
# 2. sudo -u mycontrol python3 /opt/mycontrol-wol/gateway.py \
#      --config /opt/mycontrol-wol/config.json --add-device
#    Copy the printed device_id + secret into the Android app (once).
# 3. sudo systemctl restart mycontrol-wol
# 4. curl -k https://<gateway-lan-ip>:18742/api/v1/health
```

Manual run (dev / test):

```bash
cp config.example.json config.json   # then edit the MAC/IP
python3 gateway.py --add-device      # prints device_id + secret (once)
python3 gateway.py                   # first run generates cert.pem/key.pem
```

## Configuration (`config.json`)

```json
{
  "host": "0.0.0.0",
  "port": 18742,
  "wol_ports": [9, 7],
  "desktops": [
    {"name": "My-PC", "mac": "AA:BB:CC:DD:EE:FF",
     "broadcast": "192.168.1.255", "ip": "192.168.1.50",
     "last_seen": null}
  ],
  "paired_devices": {"<device_id>": "<secret>"}
}
```

- `host` `0.0.0.0` = all LAN interfaces. Set a specific LAN IP to bind
  one interface only. This is still LAN-only: the safety rule is "no
  port forward", not the bind address.
- `broadcast` is the subnet directed broadcast for that desktop's LAN
  (e.g. `192.168.1.255`). If omitted, the gateway also sends to
  `255.255.255.255` and the auto-detected subnet broadcast.
- `ip` is used only for the `/status` ping probe; omit it to probe by
  ARP only.
- `last_seen` is maintained by the agent/operator (last *verified*
  online time). The gateway never sets it from a wake attempt — a wake
  attempt is recorded separately as `last_wake_attempt`.
- `paired_devices` maps a paired Android `device_id` to its secret.
  Add entries only via `--add-device`. The same secret must be stored
  in the Android app; the gateway and the Windows agent keep their own
  copies for their own endpoints.

## API

All responses carry `X-MyControl-Version: 19.1`. Auth (except
`/health`): `Authorization: Bearer <device_id>` and
`X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>` per
PROTOCOL.md — sign the path **without** any query string, and the
exact request body bytes. Skew > 300 s or a reused nonce → 401.

### `GET /api/v1/health` (no auth)

```json
{"status": "ok", "version": "19.1", "service": "mycontrol-wol"}
```

### `GET /api/v1/status` (auth)

Probes each registered desktop and reports only what ping/ARP
actually observed. It never claims a power state beyond that.

```json
{"desktops": [{"name": "My-PC", "mac": "AA:BB:CC:DD:EE:FF",
               "ip": "192.168.1.50", "probe": "reachable",
               "last_seen": "2026-12-04T04:00:00Z"}]}
```

`probe` values:

| Value | Meaning |
|---|---|
| `reachable` | Ping to the desktop's IP answered. |
| `arp_seen` | MAC is in the ARP/neighbour table but ping did not answer. The NIC may be awake in a low-power state — or the entry is stale. Not proof the PC is on. |
| `unseen` | Neither ping nor ARP saw it. Not proof the PC is off. |

Filter one desktop: `GET /api/v1/status?mac=AA:BB:CC:DD:EE:FF`.

### `POST /api/v1/wake` (auth)

Body: `{"mac": "AA:BB:CC:DD:EE:FF", "broadcast": "192.168.1.255"}`
(`broadcast` optional — overrides the registered value for this call.)

```json
{"accepted": true, "packets_sent": 12}
```

**`accepted` means the packets were sent on the LAN, NOT that the PC
woke.** The phone must then poll the Windows agent (`GET /status`,
every 5 s, up to 120 s); on timeout the dashboard shows `unknown`,
never `online`. Default send: 3 packets per destination to each of
UDP 9 and 7 — with the default destinations (255.255.255.255 + subnet
broadcast) that is 12 packets; a configured `broadcast` adds 6 more.

Errors: `400` invalid MAC/body, `401` unauthenticated (audit entry
`auth_failed`, no packet sent), `500` send failure — including the
case where the OS refused every send (`packets_sent` would be 0); the
gateway never reports `accepted: true` when nothing was sent.

## Audit log (`audit.log`, JSONL)

One JSON object per line, PROTOCOL.md format:
`{ts, device_id, actor, action, target, result, detail, ip}` with
`result` in `accepted|rejected|failed|verified|timeout`. Every wake
attempt and every failed authentication is logged. Secrets, HMACs and
pairing codes are never logged.

```bash
tail -f /opt/mycontrol-wol/audit.log
```

## Security notes

- Pairing secrets live in `config.json` — file is `0640`,
  owned by `mycontrol`. Do not copy it to a shared machine, do not
  commit it.
- The TLS certificate is self-signed and generated on first run
  (`openssl req -x509`, 825 days). The Android app must pin or
  explicitly trust this certificate for the gateway host; do not
  accept arbitrary certificates.
- The gateway binds the LAN only and the systemd unit runs it as the
  non-root `mycontrol` user with `NoNewPrivileges` and a private
  `/tmp`. It still needs outbound UDP 9/7 — that is all.
- If you need remote access without a VPN, put the gateway behind an
  authenticated reverse proxy you operate (or Tailscale/WireGuard).
  A raw port forward of TCP 18742 would expose an authenticated but
  internet-facing power-control endpoint — do not do it.

## Troubleshooting

| Symptom | Check |
|---|---|
| Wake works on LAN, not via gateway | Gateway on the same LAN/subnet as the PC? `broadcast` in config correct? PC's NIC WoL enabled (see root README)? |
| `401` on every request | Clock skew > 300 s between phone and gateway (check time/NTP); secret mismatch — re-pair with `--add-device`. |
| `packets_sent` is 0 | UDP sends failing on the gateway host (firewall/SELinux/AppArmor blocking outbound UDP); check `audit.log`. |
| Gateway starts, phone can't reach it | Phone on the same LAN or VPN? Firewall on the Pi (`ufw allow 18742/tcp` from LAN only)? `curl -k https://<ip>:18742/api/v1/health`. |
| Cert error in the app | Self-signed cert: the app must trust this exact cert (pin it); regenerating the cert requires re-trusting. |

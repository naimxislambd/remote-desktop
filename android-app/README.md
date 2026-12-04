# MyControl Power — Android app (Section 19: Desktop Power Management)

Kotlin + Jetpack Compose app that controls a Windows desktop's power from an
Android phone. It implements the shared protocol in
`../PROTOCOL.md` exactly — same API paths, same HMAC auth, same power-state
strings, same honesty rules. Read that file first; this README only covers
the Android side.

## What it does

- **Power Dashboard** — desktop name, status chip with the exact state string
  (`online | offline | sleeping | waking_up | shutting_down | unknown`) plus a
  verified/unverified badge, last seen, WoL availability, and buttons for
  Power On, Shut Down, Restart, Sleep, Hibernate, Lock. Force Shutdown is
  hidden until you long-press Shut Down, and then still needs a reason,
  confirmation, and (by default) biometric re-auth.
- **Wake-on-LAN** — direct Magic Packet from the phone on the home LAN, or via
  the WoL gateway when away (see "Wake paths" below).
- **Pairing** — enter the one-time 6-digit code shown by the Windows app;
  the returned secret is stored in EncryptedSharedPreferences, never in plain
  text, never in logs.
- **Audit history** — every power action is appended to a local JSONL log and
  shown on the dashboard, alongside the agent's own history when online.

## Build

Requires a JDK 17+ and Gradle 8.5 (the launcher downloads it once if it is
not installed).

```sh
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

> Note: `./gradlew` here is a small launcher script, not the stock wrapper —
> no wrapper jar is bundled in this repo. It uses an installed Gradle 8.5+
> when present, otherwise downloads the Gradle 8.5 distribution once into
> `~/.gradle-dist`. `gradlew.bat` (Windows) requires Gradle on PATH.

Stack: Kotlin 1.9.22, AGP 8.2.2, Compose BOM 2024.02.00, minSdk 26,
targetSdk 34, namespace `com.mycontrol.power`. Dependencies are androidx
only (`core-ktx`, `activity-compose`, `lifecycle-viewmodel-compose`,
`security-crypto` for the encrypted secret store, `biometric` for re-auth) —
no paid libraries. Networking uses plain `HttpURLConnection` on purpose, so
there is no extra HTTP dependency to audit.

## Pair

1. On the Windows PC, open MyControl → Power → **Pair a phone**. A 6-digit
   code appears (expires in 5 minutes, single use).
2. In this app (first launch shows the pairing screen), enter the desktop's
   LAN IP (or tap **Discover desktops on LAN** — mDNS `_mycontrol._tcp`),
   the port (default 18741), the code, and an optional display name.
3. Tap **Pair**. The app stores the returned `device_id` + secret and
   immediately verifies with an authenticated `GET /status` to learn the
   desktop name, MAC address, and WoL availability.

To pair another PC later: Dashboard → **Add PC**. To remove a pairing:
Settings → **Unpair this desktop**.

## Wake paths (how Power On works)

A fully powered-off PC runs no Windows code, so no internet command can reach
it. There are exactly three paths, in priority order:

1. **Same LAN (phone on home Wi-Fi)** — the app sends the Magic Packet
   directly: 6 × `0xFF` + 16 × MAC (102 bytes), UDP ports 9 and 7, to
   `255.255.255.255`, the subnet directed broadcast, and any configured
   broadcast address; 3 packets per destination, 100 ms apart.
2. **Remote via gateway** — if the phone is not on Wi-Fi and a gateway URL is
   set (Settings → Gateway URL, e.g. `https://192.168.1.5:18742`), the app
   sends an authenticated `POST /api/v1/wake` to the always-on WoL gateway on
   the home LAN, which sends the Magic Packet locally. The gateway is the
   only component that may wake a fully-off PC from outside the home.
3. **Remote via VPN** — join the home LAN over WireGuard / Tailscale, then
   path 1 applies as if on LAN.

If none of these applies, Power On fails with VPN guidance instead of
pretending it worked. Never port-forward the agent (18741) or UDP 9 to the
public internet. The Windows side needs WoL enabled in BIOS/UEFI and on the
Ethernet adapter, and the PC must stay connected to mains power — see the
project `../README.md` for the BIOS / NIC / router guide.

## Honesty rules (binding — do not weaken)

- `online` is set **only** when an authenticated `GET /status` succeeds.
  "Packet sent" or "command accepted" never means online.
- After Power On, the state is `waking_up` while the app polls `GET /status`
  every 5 s for up to 120 s. On timeout the state becomes `unknown` — never
  `online`, never `offline` presented as "powered off".
- After an acknowledged shutdown/restart, the state is `shutting_down`, then
  `unknown` once the agent stops responding.
- `offline` means "agent unreachable and no power action is in flight" — a
  connectivity statement, not "the PC is off".
- After an acknowledged sleep/hibernate, the state is `sleeping` with
  `verified: false` and basis `last_command` — sleep vs. off cannot be
  distinguished remotely.
- Every status display carries the `verified` / `unverified` badge and the
  basis (`heartbeat | last_command | gateway_probe | unknown`).

## Security

- Every request carries `Authorization: Bearer <device_id>` and
  `X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>`, where the
  message is `device_id + "\n" + timestamp + "\n" + nonce + "\n" + METHOD +
  "\n" + path + "\n" + sha256_hex(body)` and the HMAC key is the pairing
  secret (see `HmacAuth` in `data/PowerClient.kt`). Missing/invalid auth is
  a 401 and no action runs.
- Shutdown / Restart / Force Shutdown always show a confirmation dialog.
  Biometric re-auth before destructive actions is ON by default (Settings can
  turn it off).
- Force Shutdown additionally requires a non-empty reason AND a graceful
  shutdown/restart accepted in the last 5 minutes — the agent enforces the
  same gate and answers 409 `graceful_first` otherwise. It runs
  `shutdown /s /f /t 0` on the PC only then.
- The agent and gateway use TLS with a self-signed certificate (LAN-only).
  `SelfSignedSsl` in `data/PowerClient.kt` accepts that certificate for
  agent/gateway hosts only; it is never used for public hosts, and HMAC auth
  still applies to every request. Pinning the agent certificate fingerprint
  at pairing time is a planned hardening (TODO in the code).
- All power actions are written to the local audit log (`audit.log`, JSONL in
  the app's private files dir). Secrets, HMACs, and pairing codes are never
  logged.

## Project layout

```
android-app/
  settings.gradle.kts  gradle.properties  build.gradle.kts
  gradlew  gradlew.bat  gradle/wrapper/gradle-wrapper.properties
  README.md (this file)
  app/
    build.gradle.kts
    proguard-rules.pro
    src/main/AndroidManifest.xml
    src/main/res/values/{themes,strings}.xml
    src/main/java/com/mycontrol/power/
      MainActivity.kt                 single-activity host, state-based nav
      model/Models.kt                 PowerState / PowerAction / Desktop /
                                      StatusPayload / AuditEntry
      data/PowerClient.kt             agent HTTP API + HMAC signing + self-signed TLS
      data/WolSender.kt               Magic Packet (UDP 9 + 7, broadcast)
      data/GatewayClient.kt           POST /api/v1/wake + GET /api/v1/health
      data/DesktopStore.kt            desktops + EncryptedSharedPreferences secrets
      data/AuditLog.kt                local JSONL audit log
      data/Discovery.kt               mDNS _mycontrol._tcp discovery
      auth/BiometricAuth.kt           BiometricPrompt re-auth
      viewmodel/PowerViewModel.kt     honest state machine + polling
      ui/PowerDashboard.kt            dashboard + confirm dialogs + history
      ui/PairingScreen.kt             6-digit pairing + manual IP + discovery
      ui/SettingsScreen.kt            biometric toggle, gateway URL, unpair
```

## Verification status

No full APK build was run in this VM: it has no JDK/Gradle, and the Gradle
daemon cannot run here (see `~/AGENTS.md`). What was verified instead:

- All XML resources parse (`AndroidManifest.xml`, `themes.xml`,
  `strings.xml`).
- Every Kotlin file is brace/paren balanced and every `com.mycontrol.power.*`
  import resolves to a class that exists in this project; every Compose /
  androidx symbol used is in a declared dependency (see the check script
  output below — the checker is not part of the deliverable).
- Package names are consistent (`com.mycontrol.power` and subpackages).
- The state machine was reviewed against PROTOCOL.md: no code path sets
  `ONLINE` except a successful authenticated `GET /status`; wake timeout
  yields `UNKNOWN`; the force-shutdown gate is enforced locally and by the
  agent's 409.

Symbols NOT verifiable without an Android toolchain (listed honestly):

- Compose compiler / AGP resolution of the pinned versions (AGP 8.2.2,
  Kotlin 1.9.22, Compose BOM 2024.02.00, security-crypto 1.1.0-alpha06,
  biometric 1.2.0-alpha05) — versions are the current stable pins for this
  stack, but `./gradlew assembleDebug` on a machine with a JDK is the real
  check. Run it before release.
- `EncryptedSharedPreferences.create` / `MasterKey` runtime behaviour on
  device (API 26+ is within its supported range).
- `NsdManager` discovery against a real advertising agent (manual IP entry
  is the guaranteed path).
- BiometricPrompt behaviour on a device without enrolled biometrics (the
  code falls back to device credential; the UI also skips the prompt when
  `canAuthenticate` is false).

## Acceptance mapping (Section 19 §G)

G1 shutdown, G2 restart, G3 sleep, G4 lock — Dashboard buttons → agent
`POST /api/v1/power`; acceptance is verified by polling, not by the tap.
G5 wake a sleeping/powered-off PC — Power On → `WolSender` direct packet or
gateway wake, then 120 s polling. G6 remote wake — gateway path (needs the
gateway running on the home LAN) or VPN + direct packet. G7 status honesty —
the state machine above; wake timeout is reported as `unknown`. G8
unauthorised users — no pairing secret means no signed request is possible;
the agent answers 401 and takes no action.

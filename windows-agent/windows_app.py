#!/usr/bin/env python3
"""
MyControl — Section 19: Desktop Power Management
Windows app GUI (windows_app.py)

Tkinter GUI for the Windows desktop. Shows the desktop name, online status,
MAC / Wake-on-LAN availability, the one-time pairing code, power buttons
(with confirmation dialogs for destructive actions), the audit history,
and a WoL setup checklist screen.

The GUI runs on the same machine as the agent, so local power buttons call
the agent's own execution path directly (the logged-in console user is the
authorized actor; every action is written to the same JSONL audit log with
actor "local-gui"). Remote control from Android always goes through the
agent's HMAC-authenticated HTTPS API — never through this GUI.

If the agent is not already running, the GUI offers to start it
(the sibling MyControlAgent.exe in the installed build, ``agent.py
--execute`` on Windows in a source checkout, ``--dry-run`` elsewhere).

Pairing codes always come from the RUNNING server process via its
loopback-only /api/v1/local/pairing-code endpoint: the GUI's own
in-process Agent instance has a different code, and showing that one
makes the phone's pairing always fail.

Usage:
    python3 windows_app.py [--data-dir DIR]
"""

from __future__ import annotations

import json
import os
import platform
import ssl
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import agent as agent_mod
except ImportError:  # running from another directory
    agent_mod = None

APP_TITLE = "MyControl — Desktop Power Management"
AGENT_PORT = 18741


class App:
    def __init__(self, root: tk.Tk, data_dir: str | None = None):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("640x560")
        self.data_dir = data_dir or agent_mod.default_data_dir() \
            if agent_mod else os.path.expanduser("~/.mycontrol")
        self.agent = None
        self.agent_proc: subprocess.Popen | None = None
        self._pairing_code = "------"
        self._pairing_expires = ""
        # State of the RUNNING agent server, probed on loopback by a
        # background thread (never block the UI thread on HTTP).
        # The pairing code the phone needs is the SERVER's code — the GUI's
        # in-process Agent instance has its own different code, so the GUI
        # must never display that one when a server is running.
        self._server_state = {"online": False, "tls": None,
                              "code": None, "expires": 0.0}
        self._build_ui()
        self._init_agent()
        self._refresh_pairing_code()
        self._refresh_status()
        self._refresh_history()
        threading.Thread(target=self._probe_server_loop,
                         daemon=True).start()

    # -- agent lifecycle ---------------------------------------------------

    def _init_agent(self):
        if agent_mod is None:
            self._set_status("agent.py not found next to windows_app.py")
            return
        # Reuse a live agent object in-process for local power actions.
        # On Windows the GUI performs real power actions; on dev machines
        # it stays in dry-run (prints the exact OS command instead).
        self.agent = agent_mod.Agent(
            data_dir=self.data_dir,
            dry_run=platform.system() != "Windows")
        self._set_status(
            f"Agent ready ({'EXECUTE' if platform.system() == 'Windows' else 'dry-run'} "
            f"in GUI; server: http://127.0.0.1:{AGENT_PORT})")

    def _start_agent_server(self):
        """Start the agent server.

        In the installed build this launches the sibling MyControlAgent.exe
        next to this GUI exe. (The old code ran ``agent.py`` with
        sys.executable, which cannot work in the PyInstaller build: there is
        no agent.py file in dist/ and sys.executable IS this GUI exe, so it
        just opened a second GUI window and no server ever listened.)
        In a source checkout it falls back to ``agent.py`` with the
        current Python interpreter.
        """
        if self._server_state.get("online"):
            messagebox.showinfo("Agent", "The agent server is already running.")
            return
        if self.agent_proc is not None and self.agent_proc.poll() is None:
            messagebox.showinfo("Agent", "The agent server is already running.")
            return
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        agent_exe = os.path.join(exe_dir, "MyControlAgent.exe")
        mode = "--execute" if platform.system() == "Windows" else "--dry-run"
        if os.path.exists(agent_exe):
            cmd = [agent_exe, mode]
        else:
            script = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), "agent.py")
            if not os.path.exists(script):
                messagebox.showerror(
                    "Agent",
                    "Could not find MyControlAgent.exe next to this app.\n\n"
                    "Run MyControlAgent.exe yourself from a Command Prompt "
                    "in the same folder, then pair from the phone.")
                return
            cmd = [sys.executable, script, mode]
        try:
            self.agent_proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
            self._set_status("Agent server starting…")
            messagebox.showinfo(
                "Agent started",
                f"Agent server starting on port {AGENT_PORT}.\n"
                f"Mode: {'EXECUTE' if platform.system() == 'Windows' else 'dry-run'}.\n\n"
                f"The pairing code will appear on the Dashboard once the "
                f"server is online.")
        except OSError as exc:
            messagebox.showerror("Agent", f"Could not start agent: {exc}")

    # -- loopback API to the running server -------------------------------
    # The phone pairs against the RUNNING server process, so the pairing
    # code must come from that process — via its loopback-only endpoint
    # GET/POST /api/v1/local/pairing-code — never from this GUI's own
    # in-process Agent instance, whose code is different and will always
    # be rejected by the server.

    def _local_api(self, method: str, path: str):
        """Call the agent server on loopback. Returns parsed JSON or None.

        Tries https first (the server uses a self-signed cert, so the
        context is unverified on purpose — loopback only), then plain http
        for servers running without a certificate.
        """
        for scheme in ("https", "http"):
            url = f"{scheme}://127.0.0.1:{AGENT_PORT}{path}"
            try:
                req = urllib.request.Request(url, method=method)
                ctx = ssl._create_unverified_context()
                with urllib.request.urlopen(req, timeout=2,
                                           context=ctx) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except Exception:
                continue
        return None

    def _probe_server_loop(self):
        """Background probe: keep _server_state current (code, TLS, online)."""
        while True:
            try:
                data = self._local_api("GET", "/api/v1/local/pairing-code")
                if data and data.get("code"):
                    self._server_state = {
                        "online": True,
                        "tls": self._probe_tls(),
                        "code": data["code"],
                        "expires": self._parse_expiry(
                            data.get("expires_at", "")),
                    }
                else:
                    self._server_state = {"online": False, "tls": None,
                                          "code": None, "expires": 0.0}
            except Exception:
                self._server_state = {"online": False, "tls": None,
                                      "code": None, "expires": 0.0}
            time.sleep(5)

    def _probe_tls(self):
        """True if the server answers https on loopback, else False/None."""
        try:
            req = urllib.request.Request(
                f"https://127.0.0.1:{AGENT_PORT}/api/v1/local/pairing-code",
                method="GET")
            with urllib.request.urlopen(
                    req, timeout=2,
                    context=ssl._create_unverified_context()) as resp:
                resp.read()
            return True
        except Exception:
            return False

    @staticmethod
    def _parse_expiry(expires_at: str) -> float:
        try:
            from datetime import datetime, timezone
            return datetime.strptime(
                expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc).timestamp()
        except (ValueError, TypeError):
            return 0.0

    # -- UI -----------------------------------------------------------------

    def _build_ui(self):
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self.tab_dash = ttk.Frame(nb)
        self.tab_power = ttk.Frame(nb)
        self.tab_wol = ttk.Frame(nb)
        self.tab_hist = ttk.Frame(nb)
        nb.add(self.tab_dash, text="Dashboard")
        nb.add(self.tab_power, text="Power")
        nb.add(self.tab_wol, text="WoL Setup")
        nb.add(self.tab_hist, text="History")

        # Dashboard ------------------------------------------------------
        ttk.Label(self.tab_dash, text="Desktop", font=("", 11, "bold")).grid(
            row=0, column=0, sticky="w", padx=8, pady=6)
        self.lbl_name = ttk.Label(self.tab_dash, text="—")
        self.lbl_name.grid(row=0, column=1, sticky="w", padx=8, pady=6)
        ttk.Label(self.tab_dash, text="Status", font=("", 11, "bold")).grid(
            row=1, column=0, sticky="w", padx=8, pady=6)
        self.lbl_status = ttk.Label(self.tab_dash, text="Unknown")
        self.lbl_status.grid(row=1, column=1, sticky="w", padx=8, pady=6)
        ttk.Label(self.tab_dash, text="MAC address",
                  font=("", 11, "bold")).grid(row=2, column=0, sticky="w",
                                              padx=8, pady=6)
        self.lbl_mac = ttk.Label(self.tab_dash, text="—")
        self.lbl_mac.grid(row=2, column=1, sticky="w", padx=8, pady=6)
        ttk.Label(self.tab_dash, text="Wake-on-LAN",
                  font=("", 11, "bold")).grid(row=3, column=0, sticky="w",
                                              padx=8, pady=6)
        self.lbl_wol = ttk.Label(self.tab_dash, text="—")
        self.lbl_wol.grid(row=3, column=1, sticky="w", padx=8, pady=6)
        ttk.Label(self.tab_dash, text="Agent port",
                  font=("", 11, "bold")).grid(row=4, column=0, sticky="w",
                                              padx=8, pady=6)
        self.lbl_port = ttk.Label(self.tab_dash, text=f"{AGENT_PORT} (LAN only)")
        self.lbl_port.grid(row=4, column=1, sticky="w", padx=8, pady=6)

        ttk.Label(self.tab_dash, text="Pairing code (Android setup)",
                  font=("", 11, "bold")).grid(row=5, column=0, sticky="w",
                                              padx=8, pady=(16, 2))
        self.lbl_code = ttk.Label(self.tab_dash, text="------",
                                  font=("Consolas", 22, "bold"))
        self.lbl_code.grid(row=6, column=0, columnspan=2, sticky="w",
                           padx=8, pady=2)
        self.lbl_code_exp = ttk.Label(self.tab_dash, text="")
        self.lbl_code_exp.grid(row=7, column=0, columnspan=2, sticky="w",
                               padx=8, pady=2)
        ttk.Button(self.tab_dash, text="New pairing code",
                   command=self._new_pairing_code).grid(
                       row=8, column=0, sticky="w", padx=8, pady=8)
        ttk.Button(self.tab_dash, text="Start agent server",
                   command=self._start_agent_server).grid(
                       row=8, column=1, sticky="w", padx=8, pady=8)
        ttk.Label(self.tab_dash,
                  text="Enter the 6-digit code once in the Android app to "
                       "pair it.\nThe code expires in 5 minutes and works "
                       "only once.",
                  wraplength=560, justify="left").grid(
                          row=9, column=0, columnspan=2, sticky="w",
                          padx=8, pady=6)

        # Power ----------------------------------------------------------
        ttk.Label(self.tab_power,
                  text="Power actions run on THIS desktop. Shutdown, "
                       "Restart and Force Shutdown ask for confirmation.",
                  wraplength=560, justify="left").pack(
                          anchor="w", padx=8, pady=8)
        for label, action in (("Power OFF (Shut Down)", "shutdown"),
                              ("Restart", "restart"),
                              ("Sleep", "sleep"),
                              ("Hibernate", "hibernate"),
                              ("Lock Screen", "lock")):
            ttk.Button(self.tab_power, text=label, width=32,
                       command=lambda a=action, l=label: self._power(a, l)
                       ).pack(anchor="w", padx=8, pady=4)
        ttk.Separator(self.tab_power, orient="horizontal").pack(
            fill="x", padx=8, pady=10)
        ttk.Label(self.tab_power,
                  text="Force Shutdown — only when a graceful shutdown was "
                       "already attempted in the last 5 minutes and the PC "
                       "is still running. Requires a reason.",
                  wraplength=560, justify="left").pack(
                          anchor="w", padx=8, pady=4)
        self.force_reason = ttk.Entry(self.tab_power, width=48)
        self.force_reason.insert(0, "Reason for force shutdown…")
        self.force_reason.pack(anchor="w", padx=8, pady=4)
        ttk.Button(self.tab_power, text="FORCE SHUTDOWN", width=32,
                   command=self._force_shutdown).pack(
                       anchor="w", padx=8, pady=4)

        # WoL setup checklist ---------------------------------------------
        ttk.Label(self.tab_wol, text="Wake-on-LAN setup checklist",
                  font=("", 12, "bold")).pack(anchor="w", padx=8, pady=8)
        checks = [
            ("1. BIOS/UEFI: enable Wake-on-LAN (may be called “Power On by "
             "PCI-E / PCIe device”, “Resume by LAN”, or “Wake on LAN”). "
             "Save and exit."),
            ("2. Windows NIC: Device Manager → Network adapters → your "
             "Ethernet adapter → Properties → Power Management → tick "
             "“Allow this device to wake the computer” and “Only allow a "
             "magic packet to wake the computer”."),
            ("3. Windows NIC: same adapter → Advanced → “Wake on Magic "
             "Packet” = Enabled."),
            ("4. Fast Startup OFF: Control Panel → Power Options → “Choose "
             "what the power buttons do” → un-tick “Turn on fast startup”. "
             "Fast Startup leaves the NIC in a state that often blocks WoL "
             "from a full shutdown (S5)."),
            ("5. Use a wired Ethernet connection. WoL over Wi-Fi is "
             "supported only on some adapters (WoWLAN) and is unreliable."),
            ("6. Keep the PC plugged in. A fully unplugged PC cannot wake; "
             "the NIC needs standby power (most desktops keep it while the "
             "PSU switch is on)."),
            ("7. Same LAN: the Android app sends the Magic Packet to the "
             "broadcast address. Away from home: use the WoL gateway "
             "(always-on device on the home LAN) or a VPN (WireGuard / "
             "Tailscale) — never forward UDP 9 or port 18741 to the "
             "internet."),
            ("8. Router: no port forwarding for WoL. If the gateway is "
             "used, only the gateway's authenticated HTTPS port is "
             "reachable, and only via the gateway — never the agent port."),
        ]
        for text in checks:
            ttk.Label(self.tab_wol, text="•  " + text, wraplength=580,
                      justify="left").pack(anchor="w", padx=10, pady=4)

        # History ----------------------------------------------------------
        self.txt_history = scrolledtext.ScrolledText(
            self.tab_hist, width=76, height=26, state="disabled")
        self.txt_history.pack(fill="both", expand=True, padx=8, pady=8)
        ttk.Button(self.tab_hist, text="Refresh history",
                   command=self._refresh_history).pack(
                       anchor="w", padx=8, pady=4)

        self.statusbar = ttk.Label(self.root, text="", relief="sunken",
                                   anchor="w")
        self.statusbar.pack(side="bottom", fill="x")

    # -- refreshers ----------------------------------------------------------

    def _set_status(self, text: str):
        self.statusbar.config(text=text)

    def _refresh_status(self):
        # Show the REAL serving mode (TLS vs plain HTTP) from the running
        # server probe — never claim TLS when the agent fell back, and
        # never claim "Online" when no server is listening on the port.
        server = self._server_state
        tls = server.get("tls")
        if tls is None:
            try:
                data_dir = (self.agent.data_dir if self.agent is not None
                            else agent_mod.default_data_dir())
                with open(os.path.join(data_dir, "server_status.json"),
                          encoding="utf-8") as f:
                    tls = json.load(f).get("tls")
            except (OSError, ValueError, AttributeError):
                tls = None
        if tls is None and self.agent is not None:
            tls = getattr(self.agent, "tls_active", None)
        if tls is True:
            self.lbl_port.config(text=f"{AGENT_PORT} (LAN only, TLS)")
        elif tls is False:
            self.lbl_port.config(
                text=f"{AGENT_PORT} (LAN only, plain HTTP — no TLS cert)")
        else:
            self.lbl_port.config(text=f"{AGENT_PORT} (LAN only)")
        if self.agent is not None:
            self.lbl_name.config(text=self.agent.desktop_name)
            if server.get("online"):
                self.lbl_status.config(
                    text="Online — agent running on this PC")
            else:
                self.lbl_status.config(
                    text="Offline — agent server is not running "
                         "(click Start agent server)")
            self.lbl_mac.config(text=self.agent.mac or "not detected")
            self.lbl_wol.config(
                text=("Available — Ethernet adapter registered"
                      if self.agent.wol_available else
                      "Unavailable — no WoL-capable Ethernet adapter found"))
        self.root.after(5000, self._refresh_status)

    def _refresh_pairing_code(self):
        # Prefer the RUNNING server's code (what the phone must enter).
        # Only fall back to this GUI's in-process code when no server is
        # running — and then pairing cannot work until it is started.
        server = self._server_state
        if server.get("online") and server.get("code"):
            code = server["code"]
            expires = server.get("expires") or 0.0
            self._pairing_code = code
            self.lbl_code.config(text=" ".join(code[i:i + 3] for i in (0, 3)))
            remaining = max(0, int(expires - time.time()))
            self.lbl_code_exp.config(
                text=f"Expires in {remaining // 60}:{remaining % 60:02d} "
                     f"(single use)")
        elif self.agent is not None:
            code, expires = self.agent.current_pairing_code()
            if code is None:
                code = self.agent._generate_pairing_code()
                _, expires = self.agent.current_pairing_code()
            self._pairing_code = code
            self.lbl_code.config(text=" ".join(code[i:i + 3] for i in (0, 3)))
            remaining = max(0, int(expires - time.time()))
            self.lbl_code_exp.config(
                text=f"Expires in {remaining // 60}:{remaining % 60:02d} "
                     f"(single use — start the agent server first)")
        self.root.after(1000, self._refresh_pairing_code)

    def _new_pairing_code(self):
        # Regenerate the RUNNING server's code via loopback, so the code
        # shown is the one the server will accept.
        data = self._local_api("POST", "/api/v1/local/pairing-code")
        if data and data.get("code"):
            self._server_state = {
                "online": True,
                "tls": self._server_state.get("tls"),
                "code": data["code"],
                "expires": self._parse_expiry(data.get("expires_at", "")),
            }
            self._refresh_pairing_code()
            self._set_status("New pairing code generated (5 min, single use).")
            return
        if self.agent is None:
            return
        self.agent._generate_pairing_code()
        self._refresh_pairing_code()
        self._set_status(
            "New pairing code generated locally — start the agent server "
            "first, or the phone will reject it.")

    def _refresh_history(self):
        if self.agent is None:
            return
        entries = self.agent.history()
        self.txt_history.config(state="normal")
        self.txt_history.delete("1.0", "end")
        if not entries:
            self.txt_history.insert("end", "No audit entries yet.\n")
        for e in entries:
            self.txt_history.insert(
                "end",
                f"{e.get('ts','')}  {e.get('action',''):<14} "
                f"{e.get('result',''):<10} {e.get('detail','')}\n")
        self.txt_history.config(state="disabled")

    # -- power actions -------------------------------------------------------

    def _power(self, action: str, label: str):
        if self.agent is None:
            messagebox.showerror("Agent", "Agent is not initialised.")
            return
        if action in ("shutdown", "restart"):
            if not messagebox.askyesno(
                    "Confirm",
                    f"{label} this desktop now?\n\n"
                    f"This will {'shut down' if action == 'shutdown' else 'restart'} "
                    f"the PC. Unsaved work may be lost."):
                return
        if action == "hibernate" and not agent_mod.hibernate_enabled():
            messagebox.showerror(
                "Hibernate unavailable",
                "Hibernation is disabled on this PC.\n\n"
                "Enable it from an elevated Command Prompt:\n"
                "    powercfg /hibernate on")
            return
        self._run_local(action, label)

    def _force_shutdown(self):
        if self.agent is None:
            return
        reason = self.force_reason.get().strip()
        if not reason or reason.startswith("Reason for"):
            messagebox.showerror("Force Shutdown",
                                 "A reason is required for force shutdown.")
            return
        if not messagebox.askyesno(
                "Confirm FORCE SHUTDOWN",
                "FORCE SHUTDOWN powers the PC off immediately, even if apps "
                "have unsaved work.\n\nIt is only allowed after a graceful "
                "shutdown/restart was attempted in the last 5 minutes and "
                "did not take effect.\n\nContinue?"):
            return
        status, payload = self.agent.handle_power(
            {"action": "force_shutdown", "confirm": True, "force": True,
             "reason": reason, "require_reauth": True},
            device_id="local-gui", ip="127.0.0.1")
        if status == 409:
            messagebox.showerror(
                "Force shutdown blocked",
                payload.get("detail", "Graceful shutdown first."))
        elif status == 200:
            messagebox.showinfo("Force Shutdown",
                                "Force shutdown accepted — the PC will power "
                                "off now.")
        else:
            messagebox.showerror("Force Shutdown",
                                 f"Failed ({status}): {payload}")
        self._refresh_history()

    def _run_local(self, action: str, label: str):
        # Local console user: execute via the agent's own path, audited as
        # actor local-gui. The GUI runs in dry-run by default on non-Windows
        # dev machines; on Windows use --execute semantics via handle_power
        # with the agent's dry_run flag honoured.
        status, payload = self.agent.handle_power(
            {"action": action, "confirm": True},
            device_id="local-gui", ip="127.0.0.1")
        if status == 200:
            detail = payload.get("detail", "")
            messagebox.showinfo(label, f"Accepted: {label}.\n\n{detail}")
        elif status == 409:
            messagebox.showerror(label, payload.get("detail", "Blocked."))
        else:
            messagebox.showerror(label, f"Failed ({status}): {payload}")
        self._refresh_history()

    def on_close(self):
        if self.agent_proc is not None and self.agent_proc.poll() is None:
            self.agent_proc.terminate()
        self.root.destroy()


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="MyControl Windows app GUI")
    parser.add_argument("--data-dir", default=None)
    args = parser.parse_args(argv)
    root = tk.Tk()
    app = App(root, data_dir=args.data_dir)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

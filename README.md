# NetScope Audit — Authorized Network Discovery & Defensive Security Auditing

NetScope Audit is a modular, cross-platform Python desktop GUI (`PyQt6`) for authorized local network asset discovery, non-intrusive service and OS auditing, read-only NVD CVE enrichment, finding deduplication and triage, scan comparison, and audit report generation.

> **Authorization Notice:** Run NetScope Audit only on networks and devices you own or have explicit written authorization to audit. Intrusive active checks (such as OWASP ZAP active scan or the opt-in `ssh-auth-methods` script) are disabled by default or gated behind confirmation dialogs.

---

## Features & Dashboard Views

NetScope Audit organizes workflows across 6 top-level views:

1. **Overview:** Network health score/grade (`A–F`), severity distribution chart, host risk ranking, vulnerability trends across saved scans, live scan activity feed, and quick Executive Summary export.
2. **Hosts Inspection:** Master-detail table with IP, MAC, vendor, hostname, status, and risk score/grade, plus a collapsible inspection panel for targeted single-host audits, open ports, metadata, and structured 5-question finding cards (What, Where, Why, Confidence, Fix & Verify).
3. **Findings:** Cross-host triage queue with a **Unique Findings vs. All Alert Instances** toggle, severity/confidence/source/CVE filters, analyst notes, and persistent **False Positive / Accepted Risk / Confirmed / Resolved** status tracking saved in SQLite.
4. **History Compare:** Side-by-side baseline vs. target scan comparison showing **New**, **Resolved**, **Changed**, and **Persisting** hosts, ports, and unique findings.
5. **Reports:** Configurable report builder exporting **HTML** (with inline SVG charts), **PDF**, **CSV**, and **JSON**, with options to include/exclude Informational items, False Positives, and raw evidence.
6. **Topology:** Interactive, risk-colored network map with hover tooltips for host risk scores and top findings.

### Accurate Counting Model

Rather than labeling every raw scanner hit as a confirmed vulnerability, counts are separated into:
- **Alert Instances:** Total raw hits reported across all endpoints, ports, and tools.
- **Unique Findings:** Deduplicated findings grouped by host/service/rule fingerprint.
- **Confirmed:** Findings verified by an analyst or confirmed checks.
- **Informational Observations:** Info-level configuration notes and technology fingerprints.
- **False Positives:** Dismissed findings excluded from active risk scores by default (persisted across rescans).
- **CVE Matches:** Findings mapped to NVD CVE identifiers. *(Banner/CPE matches are labeled as tentative until OS backporting/patch level is verified; findings without a CVE can still be genuine security weaknesses.)*

---

## Prerequisites

- **Python:** 3.10 or newer
- **Core system tools:** `nmap`, `libpcap` (Linux/macOS) or [Npcap](https://npcap.com/) (Windows), and `polkit` (`pkexec`) on Linux for graphical privilege elevation
- **Optional external scanners** (integrated as buttons inside Device Inspection):
  - `whatweb` — web technology fingerprinting (requires Ruby)
  - `nikto` — web server misconfiguration checks (requires Perl)
  - `testssl.sh` — SSL/TLS protocol, cipher, and certificate analysis
  - `nuclei` — template-based vulnerability and misconfiguration checks
  - **OWASP ZAP** — web application testing (Flatpak `org.zaproxy.ZAP` or local `zap.sh`)

> **Platform Note:** `install.sh` targets Linux distributions using `dnf`, `apt-get`, or `pacman`. On **Windows** and **macOS**, follow the Manual Python Setup below and install optional external tools manually; raw-socket discovery and OS fingerprinting require running with Administrator/`sudo` privileges on those platforms.

---

## Quickstart (Linux)

```bash
git clone https://github.com/shivamahlawat07/netscope_audit.git
cd netscope_audit
./install.sh
netscope
```

`install.sh` auto-detects `dnf` / `apt-get` / `pacman`, installs core packages (`python3`, `nmap`, `nikto`, `ruby`, `perl`, `polkit`/`pkexec`), installs `testssl.sh`, `WhatWeb`, `Nikto` (if missing from distro repos), and `Nuclei` into `~/.local/share/netscope-tools` + `~/.local/bin`, installs `OWASP ZAP` via Flatpak (`org.zaproxy.ZAP`) if available, creates `.venv`, runs `pip install -e .`, and symlinks `netscope` into `~/.local/bin`.

For a lighter install without the ~240 MB OWASP ZAP Flatpak download:

```bash
./install.sh --skip-zap
```

> If your terminal says `netscope: command not found` right after installing, restart your shell or run `source ~/.bashrc` (or `source ~/.zshrc`), or launch `~/.local/bin/netscope` directly.

### Manual Python Setup (Linux / macOS / Windows)

```bash
git clone https://github.com/shivamahlawat07/netscope_audit.git
cd netscope_audit
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
netscope                         # Or: pip install -r requirements.txt && python3 main.py
```

---

## How to Use

1. **Launch:** Run `netscope` as a normal user (do **not** prefix with `sudo`).
2. **Discover Hosts:** Select your network interface, confirm or enter the target CIDR (e.g., `192.168.1.0/24`), choose a discovery mode, and click **Start Discovery**:
   - **Active Ping Sweep (Nmap):** Uses rate-limited local-LAN probing to discover live hosts without overwhelming Wi-Fi or router ARP queues.
   - **Passive Listener (Scapy):** Listens passively for ARP/DHCP/mDNS/SSDP traffic without transmitting probes.
   - **ARP Sweep (Scapy, no Nmap):** Direct Layer 2 ARP discovery on the local subnet.
   - **Non-Root Mode:** Runs unprivileged Nmap (`-sT` / non-raw discovery) with no elevation prompt.
3. **Inspect a Device:** Click any discovered host to open **Device Inspection**, choose a profile (**Quick Scan**, **Standard Audit**, or **Service Config Audit**), and click **Run Audit**.
   - **Service Config Audit (Windows & macOS Exposed Services):** Runs safe/discovery NSE checks against open SMB (`445`/`139` — `smb2-security-mode`, `smb-security-mode`) and VNC/Screen Sharing (`5900` — `vnc-info`) ports. `ssh-auth-methods` (TCP `22`) is **unchecked by default** and labeled `intrusive` because targets may log the auth attempt.
4. **Optional Web/TLS Checks:** Enter or verify the target HTTP/HTTPS port (e.g., `443`, `80`, `8000`, `8443`) before running **Nuclei**, **testssl.sh**, **Nikto**, **WhatWeb**, or **OWASP ZAP**.
5. **CVE Enrichment (Optional):** Enter a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in the sidebar to speed up read-only CVE lookups (results are cached locally in SQLite).
6. **Triage & Export:** Review deduplicated issues under **Findings**, mark false positives or add notes, compare scans in **History Compare**, and generate deliverables in **Reports**.

### UI Navigation & Controls

- **`«` / `»`:** Collapse or expand the left scan-control sidebar.
- **`□` / `❐`:** Maximize or restore the **Device Inspection** panel.
- **`−`:** Minimize the **Console & Audit Log** drawer down to its header bar.
- **`× Close` / `Esc`:** Close popups/dialogs, collapse inspection view, or exit maximized mode.
- **Double-click a finding row (or `⤢`):** Open the spacious Finding Details & Evidence dialog.

---

## Scope & Limitations (Windows & macOS)

Unauthenticated network scans inspect **externally exposed ports and network services only**. They typically **cannot** detect missing Windows/macOS OS patches, hotfix levels, or outdated desktop applications behind a host firewall. For full endpoint patch auditing, pair network discovery with credentialed scanning (e.g., **Greenbone / OpenVAS**) or an endpoint agent (e.g., **Wazuh**).

---

## How Privilege Separation Works (Linux)

- The **PyQt6 GUI runs as a normal user**, preserving native GNOME/Wayland window decorations, close buttons, themes, and D-Bus integration.
- Only operations requiring raw sockets or privileged Nmap flags (`-sS`, `-sU`, `-O`, passive sniffing, and Scapy ARP sweep) invoke [`netscope/engines/scanner_worker.py`](netscope/engines/scanner_worker.py) via **`pkexec`** using the active `.venv` Python (`sys.executable`).
- Cancelling the `pkexec` prompt, running without `pkexec`, or toggling **Non-Root Mode** falls back gracefully to unprivileged Nmap (`-sT` / non-raw ping).
- Clicking **Stop Scan** terminates elevated workers cleanly via `SIGTERM`/`SIGINT`.
- **OWASP ZAP** automatically launches headless when `127.0.0.1:8080` is not responding (supporting local `zap.sh` or Flatpak `org.zaproxy.ZAP`) and shuts down automatically when NetScope exits if NetScope started it.

---

## Safe Local Testing (Without Scanning Other Devices)

To test **WhatWeb**, **Nikto**, **Nuclei**, and **OWASP ZAP** safely on your own machine:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

Select your local host in NetScope Audit, set the port box to `8000`, run the web scanners, and press `Ctrl+C` in the server terminal when finished.

---

## Troubleshooting

- **`sudo python3 main.py` fails with `ModuleNotFoundError: No module named 'PyQt6'`:** `sudo` resets `PATH` and uses system Python instead of `.venv`. Launch `netscope` normally without `sudo` so `pkexec` handles elevation only for the worker.
- **`qt.qpa.theme.dbus` warnings:** Normal if a PyQt6 app is manually launched as `root` on GNOME Wayland; launching via `netscope` (unprivileged GUI) avoids them.
- **`netscope: command not found` after running `./install.sh`:** Run `source ~/.bashrc` (or `source ~/.zshrc`), activate `.venv/bin/activate`, or run `~/.local/bin/netscope`.
- **Web/TLS tools return `0` findings or `Can't connect` (exit `246`):** Confirm the target host actually has an open HTTP/HTTPS/TLS port in **Open Ports** and is not filtering or rate-limiting connections.
- **`WhatWeb` prints `SSL_connect ... unsupported protocol` on HTTPS:** Older routers/devices may only speak legacy TLS 1.0/1.1, which modern system OpenSSL policies reject by default. HTTP scans and `testssl.sh` still work.
- **OWASP ZAP takes a while on first run:** Cold-starting the Flatpak ZAP daemon can take ~30–45 seconds; watch the **Console & Audit Log** for the connection message.

---

## Project Structure

```text
netscope_audit/
├── main.py                # Application entry point (run_app)
├── install.sh             # Cross-distro Linux auto-installer
├── pyproject.toml         # Packaging & `netscope` console script config
├── requirements.txt       # Python dependency list
├── netscope/              # Core models, engines, services, GUI/UI views, utils, data
│   ├── core/
│   ├── data/
│   ├── engines/
│   ├── gui/
│   ├── services/
│   ├── ui/
│   └── utils/
└── tests/                 # Unit, parser, diff, report & headless GUI tests
```

---

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```

For headless environments (CI / SSH without a display):

```bash
QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests -v
```

---

## Data Privacy & Git Hygiene

- Scan history, cached CVE lookups, and triage decisions are stored locally (do not commit `.db`, `.sqlite*`, `.env`, API keys, or exported reports containing private LAN details).
- External tools installed by `install.sh` live in `~/.local/share/netscope-tools` and `~/.local/bin`.

## License

Add a `LICENSE` file (for example, MIT) in the repository root before accepting external reuse or contributions.

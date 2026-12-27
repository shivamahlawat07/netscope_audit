"""Centralized configuration constants for NetScope Audit."""

from dataclasses import dataclass
import os
import re
import shutil
from typing import Dict


NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# NVD public rate limit: 5 requests / 30s without key; 50 requests / 30s with key.
NVD_DELAY_NO_KEY_SEC = 6.2
NVD_DELAY_WITH_KEY_SEC = 0.65
NVD_REQUEST_TIMEOUT_SEC = 20
NVD_MAX_RESULTS_PER_CPE = 15

# Passive sniffing filter targeting non-intrusive discovery protocols:
# ARP, DHCP (UDP 67/68), mDNS (UDP 5353), SSDP (UDP 1900).
PASSIVE_BPF_FILTER = "arp or (udp and (port 67 or port 68 or port 5353 or port 1900))"
PASSIVE_SNIFF_SLICE_SEC = 0.75

# Common UDP ports checked in Standard Audit mode to keep scans practical.
COMMON_UDP_PORTS = "53,67,68,69,123,137,138,161,162,500,514,1900,4500,5353"


@dataclass(frozen=True)
class ScanProfileConfig:
    """Configuration metadata for targeted single-host scan profiles."""

    id: str
    label: str
    description: str
    requires_privileges: bool
    timeout_sec: int


SCAN_PROFILES: Dict[str, ScanProfileConfig] = {
    "quick": ScanProfileConfig(
        id="quick",
        label="Quick Scan (Top 100 TCP)",
        description="Non-intrusive discovery of the top 100 common TCP ports and host latency.",
        requires_privileges=False,
        timeout_sec=120,
    ),
    "standard": ScanProfileConfig(
        id="standard",
        label="Standard Audit (TCP/UDP, -sV, -O)",
        description=(
            "Open TCP & common UDP ports, service/version banner detection (-sV), "
            "CPE extraction, and OS fingerprinting (-O)."
        ),
        requires_privileges=True,
        timeout_sec=300,
    ),
    "service_config": ScanProfileConfig(
        id="service_config",
        label="Service Config Audit (SMB / VNC)",
        description=(
            "Safe, read-only NSE discovery checks against confirmed open ports: "
            "SMB signing (445/139), VNC/Screen Sharing security types (5900), "
            "and optional ssh-auth-methods (22, intrusive — unchecked by default)."
        ),
        requires_privileges=False,
        timeout_sec=180,
    ),
}

_PORT_SPEC_RE = re.compile(r"^(?:[TU]:)?\d{1,5}(?:-\d{1,5})?(?:,(?:[TU]:)?\d{1,5}(?:-\d{1,5})?)*$", re.IGNORECASE)
VALID_TIMING_TEMPLATES = ("T0", "T1", "T2", "T3", "T4", "T5")


def validate_port_spec(spec: str) -> str:
    """Validate an Nmap port specification string without permitting shell metacharacters."""
    cleaned = (spec or "").strip().replace(" ", "")
    if not cleaned:
        return ""
    if not _PORT_SPEC_RE.match(cleaned):
        raise ValueError(
            f"Invalid port specification '{spec}'. Use e.g. '22,80,443,8000-8090' or 'T:22,80,U:53,161'."
        )
    return cleaned


@dataclass(frozen=True)
class CustomScanProfile:
    """User-defined targeted scan profile mapped safely onto Nmap argument lists."""

    id: str
    name: str
    ports: str = ""  # Empty means --top-ports 100
    enable_udp: bool = False
    enable_service_version: bool = True
    enable_os_detect: bool = False
    timing_template: str = "T3"
    timeout_sec: int = 300

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "ports": self.ports,
            "enable_udp": self.enable_udp,
            "enable_service_version": self.enable_service_version,
            "enable_os_detect": self.enable_os_detect,
            "timing_template": self.timing_template,
            "timeout_sec": self.timeout_sec,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CustomScanProfile":
        timing = str(data.get("timing_template", "T3")).upper()
        if timing not in VALID_TIMING_TEMPLATES:
            timing = "T3"
        return cls(
            id=str(data.get("id", "custom")),
            name=str(data.get("name", "Custom Profile")).strip() or "Custom Profile",
            ports=validate_port_spec(str(data.get("ports", ""))),
            enable_udp=bool(data.get("enable_udp", False)),
            enable_service_version=bool(data.get("enable_service_version", True)),
            enable_os_detect=bool(data.get("enable_os_detect", False)),
            timing_template=timing,
            timeout_sec=max(30, min(900, int(data.get("timeout_sec", 300)))),
        )


# ================= Multi-Tool Integration Constants (Additive) =================
FINDING_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
SEVERITY_RANK: Dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
    "Unknown": 5,
}

NUCLEI_TIMEOUT_SEC = 300
NUCLEI_INSTALL_HINT = (
    "Install Nuclei from https://docs.projectdiscovery.io/tools/nuclei/install "
    "or via 'go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest'."
)

# testssl.sh is often cloned locally rather than installed on PATH.
TESTSSL_PATH: str = os.environ.get("TESTSSL_PATH") or shutil.which("testssl.sh") or ""
TESTSSL_DEFAULT_PORT = 443
TESTSSL_TIMEOUT_SEC = 300
TESTSSL_INSTALL_HINT = (
    "Install testssl.sh or clone https://github.com/drwetter/testssl.sh and set TESTSSL_PATH "
    "in netscope/config.py or the TESTSSL_PATH environment variable."
)

NIKTO_TIMEOUT_SEC = 300
NIKTO_INSTALL_HINT = (
    "Install Nikto via your OS package manager (e.g., 'sudo apt install nikto' / 'brew install nikto') "
    "or from https://github.com/sullo/nikto."
)

WHATWEB_TIMEOUT_SEC = 120
WHATWEB_INSTALL_HINT = (
    "Install WhatWeb via your OS package manager (e.g., 'sudo apt install whatweb') "
    "or from https://github.com/urbanadventurer/WhatWeb."
)

ZAP_DEFAULT_URL = "http://127.0.0.1:8080"
ZAP_TIMEOUT_SEC = 600
ZAP_POLL_INTERVAL_SEC = 1.0
ZAP_DAEMON_HINT = (
    "Start OWASP ZAP daemon first: zap.sh -daemon -port 8080 -config api.disablekey=true"
)

ARP_SWEEP_TIMEOUT_SEC = 3.0

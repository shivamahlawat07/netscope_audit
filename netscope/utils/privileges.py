"""Cross-platform privilege checks, Nmap installation checks, and network interface discovery."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import platform
import shutil
import socket
import subprocess
from dataclasses import dataclass
from typing import List, Optional

import psutil


@dataclass
class NetworkInterfaceInfo:
    """Metadata for a local network interface usable for discovery."""

    name: str
    ip_address: str
    netmask: str
    cidr: str
    mac_address: str = ""
    is_up: bool = True
    ipv6_address: str = ""
    ipv6_cidr: str = ""

    @property
    def display_label(self) -> str:
        ip_part = self.ip_address or self.ipv6_address or "No IP"
        cidr_part = self.cidr or self.ipv6_cidr or "N/A"
        v6_tag = " [+v6]" if (self.ipv6_address and self.ip_address) else ""
        return f"{self.name} ({ip_part} | {cidr_part}){v6_tag}"


def is_privileged() -> bool:
    """Return True if the current process has Administrator/root/raw-socket privileges."""
    system = platform.system()
    if system == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    # POSIX (Linux / macOS)
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def get_privilege_guidance() -> str:
    """Return OS-specific guidance for running privileged passive/OS scans."""
    system = platform.system()
    if system == "Windows":
        return (
            "Raw packet sniffing (Scapy), SYN/UDP scans, and OS fingerprinting (-O) "
            "require Administrator privileges and Npcap installed in WinPcap API-compatible mode. "
            "Right-click your terminal or executable and select 'Run as Administrator'."
        )
    if system == "Darwin":
        return (
            "Raw packet capture (/dev/bpf*) and Nmap OS detection (-O) require root privileges. "
            "Re-launch with: sudo python3 main.py"
        )
    return (
        "Raw packet sniffing (Scapy), ARP sweeps, SYN/UDP scans, and OS fingerprinting (-O) require "
        "elevated privileges. On Linux, NetScope elevates only the scanner worker via pkexec "
        "(install polkit via ./install.sh if missing) — or toggle 'Non-Root Mode' in the sidebar "
        "for unprivileged Nmap (-sT / non-raw ping) scans."
    )


def check_nmap_installed() -> tuple[bool, str]:
    """Verify whether the Nmap CLI binary is available and return (found, version_or_error)."""
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        return (
            False,
            "Nmap binary not found on PATH. Install Nmap from https://nmap.org/download.html "
            "or via your OS package manager (e.g., 'sudo apt install nmap' / 'brew install nmap').",
        )
    try:
        proc = subprocess.run(
            [nmap_path, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        first_line = (proc.stdout or "").strip().splitlines()[0] if proc.stdout else "Nmap available"
        return True, f"{first_line} ({nmap_path})"
    except Exception as exc:
        return False, f"Found Nmap at {nmap_path}, but failed to execute it: {exc}"


def list_network_interfaces(include_loopback: bool = False) -> List[NetworkInterfaceInfo]:
    """Enumerate active local network interfaces with IPv4 addresses and computed CIDRs."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    interfaces: List[NetworkInterfaceInfo] = []

    af_link = getattr(psutil, "AF_LINK", None)

    for iface_name, addr_list in addrs.items():
        st = stats.get(iface_name)
        is_up = st.isup if st else True
        if not is_up:
            continue

        ipv4_addr: Optional[str] = None
        netmask: Optional[str] = None
        ipv6_addr: Optional[str] = None
        ipv6_netmask: Optional[str] = None
        mac_addr = ""

        for addr in addr_list:
            if addr.family == socket.AF_INET:
                if addr.address.startswith("127.") and not include_loopback:
                    continue
                ipv4_addr = addr.address
                netmask = addr.netmask
            elif addr.family == getattr(socket, "AF_INET6", None):
                clean_v6 = (addr.address or "").split("%", 1)[0]
                if not clean_v6:
                    continue
                if clean_v6 == "::1" and not include_loopback:
                    continue
                # Prefer global/ULA IPv6 over link-local fe80::
                if ipv6_addr is None or (ipv6_addr.lower().startswith("fe80:") and not clean_v6.lower().startswith("fe80:")):
                    ipv6_addr = clean_v6
                    ipv6_netmask = addr.netmask
            elif af_link is not None and addr.family == af_link:
                mac_addr = (addr.address or "").replace("-", ":").upper()

        if not ipv4_addr and not ipv6_addr:
            continue

        cidr = ""
        if ipv4_addr and netmask:
            try:
                net = ipaddress.IPv4Interface(f"{ipv4_addr}/{netmask}").network
                cidr = str(net)
            except ValueError:
                cidr = f"{ipv4_addr}/24"
        elif ipv4_addr:
            cidr = f"{ipv4_addr}/24"

        ipv6_cidr = ""
        if ipv6_addr:
            if ipv6_netmask and ipv6_netmask.startswith("f"):
                try:
                    # Convert hex netmask (e.g. ffff:ffff:ffff:ffff::) to prefix length
                    mask_int = int(ipaddress.IPv6Address(ipv6_netmask))
                    prefix_len = bin(mask_int).count("1")
                    # Clamp to /112 max for practical local discovery unless already narrower
                    if prefix_len < 112:
                        net6 = ipaddress.IPv6Interface(f"{ipv6_addr}/120").network
                    else:
                        net6 = ipaddress.IPv6Interface(f"{ipv6_addr}/{prefix_len}").network
                    ipv6_cidr = str(net6)
                except ValueError:
                    ipv6_cidr = f"{ipv6_addr}/120"
            else:
                try:
                    ipv6_cidr = str(ipaddress.IPv6Interface(f"{ipv6_addr}/120").network)
                except ValueError:
                    ipv6_cidr = ""

        interfaces.append(
            NetworkInterfaceInfo(
                name=iface_name,
                ip_address=ipv4_addr or "",
                netmask=netmask or ("255.255.255.0" if ipv4_addr else ""),
                cidr=cidr,
                mac_address=mac_addr,
                is_up=is_up,
                ipv6_address=ipv6_addr or "",
                ipv6_cidr=ipv6_cidr,
            )
        )

    # Sort non-virtual / non-loopback interfaces first
    interfaces.sort(key=lambda i: (i.name.startswith("lo"), i.name.startswith("docker"), i.name))
    return interfaces

"""Passive network discovery engine using Scapy (zero probe packets transmitted)."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from typing import Callable, Dict, Optional

from netscope.config import PASSIVE_BPF_FILTER, PASSIVE_SNIFF_SLICE_SEC
from netscope.models import HostRecord
from netscope.utils.oui_lookup import oui_service
from netscope.utils.privileges import get_privilege_guidance

LogCallback = Callable[[str], None]
HostCallback = Callable[[HostRecord], None]
ProgressCallback = Callable[[int, str], None]

_SSDP_SERVER_RE = re.compile(r"^SERVER:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_SSDP_USN_RE = re.compile(r"^USN:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def _is_valid_unicast_ipv4(ip_str: str) -> bool:
    """Return True if ip_str is a usable non-unspecified, non-multicast/broadcast IPv4."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast or addr.is_loopback or ip_str == "255.255.255.255")


def _clean_mdns_name(raw_name: str) -> str:
    """Extract a clean host label from an mDNS query/record name if it represents a host."""
    name = (raw_name or "").rstrip(".").strip()
    if not name or name.startswith("_"):
        return ""
    if "._tcp." in name or "._udp." in name or "in-addr.arpa" in name or "ip6.arpa" in name:
        return ""
    if name.endswith(".local"):
        return name
    return ""


class PassiveScanner:
    """Listens passively on a network interface for ARP, DHCP, mDNS, and SSDP traffic."""

    def __init__(self) -> None:
        self._hosts: Dict[str, HostRecord] = {}

    @staticmethod
    def _import_scapy():
        try:
            # Suppress noisy Scapy IPv6 route warnings on import
            import logging as _logging

            _logging.getLogger("scapy.runtime").setLevel(_logging.ERROR)
            from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, Ether, IP, UDP, sniff  # type: ignore

            return {
                "ARP": ARP,
                "BOOTP": BOOTP,
                "DHCP": DHCP,
                "DNS": DNS,
                "DNSQR": DNSQR,
                "DNSRR": DNSRR,
                "Ether": Ether,
                "IP": IP,
                "UDP": UDP,
                "sniff": sniff,
            }
        except ImportError as exc:
            raise RuntimeError(
                "Scapy is not installed or failed to import. Install it with 'pip install scapy'."
            ) from exc

    def parse_packet_observation(self, pkt, layers: dict) -> Optional[HostRecord]:
        """Inspect a captured Scapy packet and return an updated HostRecord if a host was observed."""
        ARP = layers["ARP"]
        BOOTP = layers["BOOTP"]
        DHCP = layers["DHCP"]
        DNS = layers["DNS"]
        DNSQR = layers["DNSQR"]
        DNSRR = layers["DNSRR"]
        Ether = layers["Ether"]
        IP = layers["IP"]
        UDP = layers["UDP"]

        src_mac = pkt[Ether].src if pkt.haslayer(Ether) else ""
        src_mac = oui_service.normalize_mac(src_mac)

        observed_ip = ""
        hostname = ""
        protocol = ""
        note = ""

        # 1. ARP packets
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            if _is_valid_unicast_ipv4(arp.psrc):
                observed_ip = arp.psrc
                src_mac = oui_service.normalize_mac(arp.hwsrc) or src_mac
                protocol = "ARP"

        # 2. DHCP (BOOTP / UDP 67-68)
        elif pkt.haslayer(DHCP) and pkt.haslayer(BOOTP):
            bootp = pkt[BOOTP]
            raw_chaddr = bootp.chaddr[:6] if isinstance(bootp.chaddr, (bytes, bytearray)) else b""
            if len(raw_chaddr) == 6 and raw_chaddr != b"\x00" * 6:
                mac_from_bootp = ":".join(f"{b:02X}" for b in raw_chaddr)
                src_mac = mac_from_bootp or src_mac

            requested_ip = ""
            vendor_class = ""
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and len(opt) >= 2:
                    key, val = opt[0], opt[1]
                    if key == "hostname":
                        hostname = val.decode("utf-8", errors="replace") if isinstance(val, bytes) else str(val)
                    elif key == "requested_addr":
                        requested_ip = str(val)
                    elif key == "vendor_class_id":
                        vendor_class = val.decode("utf-8", errors="replace") if isinstance(val, bytes) else str(val)

            for candidate in (
                bootp.ciaddr,
                bootp.yiaddr,
                requested_ip,
                pkt[IP].src if pkt.haslayer(IP) else "",
            ):
                if _is_valid_unicast_ipv4(str(candidate)):
                    observed_ip = str(candidate)
                    break

            protocol = "DHCP"
            if vendor_class:
                note = f"DHCP vendor-class: {vendor_class}"

        # 3. mDNS (UDP 5353) & SSDP (UDP 1900)
        elif pkt.haslayer(UDP) and pkt.haslayer(IP):
            udp = pkt[UDP]
            ip_src = pkt[IP].src
            if not _is_valid_unicast_ipv4(ip_src):
                return None
            observed_ip = ip_src

            if udp.sport == 5353 or udp.dport == 5353:
                protocol = "mDNS"
                if pkt.haslayer(DNS):
                    dns = pkt[DNS]
                    an_items = list(dns.an) if isinstance(dns.an, list) else ([dns.an] if dns.an else [])
                    for rr in an_items[:10]:
                        if isinstance(rr, DNSRR):
                            raw_n = (
                                rr.rrname.decode("utf-8", errors="replace")
                                if isinstance(rr.rrname, bytes)
                                else str(rr.rrname)
                            )
                            cleaned = _clean_mdns_name(raw_n)
                            if cleaned:
                                hostname = cleaned
                                break

                    if not hostname and dns.qd:
                        qd_items = list(dns.qd) if isinstance(dns.qd, list) else [dns.qd]
                        for qd in qd_items[:5]:
                            if isinstance(qd, DNSQR):
                                raw_q = (
                                    qd.qname.decode("utf-8", errors="replace")
                                    if isinstance(qd.qname, bytes)
                                    else str(qd.qname)
                                )
                                cleaned = _clean_mdns_name(raw_q)
                                if cleaned:
                                    hostname = cleaned
                                    break

            elif udp.sport == 1900 or udp.dport == 1900:
                protocol = "SSDP"
                raw_payload = bytes(udp.payload)
                if raw_payload:
                    text = raw_payload.decode("utf-8", errors="replace")
                    srv_match = _SSDP_SERVER_RE.search(text)
                    usn_match = _SSDP_USN_RE.search(text)
                    details = []
                    if srv_match:
                        details.append(f"SSDP Server: {srv_match.group(1).strip()}")
                    if usn_match:
                        details.append(f"USN: {usn_match.group(1).strip()}")
                    if details:
                        note = " | ".join(details)

        if not observed_ip:
            return None

        vendor = oui_service.lookup(src_mac) if src_mac else "Unknown"
        if observed_ip in self._hosts:
            host = self._hosts[observed_ip]
            host.merge_passive_observation(
                mac_address=src_mac,
                vendor=vendor,
                hostname=hostname,
                protocol=protocol,
                note=note,
            )
        else:
            host = HostRecord(
                ip_address=observed_ip,
                mac_address=src_mac,
                vendor=vendor,
                hostname=hostname,
                discovery_method="Passive",
                passive_protocols=[protocol] if protocol else [],
                status="Up",
                notes=[note] if note else [],
            )
            self._hosts[observed_ip] = host

        return host

    def start_capture(
        self,
        interface: str,
        duration_sec: Optional[int],
        stop_event: threading.Event,
        on_host: HostCallback,
        on_log: LogCallback,
        on_progress: ProgressCallback,
    ) -> Dict[str, HostRecord]:
        """Run non-blocking sliced passive packet capture until duration expires or stop_event is set."""
        self._hosts.clear()
        layers = self._import_scapy()
        sniff = layers["sniff"]

        start_time = time.monotonic()
        packet_count = 0

        on_log(
            f"[Passive] Starting zero-transmit capture on '{interface}' "
            f"(BPF: '{PASSIVE_BPF_FILTER}')."
        )

        def _handle_pkt(pkt) -> None:
            nonlocal packet_count
            packet_count += 1
            host = self.parse_packet_observation(pkt, layers)
            if host is not None:
                on_host(host)

        try:
            while not stop_event.is_set():
                elapsed = time.monotonic() - start_time
                if duration_sec and duration_sec > 0 and elapsed >= duration_sec:
                    break

                sniff(
                    iface=interface,
                    filter=PASSIVE_BPF_FILTER,
                    prn=_handle_pkt,
                    store=False,
                    timeout=PASSIVE_SNIFF_SLICE_SEC,
                )

                elapsed = time.monotonic() - start_time
                if duration_sec and duration_sec > 0:
                    pct = min(99, int((elapsed / duration_sec) * 100))
                    remaining = max(0, int(duration_sec - elapsed))
                    on_progress(
                        pct,
                        f"Passive capture: {len(self._hosts)} hosts | {packet_count} packets | {remaining}s left",
                    )
                else:
                    # Continuous mode: pulse indicator
                    pct = int((elapsed * 10) % 100)
                    on_progress(
                        pct,
                        f"Passive listening (continuous): {len(self._hosts)} hosts | {packet_count} packets",
                    )

        except PermissionError as exc:
            raise PermissionError(
                f"Insufficient permissions for passive capture on '{interface}'.\n{get_privilege_guidance()}"
            ) from exc
        except OSError as exc:
            msg = str(exc).lower()
            if "permission" in msg or "operation not permitted" in msg or "socket" in msg:
                raise PermissionError(
                    f"Raw socket access denied on '{interface}': {exc}\n{get_privilege_guidance()}"
                ) from exc
            if "no such device" in msg or "not found" in msg or "npcap" in msg or "libpcap" in msg:
                raise RuntimeError(
                    f"Capture interface '{interface}' unavailable or packet capture driver missing: {exc}"
                ) from exc
            raise

        on_progress(100, f"Passive capture finished: {len(self._hosts)} hosts discovered.")
        on_log(
            f"[Passive] Capture stopped. Processed {packet_count} matching packets, "
            f"discovered {len(self._hosts)} unique host(s)."
        )
        return dict(self._hosts)

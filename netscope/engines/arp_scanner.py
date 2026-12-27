"""Pure Scapy ARP-based host discovery engine (no Nmap dependency)."""

from __future__ import annotations

import logging
import threading
from typing import Callable, Dict, Optional

from netscope.config import ARP_SWEEP_TIMEOUT_SEC
from netscope.engines.active_scanner import validate_cidr
from netscope.models import HostRecord, utc_now_iso
from netscope.utils.oui_lookup import oui_service
from netscope.utils.privileges import get_privilege_guidance

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]


def parse_arp_responses(answered) -> Dict[str, HostRecord]:
    """Convert Scapy srp() answered (sent, received) pairs into HostRecord objects."""
    hosts: Dict[str, HostRecord] = {}
    for _sent, received in answered or []:
        ip_addr = str(getattr(received, "psrc", "") or "").strip()
        raw_mac = str(getattr(received, "hwsrc", "") or "").strip()
        if not ip_addr:
            continue
        mac = oui_service.normalize_mac(raw_mac) if raw_mac else ""
        vendor = oui_service.lookup(mac) if mac else "Unknown"
        hosts[ip_addr] = HostRecord(
            ip_address=ip_addr,
            mac_address=mac,
            vendor=vendor,
            discovery_method="ARP Sweep",
            passive_protocols=["ARP"],
            status="Up",
            last_seen=utc_now_iso(),
        )
    return hosts


class ArpScanner:
    """Discovers live hosts on a local IPv4 subnet using Scapy ARP broadcasts."""

    @staticmethod
    def _import_scapy():
        try:
            logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
            from scapy.all import ARP, Ether, srp  # type: ignore

            return ARP, Ether, srp
        except ImportError as exc:
            raise FileNotFoundError(
                "Scapy is not installed or failed to import. Install it with 'pip install scapy'."
            ) from exc

    def discover_hosts(
        self,
        cidr: str,
        interface: str,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        timeout_sec: float = ARP_SWEEP_TIMEOUT_SEC,
        srp_func: Optional[Callable] = None,
    ) -> Dict[str, HostRecord]:
        normalized_cidr = validate_cidr(cidr)
        if ":" in normalized_cidr:
            raise ValueError("ARP Sweep only supports IPv4 CIDR ranges (ARP is an IPv4 protocol).")

        if stop_event.is_set():
            raise InterruptedError("ARP Sweep cancelled by user.")

        ARP, Ether, default_srp = self._import_scapy()
        srp_call = srp_func or default_srp

        on_progress(15, f"Sending ARP sweep requests for {normalized_cidr}...")
        on_log(
            f"[ARP Sweep] Broadcasting ARP requests for {normalized_cidr} "
            f"on interface '{interface or 'default'}' (timeout={timeout_sec}s)."
        )

        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=normalized_cidr)
        try:
            kwargs = {"timeout": timeout_sec, "verbose": False}
            if interface:
                kwargs["iface"] = interface
            answered, _unanswered = srp_call(packet, **kwargs)
        except PermissionError as exc:
            raise PermissionError(
                f"Insufficient permissions for ARP Sweep on '{interface}'.\n{get_privilege_guidance()}"
            ) from exc
        except OSError as exc:
            msg = str(exc).lower()
            if "permission" in msg or "operation not permitted" in msg or "socket" in msg:
                raise PermissionError(
                    f"Raw socket access denied for ARP Sweep on '{interface}': {exc}\n"
                    f"{get_privilege_guidance()}"
                ) from exc
            raise

        if stop_event.is_set():
            raise InterruptedError("ARP Sweep cancelled by user.")

        hosts = parse_arp_responses(answered)
        on_progress(100, f"ARP Sweep complete: {len(hosts)} live host(s) found.")
        on_log(f"[ARP Sweep] Completed for {normalized_cidr}: {len(hosts)} host(s) discovered.")
        return hosts

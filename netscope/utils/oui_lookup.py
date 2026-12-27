"""Hardware vendor OUI lookup with local caching and offline fallback."""

from __future__ import annotations

import re
import threading
from typing import Dict

try:
    from mac_vendor_lookup import BaseMacLookup  # type: ignore
except ImportError:  # pragma: no cover - optional runtime fallback
    BaseMacLookup = None  # type: ignore


# Curated fallback prefixes for common networking, enterprise, consumer, and virtualization OUIs
FALLBACK_OUI_DB: Dict[str, str] = {
    "00:0C:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "00:05:69": "VMware, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU/KVM Virtual NIC",
    "00:15:5D": "Microsoft Hyper-V",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading Ltd",
    "E4:5F:01": "Raspberry Pi Trading Ltd",
    "28:CD:C1": "Raspberry Pi Trading Ltd",
    "D8:3A:DD": "Raspberry Pi Trading Ltd",
    "00:1B:63": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "00:1A:11": "Google, Inc.",
    "F4:F5:D8": "Google, Inc.",
    "3C:5A:B4": "Google, Inc.",
    "00:17:88": "Philips Lighting (Signify)",
    "18:E8:29": "Ubiquiti Inc",
    "74:83:C2": "Ubiquiti Inc",
    "FC:EC:DA": "Ubiquiti Inc",
    "80:2A:A8": "Ubiquiti Inc",
    "00:11:32": "Synology Incorporated",
    "00:08:9B": "QNAP Systems, Inc.",
    "00:1D:7E": "Cisco-Linksys, LLC",
    "00:1E:13": "Cisco Systems, Inc",
    "00:23:04": "Cisco Systems, Inc",
    "C0:25:E9": "TP-Link Corporation",
    "50:C7:BF": "TP-Link Corporation",
    "98:DA:C4": "TP-Link Corporation",
    "20:4E:7F": "NETGEAR",
    "A0:40:A0": "NETGEAR",
    "00:1E:68": "Intel Corporate",
    "3C:97:0E": "Wistron InfoComm / Lenovo",
    "00:14:22": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard",
    "D4:C9:EF": "Hewlett Packard",
    "24:0A:C4": "Espressif Inc.",
    "30:AE:A4": "Espressif Inc.",
    "AC:67:B2": "Espressif Inc.",
    "44:65:0D": "Amazon Technologies Inc.",
    "FC:65:DE": "Amazon Technologies Inc.",
    "CC:2D:E0": "Samsung Electronics Co.,Ltd",
    "00:16:3E": "XenSource / Virtual NIC",
}

_MAC_CLEAN_RE = re.compile(r"[^0-9A-Fa-f]")


class OUILookupService:
    """Thread-safe MAC address to hardware vendor resolver."""

    def __init__(self) -> None:
        self._cache: Dict[str, str] = {}
        self._vendor_prefixes: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._init_attempted = False

    def _ensure_vendor_db(self) -> None:
        if self._init_attempted:
            return
        self._init_attempted = True
        if BaseMacLookup is None:
            return
        try:
            vendors_file = BaseMacLookup().find_vendors_list()
            if vendors_file:
                with open(vendors_file, "rb") as fh:
                    for line in fh.read().splitlines():
                        if b":" in line:
                            prefix_b, vendor_b = line.split(b":", 1)
                            prefix = prefix_b.decode("utf-8", errors="ignore").upper()
                            vendor = vendor_b.decode("utf-8", errors="ignore").strip()
                            if prefix and vendor:
                                self._vendor_prefixes[prefix] = vendor
        except Exception:
            pass

    @staticmethod
    def normalize_mac(mac: str) -> str:
        """Normalize MAC address to uppercase colon-separated AA:BB:CC:DD:EE:FF."""
        hex_only = _MAC_CLEAN_RE.sub("", mac or "").upper()
        if len(hex_only) != 12:
            return ""
        return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))

    @staticmethod
    def is_locally_administered(normalized_mac: str) -> bool:
        """Check IEEE 802 locally administered / randomized MAC bit (second-least-significant bit of 1st byte)."""
        try:
            first_octet = int(normalized_mac[:2], 16)
            return bool(first_octet & 0x02) and not bool(first_octet & 0x01)
        except Exception:
            return False

    def lookup(self, mac: str) -> str:
        """Resolve a MAC address to a vendor name, returning 'Unknown' if unavailable."""
        norm = self.normalize_mac(mac)
        if not norm:
            return "Unknown"

        prefix_colon = norm[:8]
        prefix_hex6 = norm.replace(":", "")[:6]
        with self._lock:
            if prefix_colon in self._cache:
                return self._cache[prefix_colon]
            self._ensure_vendor_db()
            vendor = self._vendor_prefixes.get(prefix_hex6, "")

        # Fallback to curated built-in OUI table
        if not vendor:
            vendor = FALLBACK_OUI_DB.get(prefix_colon, "")

        # Check randomized / locally administered MAC flag
        if not vendor and self.is_locally_administered(norm):
            vendor = "Randomized / Locally Administered MAC"

        if not vendor:
            vendor = "Unknown"

        with self._lock:
            self._cache[prefix_colon] = vendor
        return vendor


# Shared singleton instance
oui_service = OUILookupService()

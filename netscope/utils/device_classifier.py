"""Heuristic device-type classification using vendor keywords, hostname clues, and open-port signatures."""

from __future__ import annotations

from netscope.models import HostRecord


def classify_device(host: HostRecord) -> str:
    """Return a best-effort device category without performing extra network probes."""
    vendor = (host.vendor or "").lower()
    hostname = " ".join([host.hostname or "", *host.hostnames_extra]).lower()
    notes = " ".join(host.notes or []).lower()
    os_text = (host.primary_os.name if host.primary_os else "").lower()
    open_ports = {p.port for p in host.ports if p.state == "open"}
    services = {(p.service or "").lower() for p in host.ports if p.state == "open"}
    text = f"{vendor} {hostname} {notes}"

    # 1. Printers
    if (
        any(k in text for k in ("hewlett packard", "hp inc", "epson", "canon", "brother", "xerox", "lexmark", "printer", "laserjet", "officejet"))
        or bool(open_ports & {9100, 515})
        or (631 in open_ports and "ipp" in services and not (22 in open_ports and "linux" in os_text))
    ):
        return "Printer"

    # 2. Cameras / NVR / Surveillance
    if (
        any(k in text for k in ("hikvision", "dahua", "axis", "reolink", "amcrest", "wyze", "camera", "ipcam", "nvr", "dvr"))
        or 554 in open_ports
    ):
        return "Camera / NVR"

    # 3. NAS / Storage
    if (
        any(k in text for k in ("synology", "qnap", "truenas", "freenas", "netgear readynas", "western digital", "drobo", "nas"))
        or ({445, 548} <= open_ports)
        or (2049 in open_ports and (5000 in open_ports or 5001 in open_ports))
    ):
        return "NAS / Storage"

    # 4. Routers / Access Points / Network Gear
    if (
        any(
            k in text
            for k in (
                "tp-link",
                "ubiquiti",
                "cisco",
                "netgear",
                "mikrotik",
                "aruba",
                "juniper",
                "linksys",
                "asus",
                "d-link",
                "router",
                "gateway",
                "unifi",
                "openwrt",
                "pfsense",
            )
        )
        or (53 in open_ports and bool(open_ports & {80, 443}) and 3389 not in open_ports)
    ):
        return "Router / AP"

    # 5. IoT / Smart Home
    if any(
        k in text
        for k in (
            "espressif",
            "philips lighting",
            "signify",
            "hue",
            "sonos",
            "roku",
            "chromecast",
            "nest",
            "ring",
            "tuya",
            "shelly",
            "amazon technologies",
            "google, inc.",
            "raspberry pi",
        )
    ) or 1883 in open_ports:
        return "IoT / Smart Home"

    # 6. Virtual Machine / Hypervisor / Server
    if any(
        k in text
        for k in ("vmware", "proxmox", "virtualbox", "qemu", "kvm", "hyper-v", "xensource", "server")
    ) or bool(open_ports & {2375, 2376, 6443, 8006, 9090}):
        return "Server / VM"

    # 7. Workstation / Computer
    if (
        any(k in text for k in ("apple", "dell", "lenovo", "wistron", "intel corporate", "microsoft", "desktop", "laptop", "macbook", "workstation"))
        or bool(open_ports & {3389, 5900, 445, 22})
        or any(k in os_text for k in ("windows", "macos", "linux", "ubuntu", "fedora", "debian"))
    ):
        return "Computer"

    return "Unknown"

"""Active network discovery and single-device audit engine wrapping python-nmap."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from typing import Callable, Dict, List, Optional

try:
    import nmap  # type: ignore
except ModuleNotFoundError:
    import python_nmap as nmap  # type: ignore

from netscope.config import COMMON_UDP_PORTS, CustomScanProfile, validate_port_spec
from netscope.models import HostRecord, OSInfo, PortInfo, SecurityFinding, utc_now_iso
from netscope.utils.oui_lookup import oui_service
from netscope.utils.privileges import check_nmap_installed, get_privilege_guidance, list_network_interfaces

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

_TASK_PROGRESS_RE = re.compile(r'<taskprogress[^>]*percent="([0-9.]+)"')


def validate_cidr(cidr: str) -> str:
    """Validate and normalize a target IPv4/IPv6 CIDR range (blocks shell metacharacters)."""
    cleaned = (cidr or "").strip()
    if not cleaned:
        raise ValueError("Target subnet CIDR cannot be empty (example: 192.168.1.0/24).")
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR range '{cleaned}': {exc}") from exc
    if net.num_addresses > 65536:
        raise ValueError(
            f"Subnet {net} contains {net.num_addresses} addresses. "
            "Please narrow the CIDR to /16 or smaller for authorized local audits."
        )
    return str(net)


def validate_ip(ip_addr: str) -> str:
    """Validate a single IPv4/IPv6 address."""
    cleaned = (ip_addr or "").strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address '{cleaned}': {exc}") from exc


def build_service_config_nmap_args(
    target_ip: str,
    open_ports: Optional[List[int]] = None,
    include_ssh_auth: bool = False,
    privileged: bool = False,
) -> tuple[List[str], List[int], List[str]]:
    """Build safe, read-only NSE discovery args strictly targeting confirmed open ports.

    Never includes `vuln`, `exploit`, `dos`, or `brute` categories.
    `ssh-auth-methods` (classified `intrusive` by Nmap) is ONLY included when explicitly enabled.
    """
    normalized_ip = validate_ip(target_ip)
    ports_set = {int(p) for p in (open_ports or []) if 1 <= int(p) <= 65535}
    target_ports: List[int] = []
    scripts: List[str] = []

    smb_ports = [p for p in (445, 139) if p in ports_set]
    if smb_ports:
        target_ports.extend(smb_ports)
        scripts.extend(["smb2-security-mode", "smb-security-mode"])

    if 5900 in ports_set:
        target_ports.append(5900)
        scripts.append("vnc-info")

    if include_ssh_auth and 22 in ports_set:
        target_ports.append(22)
        scripts.append("ssh-auth-methods")

    if not target_ports or not scripts:
        return [], [], []

    is_ipv6 = ":" in normalized_ip
    v6_flag = ["-6"] if is_ipv6 else []
    scan_type = "-sS" if privileged else "-sT"
    port_arg = ",".join(str(p) for p in target_ports)
    script_arg = ",".join(scripts)
    args = [*v6_flag, scan_type, "-p", port_arg, f"--script={script_arg}", "-T3", normalized_ip]
    return args, target_ports, scripts


def parse_nse_script_findings(xml_output: str, target_ip: str) -> List[SecurityFinding]:
    """Parse Nmap NSE `<script>` elements into unified SecurityFinding records."""
    findings: List[SecurityFinding] = []
    if not xml_output or not xml_output.strip():
        return findings

    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError:
        return findings

    def _collect_script(script_el: ET.Element, port_num: Optional[int] = None) -> None:
        script_id = (script_el.get("id") or "").strip()
        output = (script_el.get("output") or "").strip()
        if not script_id or not output:
            return
        lower_out = output.lower()

        if script_id in ("smb2-security-mode", "smb-security-mode"):
            port_val = port_num or 445
            norm_out = re.sub(r"[\s_:]+", " ", lower_out)
            is_signing_weak = (
                "message signing enabled but not required" in norm_out
                or "signing is disabled" in norm_out
                or "message signing disabled" in norm_out
            )
            if is_signing_weak:
                findings.append(
                    SecurityFinding(
                        source_tool="Nmap NSE",
                        finding_id=script_id,
                        title="SMB Message Signing Disabled or Not Required",
                        severity="Medium",
                        evidence=f"{target_ip}:{port_val} — {output}",
                        raw={
                            "port": port_val,
                            "script_id": script_id,
                            "output": output,
                            "_description": (
                                "SMB message signing is not enforced, exposing SMB sessions to "
                                "NTLM relay or man-in-the-middle tampering on the local network."
                            ),
                            "_solution": (
                                "Require SMB signing: on Windows enable 'Microsoft network server: "
                                "Digitally sign communications (always)' via Group Policy; on Samba "
                                "set 'server signing = mandatory' in smb.conf and restart smbd."
                            ),
                            "_verification": (
                                "Re-run Service Config Audit and confirm output states "
                                "'Message signing enabled and required'."
                            ),
                            "_match_basis": "Direct NSE SMB configuration check (safe/discovery)",
                        },
                        cwe_id="300",
                    )
                )
            else:
                findings.append(
                    SecurityFinding(
                        source_tool="Nmap NSE",
                        finding_id=script_id,
                        title="SMB Security Mode & Signing Configuration",
                        severity="Informational",
                        evidence=f"{target_ip}:{port_val} — {output}",
                        raw={
                            "port": port_val,
                            "script_id": script_id,
                            "output": output,
                            "_match_basis": "Direct NSE SMB configuration check (safe/discovery)",
                        },
                    )
                )

        elif script_id == "vnc-info":
            port_val = port_num or 5900
            has_none_auth = "none (1)" in lower_out or "security type: none" in lower_out or "\n    none" in lower_out
            has_weak_vnc = "vnc authentication" in lower_out or "vnc auth" in lower_out
            if has_none_auth:
                findings.append(
                    SecurityFinding(
                        source_tool="Nmap NSE",
                        finding_id=script_id,
                        title="VNC / Screen Sharing Allows Unauthenticated Access",
                        severity="High",
                        evidence=f"{target_ip}:{port_val} — {output}",
                        raw={
                            "port": port_val,
                            "script_id": script_id,
                            "output": output,
                            "_description": (
                                "The exposed VNC / Screen Sharing service advertises unauthenticated "
                                "('None') access, risking immediate remote desktop viewing or control."
                            ),
                            "_solution": (
                                "Disable unauthenticated VNC access immediately, restrict TCP 5900 "
                                "to a trusted VPN or SSH tunnel, and enforce strong authentication."
                            ),
                            "_verification": (
                                "Re-run Service Config Audit (`vnc-info`) and confirm 'None' is removed."
                            ),
                            "_match_basis": "Direct NSE VNC configuration check (safe/discovery)",
                        },
                        cwe_id="306",
                    )
                )
            elif has_weak_vnc:
                findings.append(
                    SecurityFinding(
                        source_tool="Nmap NSE",
                        finding_id=script_id,
                        title="VNC Uses Weak Legacy Password Authentication",
                        severity="Medium",
                        evidence=f"{target_ip}:{port_val} — {output}",
                        raw={
                            "port": port_val,
                            "script_id": script_id,
                            "output": output,
                            "_description": (
                                "Legacy VNC authentication uses weak DES challenge-response capped at "
                                "8 characters and does not encrypt the remote desktop session."
                            ),
                            "_solution": (
                                "Restrict Screen Sharing / VNC (TCP 5900) behind an SSH tunnel or VPN, "
                                "or enforce modern TLS / Apple Diffie-Hellman authentication."
                            ),
                            "_verification": (
                                "Re-run Service Config Audit (`vnc-info`) and confirm legacy VNC Auth is disabled or firewalled."
                            ),
                            "_match_basis": "Direct NSE VNC configuration check (safe/discovery)",
                        },
                        cwe_id="327",
                    )
                )
            else:
                findings.append(
                    SecurityFinding(
                        source_tool="Nmap NSE",
                        finding_id=script_id,
                        title="VNC / Screen Sharing Security Types",
                        severity="Informational",
                        evidence=f"{target_ip}:{port_val} — {output}",
                        raw={
                            "port": port_val,
                            "script_id": script_id,
                            "output": output,
                            "_match_basis": "Direct NSE VNC configuration check (safe/discovery)",
                        },
                    )
                )

        elif script_id == "ssh-auth-methods":
            port_val = port_num or 22
            if "password" in lower_out:
                findings.append(
                    SecurityFinding(
                        source_tool="Nmap NSE",
                        finding_id=script_id,
                        title="SSH Password Authentication Enabled",
                        severity="Low",
                        evidence=f"{target_ip}:{port_val} — {output}",
                        raw={
                            "port": port_val,
                            "script_id": script_id,
                            "output": output,
                            "_description": (
                                "Supported SSH authentication methods include password login. "
                                "On exposed servers, password auth increases credential-guessing exposure."
                            ),
                            "_solution": (
                                "Prefer SSH public-key authentication (`PasswordAuthentication no` in sshd_config) "
                                "and restrict TCP 22 to trusted subnets or VPNs."
                            ),
                            "_verification": (
                                "Run `sshd -T | grep passwordauthentication` on the host to verify."
                            ),
                            "_match_basis": "Banner/Config Observation (optional intrusive ssh-auth-methods check)",
                        },
                        cwe_id="287",
                    )
                )
            else:
                findings.append(
                    SecurityFinding(
                        source_tool="Nmap NSE",
                        finding_id=script_id,
                        title="SSH Supported Authentication Methods",
                        severity="Informational",
                        evidence=f"{target_ip}:{port_val} — {output}",
                        raw={
                            "port": port_val,
                            "script_id": script_id,
                            "output": output,
                            "_match_basis": "Banner/Config Observation (optional intrusive ssh-auth-methods check)",
                        },
                    )
                )

    for script_el in root.findall("./host/hostscript/script"):
        _collect_script(script_el, port_num=None)

    for port_el in root.findall("./host/ports/port"):
        port_id_str = port_el.get("portid", "")
        pnum = int(port_id_str) if port_id_str.isdigit() else None
        for script_el in port_el.findall("script"):
            _collect_script(script_el, port_num=pnum)

    return findings


def _get_default_gateway_ip() -> Optional[str]:
    """Read the active IPv4 default gateway from /proc/net/route (returns None if unavailable)."""
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as fh:
            for line in fh.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw_hex = parts[2]
                    if gw_hex == "00000000" or len(gw_hex) != 8:
                        continue
                    octets = [str(int(gw_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)]
                    return ".".join(octets)
    except Exception:
        return None
    return None


def _is_local_subnet(cidr: str) -> bool:
    """Return True if the validated CIDR matches or lies inside any active local interface subnet."""
    try:
        target_net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if target_net.version != 4:
        return False
    try:
        for iface in list_network_interfaces(include_loopback=False):
            if not iface.cidr:
                continue
            try:
                local_net = ipaddress.ip_network(iface.cidr, strict=False)
            except ValueError:
                continue
            if local_net.version == 4 and target_net.subnet_of(local_net):
                return True
    except Exception:
        return False
    return False


def _reverse_dns_safe(ip_addr: str) -> str:
    """Best-effort non-blocking reverse DNS lookup."""
    try:
        name, _, _ = socket.gethostbyaddr(ip_addr)
        return name
    except Exception:
        return ""


class ActiveScanner:
    """Executes authorized Nmap discovery sweeps and single-host audit scans."""

    @staticmethod
    def _run_nmap_xml(
        args: List[str],
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        phase_label: str,
        timeout_sec: int = 300,
    ) -> str:
        """Run nmap with XML output to stdout so progress is streamed and cancellation is instant."""
        installed, info = check_nmap_installed()
        if not installed:
            raise FileNotFoundError(info)

        cmd = ["nmap", "--stats-every", "1s", "-oX", "-"] + args
        on_log(f"[Nmap] Executing: {' '.join(cmd)}")

        creationflags = 0
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            creationflags = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=creationflags,
        )

        stdout_chunks: List[str] = []
        stderr_chunks: List[str] = []
        start_ts = time.monotonic()

        def _drain_stderr() -> None:
            assert proc.stderr is not None
            for line in proc.stderr:
                stripped = line.strip()
                if stripped:
                    stderr_chunks.append(stripped)

        stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        stderr_thread.start()

        try:
            assert proc.stdout is not None
            while True:
                if stop_event.is_set():
                    on_log("[Nmap] Stop requested — terminating Nmap process...")
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    raise InterruptedError("Scan cancelled by user.")

                if time.monotonic() - start_ts > timeout_sec:
                    proc.kill()
                    raise TimeoutError(f"Nmap scan exceeded timeout of {timeout_sec}s.")

                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                    continue

                stdout_chunks.append(line)
                m = _TASK_PROGRESS_RE.search(line)
                if m:
                    try:
                        pct = min(98, max(2, int(float(m.group(1)))))
                        on_progress(pct, f"{phase_label} ({pct}%)")
                    except ValueError:
                        pass
        finally:
            stderr_thread.join(timeout=1.0)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

        xml_output = "".join(stdout_chunks)
        stderr_text = "\n".join(stderr_chunks)

        if proc.returncode != 0:
            lower_err = stderr_text.lower()
            if "requires root privileges" in lower_err or "you requested a scan type which requires" in lower_err:
                raise PermissionError(f"Nmap privilege error: {stderr_text}\n{get_privilege_guidance()}")
            if not xml_output.strip():
                raise RuntimeError(f"Nmap exited with code {proc.returncode}: {stderr_text}")

        return xml_output

    @staticmethod
    def parse_discovery_xml(xml_output: str) -> Dict[str, HostRecord]:
        """Parse Nmap XML using python-nmap and ElementTree into HostRecord objects."""
        hosts: Dict[str, HostRecord] = {}
        if not xml_output.strip():
            return hosts

        scanner = nmap.PortScanner()
        scan_result: dict = {}
        try:
            scan_result = scanner.analyse_nmap_xml_scan(nmap_xml_output=xml_output)
        except Exception:
            scan_result = {}

        # Extract per-host data reliably via ElementTree
        try:
            root = ET.fromstring(xml_output)
        except ET.ParseError:
            return hosts

        for host_el in root.findall("host"):
            status_el = host_el.find("status")
            state = status_el.get("state", "up") if status_el is not None else "up"
            if state != "up":
                continue

            ip_addr = ""
            mac_addr = ""
            mac_vendor = ""
            for addr_el in host_el.findall("address"):
                atype = addr_el.get("addrtype", "")
                if atype in ("ipv4", "ipv6"):
                    ip_addr = addr_el.get("addr", "")
                elif atype == "mac":
                    mac_addr = addr_el.get("addr", "").upper()
                    mac_vendor = addr_el.get("vendor", "")

            if not ip_addr:
                continue

            latency_ms: Optional[float] = None
            times_el = host_el.find("times")
            if times_el is not None and times_el.get("srtt"):
                try:
                    latency_ms = round(int(times_el.get("srtt", "0")) / 1000.0, 2)
                except ValueError:
                    pass

            host_data = scan_result.get("scan", {}).get(ip_addr, {})
            addresses = host_data.get("addresses", {})
            mac = (addresses.get("mac") or mac_addr).upper()
            nmap_vendor = host_data.get("vendor", {}).get(mac, "") or mac_vendor
            vendor = oui_service.lookup(mac) if mac else "Unknown"
            if vendor == "Unknown" and nmap_vendor:
                vendor = nmap_vendor

            hostnames_list = [
                hn_el.get("name", "")
                for hn_el in host_el.findall("./hostnames/hostname")
                if hn_el.get("name")
            ]
            if not hostnames_list:
                hostnames_list = [
                    h.get("name", "")
                    for h in host_data.get("hostnames", [])
                    if h.get("name")
                ]

            primary_hostname = hostnames_list[0] if hostnames_list else _reverse_dns_safe(ip_addr)
            extra_hostnames = hostnames_list[1:] if len(hostnames_list) > 1 else []

            hosts[ip_addr] = HostRecord(
                ip_address=ip_addr,
                mac_address=mac,
                vendor=vendor,
                hostname=primary_hostname,
                hostnames_extra=extra_hostnames,
                discovery_method="Active",
                status="Up",
                latency_ms=latency_ms,
                last_seen=utc_now_iso(),
            )

        return hosts

    @staticmethod
    def parse_host_audit_xml(xml_output: str, target_ip: str, profile_id: str) -> dict:
        """Parse detailed single-host Nmap XML (ports, services, banners, CPEs, OS guess, latency)."""
        if not xml_output.strip():
            raise RuntimeError("Nmap returned empty XML output.")

        scanner = nmap.PortScanner()
        try:
            scan_result = scanner.analyse_nmap_xml_scan(nmap_xml_output=xml_output)
        except Exception:
            scan_result = {}
        host_data = scan_result.get("scan", {}).get(target_ip, {})

        ports: List[PortInfo] = []
        os_matches: List[OSInfo] = []
        hostnames: List[str] = []
        latency_ms: Optional[float] = None
        mac_addr = ""
        nmap_vendor = ""
        status = host_data.get("status", {}).get("state", "up").capitalize()

        # Parse ElementTree directly for reliable CPE extraction, latency, and multi-proto ports
        try:
            root = ET.fromstring(xml_output)
            host_el = root.find("host")
            if host_el is not None:
                status_el = host_el.find("status")
                if status_el is not None:
                    status = status_el.get("state", "up").capitalize()

                for addr_el in host_el.findall("address"):
                    if addr_el.get("addrtype") == "mac":
                        mac_addr = addr_el.get("addr", "").upper()
                        nmap_vendor = addr_el.get("vendor", "")

                for hn_el in host_el.findall("./hostnames/hostname"):
                    name = hn_el.get("name", "")
                    if name and name not in hostnames:
                        hostnames.append(name)

                times_el = host_el.find("times")
                if times_el is not None and times_el.get("srtt"):
                    try:
                        latency_ms = round(int(times_el.get("srtt", "0")) / 1000.0, 2)
                    except ValueError:
                        pass

                for port_el in host_el.findall("./ports/port"):
                    state_el = port_el.find("state")
                    pstate = state_el.get("state", "") if state_el is not None else ""
                    if pstate not in ("open", "open|filtered"):
                        continue

                    proto = port_el.get("protocol", "tcp")
                    port_num = int(port_el.get("portid", "0"))
                    svc_el = port_el.find("service")
                    svc_name = svc_el.get("name", "") if svc_el is not None else ""
                    product = svc_el.get("product", "") if svc_el is not None else ""
                    version = svc_el.get("version", "") if svc_el is not None else ""
                    extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""

                    cpe_str = ""
                    if svc_el is not None:
                        cpe_el = svc_el.find("cpe")
                        if cpe_el is not None and cpe_el.text:
                            cpe_str = cpe_el.text.strip()

                    ports.append(
                        PortInfo(
                            port=port_num,
                            protocol=proto,
                            state=pstate,
                            service=svc_name,
                            product=product,
                            version=version,
                            extrainfo=extrainfo,
                            cpe=cpe_str,
                        )
                    )

                for os_el in host_el.findall("./os/osmatch"):
                    os_name = os_el.get("name", "")
                    accuracy = int(os_el.get("accuracy", "0"))
                    os_family = ""
                    os_gen = ""
                    os_cpe = ""
                    osclass_el = os_el.find("osclass")
                    if osclass_el is not None:
                        os_family = osclass_el.get("osfamily", "")
                        os_gen = osclass_el.get("osgen", "")
                        cpe_el = osclass_el.find("cpe")
                        if cpe_el is not None and cpe_el.text:
                            os_cpe = cpe_el.text.strip()
                    os_matches.append(
                        OSInfo(
                            name=os_name,
                            accuracy=accuracy,
                            os_family=os_family,
                            os_gen=os_gen,
                            cpe=os_cpe,
                        )
                    )
        except ET.ParseError:
            pass

        # Fallback if ElementTree had no port data but python-nmap parsed tcp/udp dicts
        if not ports and host_data:
            for proto in ("tcp", "udp"):
                for pnum, pinfo in sorted(host_data.get(proto, {}).items()):
                    if pinfo.get("state") in ("open", "open|filtered"):
                        ports.append(
                            PortInfo(
                                port=int(pnum),
                                protocol=proto,
                                state=pinfo.get("state", "open"),
                                service=pinfo.get("name", ""),
                                product=pinfo.get("product", ""),
                                version=pinfo.get("version", ""),
                                extrainfo=pinfo.get("extrainfo", ""),
                                cpe=pinfo.get("cpe", ""),
                            )
                        )

        ports.sort(key=lambda p: (p.protocol, p.port))
        os_matches.sort(key=lambda o: o.accuracy, reverse=True)

        if not hostnames:
            rdns = _reverse_dns_safe(target_ip)
            if rdns:
                hostnames.append(rdns)

        vendor = oui_service.lookup(mac_addr) if mac_addr else "Unknown"
        if vendor == "Unknown" and nmap_vendor:
            vendor = nmap_vendor

        return {
            "ip_address": target_ip,
            "status": status,
            "mac_address": mac_addr,
            "vendor": vendor,
            "hostnames": hostnames,
            "latency_ms": latency_ms,
            "ports": ports,
            "os_matches": os_matches,
            "profile": profile_id,
        }

    def discover_hosts(
        self,
        cidr: str,
        privileged: bool,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
    ) -> Dict[str, HostRecord]:
        """Run an active Nmap host discovery sweep (-sn) on the validated CIDR subnet."""
        normalized_cidr = validate_cidr(cidr)
        is_ipv6 = ":" in normalized_cidr
        on_progress(5, f"Starting active discovery on {normalized_cidr}...")

        # Privileged local-LAN sweeps rely on ARP (-PR) at a gentler rate so quiet routers/ONTs don't drop replies.
        # Unprivileged or routed subnets keep TCP/ICMP probes.
        v6_flag = ["-6"] if is_ipv6 else []
        is_local = (not is_ipv6) and _is_local_subnet(normalized_cidr)
        if privileged and is_local:
            args = [*v6_flag, "-sn", "-T3", "--max-rate", "40", normalized_cidr]
        elif privileged:
            args = [*v6_flag, "-sn", "-PE", "-PP", "-PS22,80,443", "-T3", normalized_cidr]
        else:
            on_log(
                "[Nmap] Running unprivileged discovery (TCP SYN/connect ping). "
                "Run as root/Administrator for ARP & ICMP ping sweeps."
            )
            args = [*v6_flag, "-sn", "-PE", "-PP", "-PS22,80,443", "-T4", normalized_cidr]

        xml_output = self._run_nmap_xml(
            args=args,
            stop_event=stop_event,
            on_progress=on_progress,
            on_log=on_log,
            phase_label=f"Discovering {normalized_cidr}",
            timeout_sec=180,
        )

        hosts = self.parse_discovery_xml(xml_output)

        # If a local-subnet sweep missed the active default gateway, run one quick targeted probe.
        if is_local and not stop_event.is_set():
            gw_ip = _get_default_gateway_ip()
            if gw_ip and gw_ip not in hosts:
                try:
                    in_subnet = ipaddress.ip_address(gw_ip) in ipaddress.ip_network(normalized_cidr, strict=False)
                except ValueError:
                    in_subnet = False
                if in_subnet:
                    on_log(f"[Nmap] Default gateway {gw_ip} missing from sweep — running quick single-host probe...")
                    gw_args = ["-sn", "-T3", gw_ip] if privileged else ["-sn", "-PE", "-PS80,443,22", "-T3", gw_ip]
                    try:
                        gw_xml = self._run_nmap_xml(
                            args=gw_args,
                            stop_event=stop_event,
                            on_progress=on_progress,
                            on_log=on_log,
                            phase_label=f"Probing gateway {gw_ip}",
                            timeout_sec=15,
                        )
                        gw_hosts = self.parse_discovery_xml(gw_xml)
                        if gw_ip in gw_hosts:
                            hosts[gw_ip] = gw_hosts[gw_ip]
                            on_log(f"[Nmap] Recovered default gateway {gw_ip} via targeted probe.")
                    except InterruptedError:
                        raise
                    except Exception as exc:
                        on_log(f"[Warning] Gateway probe for {gw_ip} failed: {exc}")

        on_progress(100, f"Active discovery complete: {len(hosts)} live host(s) found.")
        on_log(f"[Nmap] Discovery complete for {normalized_cidr}: {len(hosts)} host(s) up.")
        return hosts

    def scan_host(
        self,
        ip_addr: str,
        profile_id: str,
        privileged: bool,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        custom_profile: Optional[CustomScanProfile] = None,
        open_ports: Optional[List[int]] = None,
        include_ssh_auth: bool = False,
    ) -> dict:
        """Run a targeted, non-intrusive Quick, Standard, or Custom Audit scan on a single host."""
        target_ip = validate_ip(ip_addr)
        is_ipv6 = ":" in target_ip
        v6_flag = ["-6"] if is_ipv6 else []
        on_progress(5, f"Preparing {profile_id} audit for {target_ip}...")

        if custom_profile is not None:
            args: List[str] = [*v6_flag, "-sS" if privileged else "-sT"]
            if custom_profile.enable_udp:
                if privileged:
                    args.append("-sU")
                else:
                    on_log("[Warning] Unprivileged mode: skipping UDP (-sU) from custom profile.")
            port_spec = validate_port_spec(custom_profile.ports)
            if port_spec:
                args.extend(["-p", port_spec])
            else:
                args.extend(["--top-ports", "100"])
            if custom_profile.enable_service_version:
                args.extend(["-sV", "--version-intensity", "5"])
            if custom_profile.enable_os_detect:
                if privileged:
                    args.extend(["-O", "--osscan-guess"])
                else:
                    on_log("[Warning] Unprivileged mode: skipping OS detection (-O) from custom profile.")
            timing = custom_profile.timing_template if custom_profile.timing_template in ("T0", "T1", "T2", "T3", "T4", "T5") else "T3"
            args.extend([f"-{timing}", target_ip])
            timeout_sec = custom_profile.timeout_sec
            label = f"{custom_profile.name} ({target_ip})"
        elif profile_id == "quick":
            scan_type = "-sS" if privileged else "-sT"
            args = [*v6_flag, scan_type, "--top-ports", "100", "--reason", "-T3", target_ip]
            timeout_sec = 120
            label = f"Quick Scan ({target_ip})"
        elif profile_id == "standard":
            if privileged:
                # Open top 1000 TCP + common UDP ports, version detection (-sV), OS detection (-O)
                args = [
                    *v6_flag,
                    "-sS",
                    "-sU",
                    "-p",
                    f"T:1-1024,3306,3389,5432,5900,6379,8000,8080,8443,9000,U:{COMMON_UDP_PORTS}",
                    "-sV",
                    "--version-intensity",
                    "5",
                    "-O",
                    "--osscan-guess",
                    "-T3",
                    target_ip,
                ]
            else:
                on_log(
                    "[Warning] Unprivileged mode: skipping UDP (-sU) and OS fingerprinting (-O) "
                    "which require Administrator/root privileges. Running TCP connect + version scan (-sT -sV)."
                )
                args = [*v6_flag, "-sT", "--top-ports", "1000", "-sV", "--version-intensity", "5", "-T3", target_ip]
            timeout_sec = 300
            label = f"Standard Audit ({target_ip})"
        elif profile_id == "service_config":
            args, target_ports, scripts = build_service_config_nmap_args(
                target_ip=target_ip,
                open_ports=open_ports,
                include_ssh_auth=include_ssh_auth,
                privileged=privileged,
            )
            if not args:
                on_log(
                    f"[Nmap] Service Config Audit skipped for {target_ip}: "
                    "no confirmed open SMB (445/139), VNC (5900), or enabled SSH (22) ports."
                )
                on_progress(100, f"No matching SMB/VNC/SSH ports open on {target_ip}.")
                return {
                    "ip_address": target_ip,
                    "status": "Up",
                    "mac_address": "",
                    "vendor": "Unknown",
                    "hostnames": [],
                    "latency_ms": None,
                    "ports": [],
                    "os_matches": [],
                    "nse_findings": [],
                    "profile": profile_id,
                    "preserve_ports": True,
                }
            on_log(
                f"[Nmap] Service Config Audit on {target_ip}: "
                f"ports={target_ports}, scripts={scripts}"
            )
            timeout_sec = 180
            label = f"Service Config Audit ({target_ip})"
        else:
            raise ValueError(f"Unknown scan profile '{profile_id}'.")

        xml_output = self._run_nmap_xml(
            args=args,
            stop_event=stop_event,
            on_progress=on_progress,
            on_log=on_log,
            phase_label=label,
            timeout_sec=timeout_sec,
        )

        result = self.parse_host_audit_xml(xml_output, target_ip, profile_id)
        if profile_id == "service_config":
            result["nse_findings"] = parse_nse_script_findings(xml_output, target_ip)
            result["preserve_ports"] = True
        on_progress(100, f"Audit complete for {target_ip}: {len(result['ports'])} open port(s).")
        on_log(
            f"[Nmap] {profile_id.title()} audit finished for {target_ip}: "
            f"{len(result['ports'])} port(s), {len(result['os_matches'])} OS match(es)."
        )
        return result

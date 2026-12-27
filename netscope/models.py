"""Data models representing discovered hosts, services, OS fingerprints, CVEs, and scan sessions."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
import uuid


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass
class PortInfo:
    """Represents a single open/filtered port and detected service metadata."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpe: str = ""

    @property
    def banner(self) -> str:
        parts = [p for p in (self.product, self.version, self.extrainfo) if p]
        return " ".join(parts) if parts else self.service or "unknown"

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "extrainfo": self.extrainfo,
            "cpe": self.cpe,
            "banner": self.banner,
        }


@dataclass
class OSInfo:
    """Represents Nmap OS fingerprinting guess and CPE."""

    name: str = ""
    accuracy: int = 0
    os_family: str = ""
    os_gen: str = ""
    cpe: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "accuracy": self.accuracy,
            "os_family": self.os_family,
            "os_gen": self.os_gen,
            "cpe": self.cpe,
        }


@dataclass
class CVEEntry:
    """Read-only vulnerability record mapped from NVD REST API v2.0."""

    cve_id: str
    cpe_matched: str
    severity: str = "UNKNOWN"
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    description: str = ""
    published: str = ""
    remediation_urls: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "cpe_matched": self.cpe_matched,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "description": self.description,
            "published": self.published,
            "remediation_urls": list(self.remediation_urls),
        }


class ScanOutcomeStatus(str, Enum):
    """Explicit outcome states for multi-tool scans so errors never collapse into '0 findings'."""

    OK = "ok"
    MISSING = "missing"
    FAILED = "failed"
    PARSE_ERROR = "parse_error"


@dataclass
class SecurityFinding:
    """Unified finding model for multi-tool outputs (additive alongside CVEEntry)."""

    source_tool: str  # "Nuclei" | "testssl.sh" | "Nikto" | "ZAP" | "WhatWeb"
    finding_id: str
    title: str
    severity: str  # "Critical" | "High" | "Medium" | "Low" | "Informational"
    cve_ids: List[str] = field(default_factory=list)
    evidence: str = ""
    reference_urls: List[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)
    osvdb_id: str = ""
    cwe_id: str = ""

    def to_dict(self) -> dict:
        return {
            "source_tool": self.source_tool,
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity,
            "cve_ids": list(self.cve_ids),
            "evidence": self.evidence,
            "reference_urls": list(self.reference_urls),
            "raw": dict(self.raw),
            "osvdb_id": self.osvdb_id,
            "cwe_id": self.cwe_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SecurityFinding":
        return cls(
            source_tool=str(data.get("source_tool", "")),
            finding_id=str(data.get("finding_id", "")),
            title=str(data.get("title", "")),
            severity=str(data.get("severity", "Informational")),
            cve_ids=list(data.get("cve_ids", [])),
            evidence=str(data.get("evidence", "")),
            reference_urls=list(data.get("reference_urls", [])),
            raw=dict(data.get("raw", {})) if isinstance(data.get("raw"), dict) else {},
            osvdb_id=str(data.get("osvdb_id", "")),
            cwe_id=str(data.get("cwe_id", "")),
        )


@dataclass
class NucleiFinding:
    """Typed intermediate record parsed from a single Nuclei JSONL line."""

    template_id: str
    name: str
    severity: str  # Normalized to Critical/High/Medium/Low/Informational
    cve_ids: List[str] = field(default_factory=list)
    matched_at: str = ""
    extracted_results: List[str] = field(default_factory=list)
    reference_urls: List[str] = field(default_factory=list)
    raw_line: str = ""
    raw: dict = field(default_factory=dict)

    def to_security_finding(self) -> SecurityFinding:
        parts = []
        if self.matched_at:
            parts.append(f"Matched at: {self.matched_at}")
        if self.extracted_results:
            parts.append(f"Extracted: {', '.join(self.extracted_results)}")
        raw_payload = dict(self.raw)
        if self.raw_line:
            raw_payload["_raw_line"] = self.raw_line
        return SecurityFinding(
            source_tool="Nuclei",
            finding_id=self.template_id,
            title=self.name or self.template_id,
            severity=self.severity,
            cve_ids=list(self.cve_ids),
            evidence=" | ".join(parts),
            reference_urls=list(self.reference_urls),
            raw=raw_payload,
        )


@dataclass
class TechFingerprint:
    """Technology fingerprint detected by WhatWeb (not a vulnerability finding)."""

    plugin_name: str
    version: str = ""
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "plugin_name": self.plugin_name,
            "version": self.version,
            "raw": dict(self.raw),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "TechFingerprint":
        return cls(
            plugin_name=str(data.get("plugin_name", "")),
            version=str(data.get("version", "")),
            raw=dict(data.get("raw", {})) if isinstance(data.get("raw"), dict) else {},
        )


@dataclass
class ToolRunResult:
    """Outcome wrapper returned by multi-tool workers to preserve exact execution status."""

    tool_name: str
    status: ScanOutcomeStatus
    findings: List[SecurityFinding] = field(default_factory=list)
    tech_fingerprints: List[TechFingerprint] = field(default_factory=list)
    message: str = ""
    raw_error: str = ""

    def to_dict(self) -> dict:
        return {
            "tool_name": self.tool_name,
            "status": self.status.value,
            "findings_count": len(self.findings),
            "tech_count": len(self.tech_fingerprints),
            "message": self.message,
            "raw_error": self.raw_error,
        }


@dataclass
class HostRecord:
    """Aggregated state for a discovered network host."""

    ip_address: str
    mac_address: str = ""
    vendor: str = "Unknown"
    hostname: str = ""
    hostnames_extra: List[str] = field(default_factory=list)
    discovery_method: str = "Active"  # "Passive", "Active", or "Passive + Active"
    passive_protocols: List[str] = field(default_factory=list)
    status: str = "Up"
    latency_ms: Optional[float] = None
    first_seen: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)
    last_audit_profile: str = ""
    ports: List[PortInfo] = field(default_factory=list)
    os_matches: List[OSInfo] = field(default_factory=list)
    cves: List[CVEEntry] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    findings: List[SecurityFinding] = field(default_factory=list)
    tech_fingerprints: List[TechFingerprint] = field(default_factory=list)
    tool_statuses: Dict[str, dict] = field(default_factory=dict)

    @property
    def primary_os(self) -> Optional[OSInfo]:
        if not self.os_matches:
            return None
        return max(self.os_matches, key=lambda o: o.accuracy)

    def collect_cpes(self) -> List[str]:
        """Collect unique non-empty CPE strings from ports and OS matches."""
        cpes: List[str] = []
        seen = set()
        for port in self.ports:
            if port.cpe and port.cpe not in seen:
                seen.add(port.cpe)
                cpes.append(port.cpe)
        for os_info in self.os_matches:
            if os_info.cpe and os_info.cpe not in seen:
                seen.add(os_info.cpe)
                cpes.append(os_info.cpe)
        return cpes

    def merge_passive_observation(
        self,
        mac_address: str = "",
        vendor: str = "",
        hostname: str = "",
        protocol: str = "",
        note: str = "",
    ) -> None:
        """Merge newly observed passive traffic metadata without clobbering richer info."""
        self.last_seen = utc_now_iso()
        self.status = "Up"
        if mac_address and not self.mac_address:
            self.mac_address = mac_address.upper()
        if vendor and vendor != "Unknown" and self.vendor in ("", "Unknown"):
            self.vendor = vendor
        if hostname:
            if not self.hostname:
                self.hostname = hostname
            elif hostname != self.hostname and hostname not in self.hostnames_extra:
                self.hostnames_extra.append(hostname)
        if protocol and protocol not in self.passive_protocols:
            self.passive_protocols.append(protocol)
        if "Active" in self.discovery_method and "Passive" not in self.discovery_method:
            self.discovery_method = "Passive + Active"
        if note and note not in self.notes:
            self.notes.append(note)

    def to_dict(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "vendor": self.vendor,
            "hostname": self.hostname,
            "hostnames_extra": list(self.hostnames_extra),
            "discovery_method": self.discovery_method,
            "passive_protocols": list(self.passive_protocols),
            "status": self.status,
            "latency_ms": self.latency_ms,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "last_audit_profile": self.last_audit_profile,
            "ports": [p.to_dict() for p in self.ports],
            "os_matches": [o.to_dict() for o in self.os_matches],
            "cves": [c.to_dict() for c in self.cves],
            "notes": list(self.notes),
            "findings": [f.to_dict() for f in self.findings],
            "tech_fingerprints": [t.to_dict() for t in self.tech_fingerprints],
            "tool_statuses": {k: dict(v) for k, v in self.tool_statuses.items()},
        }


@dataclass
class ScanSession:
    """Snapshot of a discovery/audit session for scan history and reporting."""

    session_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: str = field(default_factory=utc_now_iso)
    mode: str = "Active"  # "Passive" or "Active"
    interface: str = ""
    target: str = ""
    duration_sec: Optional[float] = None
    hosts: Dict[str, HostRecord] = field(default_factory=dict)

    @property
    def summary_label(self) -> str:
        target_str = self.target or self.interface or "N/A"
        return f"[{self.timestamp[:19]}] {self.mode} | {target_str} ({len(self.hosts)} hosts)"

    def compute_stats(self) -> dict:
        """Compute dashboard aggregate metrics from the current session's HostRecords."""
        hosts = list(self.hosts.values())
        up_count = sum(1 for h in hosts if (h.status or "").lower() == "up")
        down_count = len(hosts) - up_count
        open_ports = sum(len([p for p in h.ports if p.state == "open"]) for h in hosts)
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        finding_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0, "UNKNOWN": 0}
        for h in hosts:
            for cve in h.cves:
                key = (cve.severity or "UNKNOWN").upper()
                if key not in sev_counts:
                    key = "UNKNOWN"
                sev_counts[key] += 1
            for f in h.findings:
                fkey = (f.severity or "UNKNOWN").upper()
                if fkey == "INFO":
                    fkey = "INFORMATIONAL"
                if fkey not in finding_counts:
                    fkey = "UNKNOWN"
                finding_counts[fkey] += 1
        return {
            "total_hosts": len(hosts),
            "up_hosts": up_count,
            "down_hosts": down_count,
            "open_ports": open_ports,
            "total_cves": sum(sev_counts.values()),
            "cve_by_severity": sev_counts,
            "total_findings": sum(finding_counts.values()),
            "finding_by_severity": finding_counts,
            "duration_sec": self.duration_sec,
        }

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "mode": self.mode,
            "interface": self.interface,
            "target": self.target,
            "duration_sec": self.duration_sec,
            "host_count": len(self.hosts),
            "hosts": [h.to_dict() for h in self.hosts.values()],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ScanSession":
        """Reconstruct a ScanSession (including nested records) from a serialized dict."""
        hosts: Dict[str, HostRecord] = {}
        for h_raw in data.get("hosts", []):
            ports = [
                PortInfo(
                    port=int(p.get("port", 0)),
                    protocol=p.get("protocol", "tcp"),
                    state=p.get("state", "open"),
                    service=p.get("service", ""),
                    product=p.get("product", ""),
                    version=p.get("version", ""),
                    extrainfo=p.get("extrainfo", ""),
                    cpe=p.get("cpe", ""),
                )
                for p in h_raw.get("ports", [])
            ]
            os_matches = [
                OSInfo(
                    name=o.get("name", ""),
                    accuracy=int(o.get("accuracy", 0)),
                    os_family=o.get("os_family", ""),
                    os_gen=o.get("os_gen", ""),
                    cpe=o.get("cpe", ""),
                )
                for o in h_raw.get("os_matches", [])
            ]
            cves = [
                CVEEntry(
                    cve_id=c.get("cve_id", ""),
                    cpe_matched=c.get("cpe_matched", ""),
                    severity=c.get("severity", "UNKNOWN"),
                    cvss_score=c.get("cvss_score"),
                    cvss_vector=c.get("cvss_vector", ""),
                    description=c.get("description", ""),
                    published=c.get("published", ""),
                    remediation_urls=list(c.get("remediation_urls", [])),
                )
                for c in h_raw.get("cves", [])
            ]
            ip = h_raw.get("ip_address", "")
            if not ip:
                continue
            hosts[ip] = HostRecord(
                ip_address=ip,
                mac_address=h_raw.get("mac_address", ""),
                vendor=h_raw.get("vendor", "Unknown"),
                hostname=h_raw.get("hostname", ""),
                hostnames_extra=list(h_raw.get("hostnames_extra", [])),
                discovery_method=h_raw.get("discovery_method", "Active"),
                passive_protocols=list(h_raw.get("passive_protocols", [])),
                status=h_raw.get("status", "Up"),
                latency_ms=h_raw.get("latency_ms"),
                first_seen=h_raw.get("first_seen", utc_now_iso()),
                last_seen=h_raw.get("last_seen", utc_now_iso()),
                last_audit_profile=h_raw.get("last_audit_profile", ""),
                ports=ports,
                os_matches=os_matches,
                cves=cves,
                notes=list(h_raw.get("notes", [])),
                findings=[SecurityFinding.from_dict(f) for f in h_raw.get("findings", [])],
                tech_fingerprints=[TechFingerprint.from_dict(t) for t in h_raw.get("tech_fingerprints", [])],
                tool_statuses={
                    str(k): dict(v)
                    for k, v in (h_raw.get("tool_statuses") or {}).items()
                    if isinstance(v, dict)
                },
            )
        return cls(
            session_id=str(data.get("session_id") or str(uuid.uuid4())[:8]),
            timestamp=data.get("timestamp", utc_now_iso()),
            mode=data.get("mode", "Active"),
            interface=data.get("interface", ""),
            target=data.get("target", ""),
            duration_sec=data.get("duration_sec"),
            hosts=hosts,
        )

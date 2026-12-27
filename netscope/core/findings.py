"""Unified AlertInstance/UniqueFinding model, deterministic deduplication, risk scoring, and KB enrichment."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from netscope.models import HostRecord, ScanSession, utc_now_iso

TRIAGE_STATUSES = (
    "Needs Review",
    "Confirmed",
    "Informational",
    "False Positive",
    "Accepted Risk",
    "Resolved",
)
CONFIDENCE_LEVELS = ("Tentative", "Firm", "High", "Verified")
SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Info")

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
_SEV_WEIGHTS = {"Critical": 25.0, "High": 14.0, "Medium": 7.0, "Low": 2.5, "Info": 0.0}
_CONF_WEIGHTS = {"Verified": 1.0, "High": 0.9, "Firm": 0.7, "Tentative": 0.45}

_KB_PATH = Path(__file__).resolve().parents[1] / "data" / "remediation_kb.json"
_KB_CACHE: Optional[dict] = None
_PORT_RE = re.compile(r":(\d{2,5})(?:/|$|\s)")


def load_remediation_kb() -> dict:
    """Load the local read-only remediation guidance playbook."""
    global _KB_CACHE
    if _KB_CACHE is None:
        try:
            _KB_CACHE = json.loads(_KB_PATH.read_text(encoding="utf-8"))
        except Exception:
            _KB_CACHE = {"by_cwe": {}, "by_keyword": [], "default": {}}
    return _KB_CACHE


def normalize_severity(raw: str) -> str:
    val = (raw or "").strip().lower()
    if val == "critical":
        return "Critical"
    if val == "high":
        return "High"
    if val == "medium":
        return "Medium"
    if val == "low":
        return "Low"
    return "Info"


def _extract_port_service_group(host: HostRecord, source: str, evidence: str, raw: dict) -> str:
    """Infer a stable port/service group token for deduplication fingerprinting."""
    raw_port = raw.get("port") or raw.get("portid")
    if raw_port and str(raw_port).isdigit():
        return f"port:{int(raw_port)}"
    url = str(raw.get("url") or raw.get("matched-at") or evidence or "")
    m = _PORT_RE.search(url)
    if m:
        return f"port:{int(m.group(1))}"
    lower_url = url.lower()
    if "https://" in lower_url or source == "testssl.sh":
        return "svc:tls"
    if "http://" in lower_url or source in ("ZAP", "OWASP ZAP", "Nikto"):
        return "svc:http"
    return "svc:host"


def compute_fingerprint(
    host_ip: str,
    source: str,
    rule_id: str,
    cwe_ids: Optional[List[str]] = None,
    port_service_group: str = "svc:host",
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplicating findings."""
    norm_rule = re.sub(r"\s+", "_", (rule_id or "generic").strip().lower())
    norm_cwe = ",".join(sorted(str(c).strip().upper().replace("CWE-", "") for c in (cwe_ids or []) if str(c).strip()))
    canonical_src = "zap" if source.lower() in ("zap", "owasp zap") else source.strip().lower()
    key = f"{host_ip.strip()}|{canonical_src}|{norm_rule or norm_cwe}|{port_service_group.strip().lower()}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def _lookup_playbook(title: str, rule_id: str, cwe_ids: List[str], source: str) -> tuple[dict, bool]:
    """Return (playbook_entry, is_specific_match) for a finding."""
    kb = load_remediation_kb()
    by_cwe = kb.get("by_cwe", {})
    for cwe in cwe_ids:
        num = str(cwe).strip().upper().replace("CWE-", "")
        if num in by_cwe:
            return by_cwe[num], True

    haystack = f"{rule_id} {title} {source}".lower()
    for entry in kb.get("by_keyword", []):
        if any(kw.lower() in haystack for kw in entry.get("keywords", [])):
            return entry, True

    return kb.get("default", {}), False


@dataclass
class AlertInstance:
    """One raw scanner hit tied to a specific endpoint/URL/port/parameter."""

    instance_id: str
    fingerprint: str
    host_ip: str
    source: str
    rule_id: str
    endpoint: str = ""
    method: str = ""
    param: str = ""
    evidence: str = ""
    raw_snippet: str = ""
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "instance_id": self.instance_id,
            "fingerprint": self.fingerprint,
            "host_ip": self.host_ip,
            "source": self.source,
            "rule_id": self.rule_id,
            "endpoint": self.endpoint,
            "method": self.method,
            "param": self.param,
            "evidence": self.evidence,
            "raw_snippet": self.raw_snippet,
            "raw": dict(self.raw),
        }


@dataclass
class UniqueFinding:
    """Deduplicated security finding aggregating all matching AlertInstances."""

    fingerprint: str
    host_ip: str
    source: str
    rule_id: str
    title: str
    category: str = "General Security Observation"
    severity: str = "Info"  # Critical | High | Medium | Low | Info
    confidence: str = "Firm"  # Tentative | Firm | High | Verified
    triage_status: str = "Needs Review"
    analyst_note: str = ""
    cve_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    match_basis: str = ""
    what_discovered: str = ""
    where_discovered: str = ""
    why_concern: str = ""
    remediation: str = ""
    remediation_is_generic: bool = False
    verification_steps: str = ""
    references: List[str] = field(default_factory=list)
    instances: List[AlertInstance] = field(default_factory=list)
    first_seen: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)

    @property
    def occurrence_count(self) -> int:
        return max(1, len(self.instances))

    @property
    def is_false_positive(self) -> bool:
        return self.triage_status in ("False Positive", "Accepted Risk")

    @property
    def is_active_risk(self) -> bool:
        """Active for risk scoring: not dismissed/resolved/info."""
        return (
            self.triage_status not in ("False Positive", "Accepted Risk", "Resolved", "Informational")
            and self.severity != "Info"
        )

    def to_dict(self) -> dict:
        return {
            "fingerprint": self.fingerprint,
            "host_ip": self.host_ip,
            "source": self.source,
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "triage_status": self.triage_status,
            "analyst_note": self.analyst_note,
            "cve_ids": list(self.cve_ids),
            "cwe_ids": list(self.cwe_ids),
            "cvss_score": self.cvss_score,
            "match_basis": self.match_basis,
            "what_discovered": self.what_discovered,
            "where_discovered": self.where_discovered,
            "why_concern": self.why_concern,
            "remediation": self.remediation,
            "remediation_is_generic": self.remediation_is_generic,
            "verification_steps": self.verification_steps,
            "references": list(self.references),
            "instances": [i.to_dict() for i in self.instances],
            "occurrence_count": self.occurrence_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


def _format_raw_evidence(raw: dict) -> str:
    """Format scanner raw request/response or TLS/banner snippet; note honestly when absent."""
    if not raw:
        return "Not captured by scanner"
    parts = []
    req_hdr = raw.get("requestHeader") or raw.get("request_header")
    req_body = raw.get("requestBody") or raw.get("request_body")
    resp_hdr = raw.get("responseHeader") or raw.get("response_header")
    resp_body = raw.get("responseBody") or raw.get("response_body")
    if req_hdr or req_body:
        parts.append("=== REQUEST ===\n" + str(req_hdr or "") + ("\n" + str(req_body) if req_body else ""))
    if resp_hdr or resp_body:
        parts.append("=== RESPONSE ===\n" + str(resp_hdr or "") + ("\n" + str(resp_body) if resp_body else ""))
    if parts:
        return "\n\n".join(parts)
    if any(k in raw for k in ("attack", "evidence", "param", "finding", "matched-at", "_raw_line")):
        return json.dumps(raw, indent=2, sort_keys=True)
    return "Not captured by scanner — metadata:\n" + json.dumps(raw, indent=2, sort_keys=True)


def _confidence_from_source(source: str, is_banner_cve: bool = False) -> tuple[str, str]:
    if is_banner_cve:
        return "Tentative", "Banner/CPE — unverified (verify OS backporting)"
    s = source.lower()
    if s == "testssl.sh":
        return "High", "Direct TLS protocol/cipher/certificate check"
    if s == "nuclei":
        return "High", "Active template check"
    if s in ("zap", "owasp zap"):
        return "Firm", "OWASP ZAP passive/active rule"
    if s == "nmap nse":
        return "Firm", "Direct NSE service configuration check"
    if s == "nikto":
        return "Tentative", "Nikto heuristic check (unrated severity)"
    return "Tentative", "Automated scanner observation"


def deduplicate_host_findings(
    host: HostRecord,
    triage_map: Optional[Dict[str, dict]] = None,
) -> List[UniqueFinding]:
    """Deduplicate a HostRecord's raw `cves` and `findings` into UniqueFinding records."""
    grouped: Dict[str, UniqueFinding] = {}
    triage_lookup = triage_map or {}

    def _apply_triage(uf: UniqueFinding) -> None:
        saved = triage_lookup.get(uf.fingerprint)
        if saved:
            status = saved.get("triage_status")
            if status in TRIAGE_STATUSES:
                uf.triage_status = status
            uf.analyst_note = str(saved.get("analyst_note") or "")
        elif uf.severity == "Info":
            uf.triage_status = "Informational"

    def _enrich(uf: UniqueFinding, scanner_solution: str = "", scanner_desc: str = "") -> None:
        pb, matched = _lookup_playbook(uf.title, uf.rule_id, uf.cwe_ids, uf.source)
        uf.category = str(pb.get("category") or uf.category)
        uf.why_concern = scanner_desc.strip() or str(pb.get("why_concern") or "")
        if scanner_solution and scanner_solution.strip():
            uf.remediation = scanner_solution.strip()
            uf.remediation_is_generic = False
        else:
            uf.remediation = str(pb.get("remediation") or "")
            uf.remediation_is_generic = True
        uf.verification_steps = str(pb.get("verification") or "")
        if not uf.references:
            uf.references = list(pb.get("references") or [])
        else:
            for ref in pb.get("references") or []:
                if ref not in uf.references:
                    uf.references.append(ref)

    # 1. NVD CVEEntry records (banner/CPE match — explicitly labeled Tentative / unverified)
    for idx, cve in enumerate(host.cves):
        fp = compute_fingerprint(host.ip_address, "NVD", cve.cve_id, [], f"cpe:{cve.cpe_matched or 'host'}")
        sev = normalize_severity(cve.severity)
        conf, basis = _confidence_from_source("NVD", is_banner_cve=True)
        inst = AlertInstance(
            instance_id=f"{fp}:{idx}",
            fingerprint=fp,
            host_ip=host.ip_address,
            source="NVD",
            rule_id=cve.cve_id,
            endpoint=cve.cpe_matched or host.ip_address,
            evidence=f"Matched CPE: {cve.cpe_matched} (banner-based match — verify OS backporting)",
            raw_snippet="Not captured by scanner (derived from NVD CPE/banner enrichment)",
            raw=cve.to_dict(),
        )
        if fp not in grouped:
            uf = UniqueFinding(
                fingerprint=fp,
                host_ip=host.ip_address,
                source="NVD",
                rule_id=cve.cve_id,
                title=cve.cve_id,
                severity=sev,
                confidence=conf,
                cve_ids=[cve.cve_id],
                cvss_score=cve.cvss_score,
                match_basis=basis,
                what_discovered=f"{cve.cve_id} matched against detected CPE {cve.cpe_matched}",
                where_discovered=f"{host.ip_address} ({cve.cpe_matched or 'service'})",
                references=list(cve.remediation_urls),
                instances=[inst],
                first_seen=host.first_seen,
                last_seen=host.last_seen,
            )
            _enrich(uf, scanner_desc=cve.description)
            _apply_triage(uf)
            grouped[fp] = uf
        else:
            grouped[fp].instances.append(inst)

    # 2. Multi-tool SecurityFinding records
    for idx, sf in enumerate(host.findings):
        src = "OWASP ZAP" if sf.source_tool.lower() in ("zap", "owasp zap") else sf.source_tool
        cwe_list = [f"CWE-{sf.cwe_id}"] if sf.cwe_id else []
        port_grp = _extract_port_service_group(host, src, sf.evidence, sf.raw)
        rule_key = sf.finding_id or sf.title
        fp = compute_fingerprint(host.ip_address, src, rule_key, cwe_list, port_grp)
        sev = normalize_severity(sf.severity)
        conf, basis = _confidence_from_source(src)

        endpoint = str(
            sf.raw.get("url")
            or sf.raw.get("matched-at")
            or sf.raw.get("ip")
            or host.ip_address
        )
        if sf.raw.get("port") and ":" not in endpoint.split("//")[-1]:
            endpoint = f"{endpoint}:{sf.raw.get('port')}"

        inst = AlertInstance(
            instance_id=f"{fp}:{idx}",
            fingerprint=fp,
            host_ip=host.ip_address,
            source=src,
            rule_id=sf.finding_id,
            endpoint=endpoint,
            method=str(sf.raw.get("method") or ""),
            param=str(sf.raw.get("param") or ""),
            evidence=sf.evidence or sf.title,
            raw_snippet=_format_raw_evidence(sf.raw),
            raw=dict(sf.raw),
        )

        if fp not in grouped:
            scanner_solution = str(sf.raw.get("solution") or sf.raw.get("_solution") or "")
            scanner_desc = str(sf.raw.get("description") or sf.raw.get("_description") or "")
            override_basis = str(sf.raw.get("_match_basis") or "")
            override_verif = str(sf.raw.get("_verification") or "")
            uf = UniqueFinding(
                fingerprint=fp,
                host_ip=host.ip_address,
                source=src,
                rule_id=sf.finding_id,
                title=sf.title or sf.finding_id,
                severity=sev,
                confidence=conf,
                cve_ids=list(sf.cve_ids),
                cwe_ids=cwe_list,
                match_basis=override_basis or basis,
                what_discovered=f"{sf.title or sf.finding_id} (reported by {src})",
                where_discovered=f"{host.ip_address} ({port_grp})",
                references=list(sf.reference_urls),
                instances=[inst],
                first_seen=host.first_seen,
                last_seen=host.last_seen,
            )
            _enrich(uf, scanner_solution=scanner_solution, scanner_desc=scanner_desc)
            if override_verif:
                uf.verification_steps = override_verif
            _apply_triage(uf)
            grouped[fp] = uf
        else:
            existing = grouped[fp]
            existing.instances.append(inst)
            for c in sf.cve_ids:
                if c not in existing.cve_ids:
                    existing.cve_ids.append(c)
            for r in sf.reference_urls:
                if r not in existing.references:
                    existing.references.append(r)

    # Refresh where_discovered summary with affected endpoint count
    results = list(grouped.values())
    for uf in results:
        unique_eps = []
        for inst in uf.instances:
            if inst.endpoint and inst.endpoint not in unique_eps:
                unique_eps.append(inst.endpoint)
        if len(unique_eps) > 1:
            uf.where_discovered = f"{uf.host_ip} — {len(unique_eps)} affected endpoints ({uf.occurrence_count} hits)"
        elif unique_eps:
            uf.where_discovered = f"{uf.host_ip} — {unique_eps[0]}"

    results.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 5), f.source, f.rule_id))
    return results


def build_network_findings(
    session: ScanSession,
    triage_map: Optional[Dict[str, dict]] = None,
) -> List[UniqueFinding]:
    """Build deduplicated UniqueFinding records across all hosts in a ScanSession."""
    all_findings: List[UniqueFinding] = []
    for host in session.hosts.values():
        all_findings.extend(deduplicate_host_findings(host, triage_map=triage_map))
    all_findings.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 5), f.host_ip, f.source, f.rule_id))
    return all_findings


def score_to_grade(security_score: int) -> str:
    if security_score >= 90:
        return "A"
    if security_score >= 80:
        return "B"
    if security_score >= 65:
        return "C"
    if security_score >= 50:
        return "D"
    return "F"


def compute_host_risk(unique_findings: List[UniqueFinding]) -> dict:
    """Compute transparent Host Risk Score (0-100) and inverted Security Score (0-100, Grade A-F)."""
    raw_points = 0.0
    breakdown_parts: List[str] = []
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    active_count = 0

    for f in unique_findings:
        if f.triage_status in ("False Positive", "Accepted Risk", "Resolved"):
            continue
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        if not f.is_active_risk:
            continue
        active_count += 1
        sw = _SEV_WEIGHTS.get(f.severity, 0.0)
        cw = _CONF_WEIGHTS.get(f.confidence, 0.6)
        raw_points += sw * cw

    for sev in ("Critical", "High", "Medium", "Low"):
        cnt = sev_counts.get(sev, 0)
        if cnt:
            breakdown_parts.append(f"{cnt} {sev}")

    # Soft cap at 100 while staying intuitive for small/large finding sets
    risk_score = int(round(min(100.0, raw_points)))
    security_score = max(0, 100 - risk_score)
    grade = score_to_grade(security_score)
    formula = (
        "Risk = min(100, Σ SeverityWeight × ConfidenceWeight)\n"
        "Weights: Critical=25, High=14, Medium=7, Low=2.5, Info=0\n"
        "Confidence: Verified=1.0, High=0.9, Firm=0.7, Tentative=0.45\n"
        f"Active unique findings: {active_count} ({', '.join(breakdown_parts) or 'none'})\n"
        f"Raw points: {raw_points:.1f} → Risk {risk_score}/100 | Security {security_score}/100 (Grade {grade})"
    )
    return {
        "risk_score": risk_score,
        "security_score": security_score,
        "grade": grade,
        "sev_counts": sev_counts,
        "active_findings": active_count,
        "formula": formula,
    }


def compute_accurate_metrics(
    session: ScanSession,
    triage_map: Optional[Dict[str, dict]] = None,
) -> dict:
    """Compute honest, separated security metrics across an entire ScanSession."""
    unique_findings = build_network_findings(session, triage_map=triage_map)
    alert_instances = sum(f.occurrence_count for f in unique_findings)
    confirmed = sum(1 for f in unique_findings if f.triage_status == "Confirmed")
    informational = sum(
        1
        for f in unique_findings
        if (f.triage_status == "Informational" or f.severity == "Info")
        and f.triage_status not in ("False Positive", "Accepted Risk", "Resolved")
    )
    false_positives = sum(1 for f in unique_findings if f.triage_status in ("False Positive", "Accepted Risk"))
    resolved = sum(1 for f in unique_findings if f.triage_status == "Resolved")
    cve_matches = sum(1 for f in unique_findings if f.cve_ids and f.triage_status not in ("False Positive", "Accepted Risk"))

    sev_active = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in unique_findings:
        if f.triage_status in ("False Positive", "Accepted Risk", "Resolved"):
            continue
        sev_active[f.severity] = sev_active.get(f.severity, 0) + 1

    host_risks: Dict[str, dict] = {}
    for ip, _host in session.hosts.items():
        hf = [f for f in unique_findings if f.host_ip == ip]
        host_risks[ip] = compute_host_risk(hf)

    if host_risks:
        avg_sec = int(round(sum(r["security_score"] for r in host_risks.values()) / len(host_risks)))
    else:
        avg_sec = 100
    network_grade = score_to_grade(avg_sec)

    return {
        "total_hosts": len(session.hosts),
        "up_hosts": sum(1 for h in session.hosts.values() if (h.status or "").lower() == "up"),
        "open_ports": sum(len([p for p in h.ports if p.state == "open"]) for h in session.hosts.values()),
        "alert_instances": alert_instances,
        "unique_findings": len(unique_findings),
        "active_unique": sum(1 for f in unique_findings if f.is_active_risk),
        "confirmed": confirmed,
        "informational": informational,
        "false_positives": false_positives,
        "resolved": resolved,
        "cve_matches": cve_matches,
        "severity_counts": sev_active,
        "network_health_score": avg_sec,
        "network_grade": network_grade,
        "host_risks": host_risks,
        "findings": unique_findings,
    }

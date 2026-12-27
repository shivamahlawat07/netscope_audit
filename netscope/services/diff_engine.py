"""Scan comparison diff engine (New, Resolved, Persisting, and Changed findings & hosts)."""

from __future__ import annotations

from typing import Dict, List, Optional

from netscope.core.findings import UniqueFinding, build_network_findings
from netscope.models import ScanSession


def diff_scans(
    baseline: ScanSession,
    target: ScanSession,
    triage_map: Optional[Dict[str, dict]] = None,
) -> dict:
    """Compare two ScanSessions across hosts, open ports, and unique finding fingerprints."""
    old_ips = set(baseline.hosts.keys())
    new_ips = set(target.hosts.keys())

    added_hosts = sorted(new_ips - old_ips)
    removed_hosts = sorted(old_ips - new_ips)
    changed_ports: Dict[str, Dict[str, List[str]]] = {}

    for ip in sorted(old_ips & new_ips):
        old_p = {f"{p.port}/{p.protocol}" for p in baseline.hosts[ip].ports if p.state == "open"}
        new_p = {f"{p.port}/{p.protocol}" for p in target.hosts[ip].ports if p.state == "open"}
        added_p = sorted(new_p - old_p)
        removed_p = sorted(old_p - new_p)
        if added_p or removed_p:
            changed_ports[ip] = {"added": added_p, "removed": removed_p}

    base_findings: Dict[str, UniqueFinding] = {
        f.fingerprint: f for f in build_network_findings(baseline, triage_map=triage_map)
    }
    targ_findings: Dict[str, UniqueFinding] = {
        f.fingerprint: f for f in build_network_findings(target, triage_map=triage_map)
    }

    base_fps = set(base_findings.keys())
    targ_fps = set(targ_findings.keys())

    new_items = [targ_findings[fp] for fp in sorted(targ_fps - base_fps)]
    resolved_items = [base_findings[fp] for fp in sorted(base_fps - targ_fps)]
    changed_items = []
    persisting_items = []

    for fp in sorted(base_fps & targ_fps):
        bf = base_findings[fp]
        tf = targ_findings[fp]
        diffs = []
        if bf.severity != tf.severity:
            diffs.append(f"Severity: {bf.severity} → {tf.severity}")
        if bf.triage_status != tf.triage_status:
            diffs.append(f"Status: {bf.triage_status} → {tf.triage_status}")
        if bf.occurrence_count != tf.occurrence_count:
            diffs.append(f"Hits: {bf.occurrence_count} → {tf.occurrence_count}")
        if diffs:
            changed_items.append({"finding": tf, "changes": diffs})
        else:
            persisting_items.append(tf)

    return {
        "older_label": baseline.summary_label,
        "newer_label": target.summary_label,
        "added_hosts": added_hosts,
        "removed_hosts": removed_hosts,
        "changed_ports": changed_ports,
        "new_findings": new_items,
        "resolved_findings": resolved_items,
        "changed_findings": changed_items,
        "persisting_findings": persisting_items,
    }

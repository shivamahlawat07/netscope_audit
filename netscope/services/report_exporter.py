"""Audit report exporters (CSV, JSON, upgraded executive/technical HTML with SVG charts, and Qt PDF)."""

from __future__ import annotations

import csv
import html
import ipaddress
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from netscope.core.findings import compute_accurate_metrics
from netscope.models import HostRecord, ScanSession, utc_now_iso


def _restore_sudo_owner(path: Path) -> None:
    if os.geteuid() != 0:
        return
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid:
        try:
            os.chown(path, int(sudo_uid), int(sudo_gid))
        except OSError:
            pass


def _sorted_hosts(session: ScanSession) -> List[HostRecord]:
    def _ip_key(host: HostRecord):
        try:
            addr = ipaddress.ip_address(host.ip_address)
            return (0, int(addr))
        except ValueError:
            return (1, host.ip_address)

    return sorted(session.hosts.values(), key=_ip_key)


def _svg_bar_chart(items: List[tuple[str, int, str]], width: int = 440, title: str = "") -> str:
    """Render a clean inline SVG horizontal bar chart (zero external dependencies)."""
    max_val = max((v for _, v, _ in items), default=1) or 1
    row_h = 26
    pad_top = 28 if title else 8
    height = pad_top + len(items) * row_h + 10
    parts = [
        f'<svg width="100%" viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" '
        f'style="background:#0b1220;border:1px solid #334155;border-radius:8px;">'
    ]
    if title:
        parts.append(
            f'<text x="14" y="20" fill="#e2e8f0" font-size="12" font-weight="700">{html.escape(title)}</text>'
        )
    bar_x = 120
    bar_max_w = width - bar_x - 54
    for idx, (label, value, color) in enumerate(items):
        y = pad_top + idx * row_h
        w = int((value / max_val) * bar_max_w) if value > 0 else 0
        parts.append(f'<text x="14" y="{y + 16}" fill="#cbd5e1" font-size="11">{html.escape(label)}</text>')
        parts.append(
            f'<rect x="{bar_x}" y="{y + 4}" width="{bar_max_w}" height="15" rx="4" fill="#1e293b"/>'
        )
        if w > 0:
            parts.append(
                f'<rect x="{bar_x}" y="{y + 4}" width="{max(4, w)}" height="15" rx="4" fill="{color}"/>'
            )
        parts.append(
            f'<text x="{bar_x + bar_max_w + 10}" y="{y + 16}" fill="#f8fafc" font-size="11" font-weight="700">{value}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


class ReportExporter:
    """Exports discovery and deduplicated vulnerability management data to CSV, JSON, HTML, and PDF."""

    @staticmethod
    def export_csv(session: ScanSession, output_path: str | Path) -> Path:
        path = Path(output_path)
        hosts = _sorted_hosts(session)

        fieldnames = [
            "ip_address",
            "mac_address",
            "vendor",
            "hostname",
            "discovery_method",
            "status",
            "latency_ms",
            "primary_os",
            "os_accuracy",
            "open_ports",
            "cve_count",
            "critical_high_cves",
            "last_seen",
            "finding_count",
            "findings_summary",
            "tech_fingerprints",
        ]

        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for host in hosts:
                os_info = host.primary_os
                ports_summary = "; ".join(f"{p.port}/{p.protocol} ({p.banner})" for p in host.ports)
                crit_high = "; ".join(
                    f"{c.cve_id} [{c.severity}:{c.cvss_score}]"
                    for c in host.cves
                    if c.severity in ("CRITICAL", "HIGH")
                )
                findings_summary = "; ".join(
                    f"[{f.source_tool}] {f.finding_id} ({f.severity}): {f.title}" for f in host.findings
                )
                tech_summary = "; ".join(f"{t.plugin_name} {t.version}".strip() for t in host.tech_fingerprints)
                writer.writerow(
                    {
                        "ip_address": host.ip_address,
                        "mac_address": host.mac_address,
                        "vendor": host.vendor,
                        "hostname": host.hostname,
                        "discovery_method": host.discovery_method,
                        "status": host.status,
                        "latency_ms": host.latency_ms if host.latency_ms is not None else "",
                        "primary_os": os_info.name if os_info else "",
                        "os_accuracy": os_info.accuracy if os_info else "",
                        "open_ports": ports_summary,
                        "cve_count": len(host.cves),
                        "critical_high_cves": crit_high,
                        "last_seen": host.last_seen,
                        "finding_count": len(host.findings),
                        "findings_summary": findings_summary,
                        "tech_fingerprints": tech_summary,
                    }
                )
        _restore_sudo_owner(path)
        return path

    @staticmethod
    def export_json(
        session: ScanSession,
        output_path: str | Path,
        triage_map: Optional[Dict[str, dict]] = None,
    ) -> Path:
        path = Path(output_path)
        metrics = compute_accurate_metrics(session, triage_map=triage_map)
        payload = {
            "report_generated_at": utc_now_iso(),
            "tool": "NetScope Audit (Defensive Network Discovery & Vulnerability Management)",
            "metrics": {k: v for k, v in metrics.items() if k != "findings"},
            "unique_findings": [f.to_dict() for f in metrics["findings"]],
            "session": session.to_dict(),
        }
        with path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        _restore_sudo_owner(path)
        return path

    @staticmethod
    def render_html(
        session: ScanSession,
        triage_map: Optional[Dict[str, dict]] = None,
        scope: str = "Full Technical",  # "Executive Summary" | "Full Technical"
        target_host_ip: Optional[str] = None,
        include_info: bool = True,
        include_false_positives: bool = False,
        include_evidence: bool = True,
    ) -> str:
        """Build a clean, self-contained HTML report string with inline SVG charts."""
        if target_host_ip and target_host_ip in session.hosts:
            scoped_session = ScanSession(
                session_id=session.session_id,
                timestamp=session.timestamp,
                mode=session.mode,
                interface=session.interface,
                target=target_host_ip,
                duration_sec=session.duration_sec,
                hosts={target_host_ip: session.hosts[target_host_ip]},
            )
        else:
            scoped_session = session

        metrics = compute_accurate_metrics(scoped_session, triage_map=triage_map)
        hosts = _sorted_hosts(scoped_session)
        all_findings = metrics["findings"]
        esc = html.escape
        generated_at = utc_now_iso()

        sev_counts = metrics["severity_counts"]
        sev_svg = _svg_bar_chart(
            [
                ("Critical", sev_counts.get("Critical", 0), "#dc2626"),
                ("High", sev_counts.get("High", 0), "#ea580c"),
                ("Medium", sev_counts.get("Medium", 0), "#ca8a04"),
                ("Low", sev_counts.get("Low", 0), "#2563eb"),
                ("Info", sev_counts.get("Info", 0), "#64748b"),
            ],
            title="Active Unique Findings by Severity",
        )
        triage_svg = _svg_bar_chart(
            [
                ("Confirmed", metrics["confirmed"], "#10b981"),
                ("Informational", metrics["informational"], "#64748b"),
                ("False Positive", metrics["false_positives"], "#a855f7"),
                ("Resolved", metrics["resolved"], "#38bdf8"),
                ("CVE Matches", metrics["cve_matches"], "#f59e0b"),
            ],
            title="Triage & Classification Breakdown",
        )

        host_risk_rows = []
        for host in hosts:
            hr = metrics["host_risks"].get(host.ip_address, {"risk_score": 0, "security_score": 100, "grade": "A", "active_findings": 0})
            os_info = host.primary_os
            os_str = f"{os_info.name} ({os_info.accuracy}%)" if os_info else "Not fingerprinted"
            host_risk_rows.append(
                f"""
                <tr>
                  <td><code>{esc(host.ip_address)}</code></td>
                  <td>{esc(host.hostname or host.vendor or '—')}</td>
                  <td>{esc(host.mac_address or '—')}</td>
                  <td>{esc(os_str)}</td>
                  <td>{len(host.ports)}</td>
                  <td><strong>{hr['risk_score']}/100</strong></td>
                  <td><span class="badge grade-{hr['grade'].lower()}">{hr['grade']} ({hr['security_score']})</span></td>
                  <td>{hr['active_findings']}</td>
                </tr>
                """
            )

        finding_cards: List[str] = []
        fp_appendix_rows: List[str] = []
        if scope != "Executive Summary":
            for uf in all_findings:
                if uf.triage_status in ("False Positive", "Accepted Risk"):
                    if include_false_positives:
                        fp_appendix_rows.append(
                            f"<tr><td><code>{esc(uf.host_ip)}</code></td><td>{esc(uf.source)}</td>"
                            f"<td>{esc(uf.rule_id)}</td><td>{esc(uf.title)}</td>"
                            f"<td>{esc(uf.triage_status)}</td><td>{esc(uf.analyst_note or '—')}</td></tr>"
                        )
                    continue
                if uf.severity == "Info" and not include_info:
                    continue

                sev_cls = f"sev-{uf.severity.lower()}"
                refs_html = " ".join(
                    f'<a href="{esc(u)}" target="_blank" rel="noopener">{esc(u)}</a>'
                    for u in uf.references[:4]
                ) or "—"
                ev_html = ""
                if include_evidence and uf.instances:
                    sample_snips = []
                    for inst in uf.instances[:3]:
                        sample_snips.append(
                            f"<div class='ev-block'><strong>{esc(inst.endpoint)}</strong>"
                            f"<pre>{esc((inst.evidence or inst.raw_snippet)[:600])}</pre></div>"
                        )
                    if len(uf.instances) > 3:
                        sample_snips.append(f"<p class='meta'>… and {len(uf.instances) - 3} more affected instance(s).</p>")
                    ev_html = f"<div class='q'><b>Evidence Samples:</b>{''.join(sample_snips)}</div>"

                cve_note = (
                    f"<code>{esc(', '.join(uf.cve_ids))}</code>"
                    if uf.cve_ids
                    else "<span class='meta'>None (non-CVE findings can still represent real weaknesses)</span>"
                )
                finding_cards.append(
                    f"""
                    <div class="finding-card">
                      <div class="f-hdr">
                        <strong>{esc(uf.rule_id)} — {esc(uf.title)}</strong>
                        <span>
                          <span class="badge {sev_cls}">{esc(uf.severity)}</span>
                          <span class="badge conf-badge">{esc(uf.confidence)}</span>
                          <span class="badge triage-badge">{esc(uf.triage_status)}</span>
                        </span>
                      </div>
                      <p class="q"><b>1. What did we discover?</b> {esc(uf.what_discovered)} &nbsp;|&nbsp; Source: <b>{esc(uf.source)}</b> &nbsp;|&nbsp; CVEs: {cve_note}</p>
                      <p class="q"><b>2. Where did we discover it?</b> {esc(uf.where_discovered)}</p>
                      <p class="q"><b>3. Why is it a concern?</b> {esc(uf.why_concern)}</p>
                      <p class="q"><b>4. How confident are we?</b> {esc(uf.confidence)} — {esc(uf.match_basis)} ({uf.occurrence_count} hit(s))</p>
                      <p class="q"><b>5. How to fix &amp; verify?</b> {esc(uf.remediation)} <em>Verification:</em> {esc(uf.verification_steps)}<br><b>References:</b> {refs_html}</p>
                      {ev_html}
                    </div>
                    """
                )

        fp_section = ""
        if include_false_positives and fp_appendix_rows:
            fp_section = f"""
            <h2>Appendix: False Positives &amp; Accepted Risk</h2>
            <table>
              <thead><tr><th>Host</th><th>Source</th><th>ID</th><th>Title</th><th>Status</th><th>Analyst Note</th></tr></thead>
              <tbody>{''.join(fp_appendix_rows)}</tbody>
            </table>
            """

        empty_findings_html = '<p class="meta">No findings match the selected report filters.</p>'
        findings_section = (
            f"<h2>Detailed Findings ({len(finding_cards)} shown)</h2>"
            + ("".join(finding_cards) if finding_cards else empty_findings_html)
            if scope != "Executive Summary"
            else "<p class='meta'>Executive Summary scope selected — re-export as Full Technical for detailed 5-question finding cards and raw evidence.</p>"
        )

        tech_rows = []
        for host in hosts:
            if host.tech_fingerprints:
                items = ", ".join(
                    f"{esc(t.plugin_name)}" + (f" ({esc(t.version)})" if t.version else "")
                    for t in host.tech_fingerprints
                )
                tech_rows.append(f"<tr><td><code>{esc(host.ip_address)}</code></td><td>{items}</td></tr>")
        tech_section = (
            f"""<h2>Detected Technologies (WhatWeb)</h2>
            <table><thead><tr><th>Host</th><th>Fingerprinted Technologies</th></tr></thead>
            <tbody>{''.join(tech_rows)}</tbody></table>"""
            if tech_rows
            else ""
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>NetScope Audit Report — {esc(scoped_session.target or scoped_session.interface)}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a; color: #e2e8f0; margin: 0; padding: 28px; line-height: 1.5;
    }}
    h1, h2, h3, h4 {{ margin-top: 0; color: #f8fafc; }}
    .header {{ border-bottom: 1px solid #334155; padding-bottom: 14px; margin-bottom: 22px; }}
    .meta {{ color: #94a3b8; font-size: 0.88rem; }}
    .note {{ background: #1e293b; border-left: 3px solid #38bdf8; padding: 10px 14px; border-radius: 6px; font-size: 0.86rem; color: #cbd5e1; margin-bottom: 20px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 22px; }}
    .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
    .kpi .val {{ font-size: 1.55rem; font-weight: 700; color: #38bdf8; }}
    .kpi .lbl {{ color: #94a3b8; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .charts {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 24px; }}
    table {{ width: 100%; border-collapse: collapse; margin: 10px 0 22px; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; font-size: 0.86rem; vertical-align: top; }}
    th {{ background: #0b1220; color: #cbd5e1; }}
    code {{ background: #0b1220; padding: 1px 5px; border-radius: 4px; color: #7dd3fc; font-size: 0.82rem; }}
    a {{ color: #38bdf8; word-break: break-all; }}
    .finding-card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; margin-bottom: 14px; }}
    .f-hdr {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; border-bottom: 1px solid #334155; padding-bottom: 8px; margin-bottom: 10px; }}
    .q {{ margin: 6px 0; font-size: 0.88rem; }}
    .ev-block {{ background: #0b1220; border: 1px solid #334155; border-radius: 6px; padding: 8px; margin-top: 6px; }}
    pre {{ white-space: pre-wrap; word-break: break-word; font-size: 0.78rem; color: #cbd5e1; margin: 4px 0 0; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; margin-left: 4px; }}
    .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
    .sev-high {{ background: #7c2d12; color: #fed7aa; }}
    .sev-medium {{ background: #78350f; color: #fde68a; }}
    .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
    .sev-info, .sev-informational {{ background: #334155; color: #cbd5e1; }}
    .conf-badge {{ background: #0f2942; color: #7dd3fc; }}
    .triage-badge {{ background: #1f2937; color: #e2e8f0; }}
    .grade-a, .grade-b {{ background: #064e3b; color: #6ee7b7; }}
    .grade-c {{ background: #78350f; color: #fde68a; }}
    .grade-d, .grade-f {{ background: #7f1d1d; color: #fecaca; }}
  </style>
</head>
<body>
  <div class="header">
    <h1>NetScope Audit — {esc(scope)} Report</h1>
    <div class="meta">
      Generated: {esc(generated_at)} &nbsp;|&nbsp;
      Mode: {esc(scoped_session.mode)} &nbsp;|&nbsp;
      Target: {esc(scoped_session.target or scoped_session.interface or 'N/A')}
    </div>
  </div>

  <div class="note">
    <strong>Methodology Note:</strong> Raw scanner <em>alert instances</em> are deduplicated into <em>unique findings</em>.
    Severity and confidence are tracked separately. Banner/CPE CVE matches are unverified until patch backporting is confirmed,
    and findings without a CVE ID can still represent meaningful security weaknesses.
  </div>

  <div class="kpis">
    <div class="kpi"><div class="val">{metrics['network_health_score']} ({metrics['network_grade']})</div><div class="lbl">Network Health</div></div>
    <div class="kpi"><div class="val">{metrics['unique_findings']}</div><div class="lbl">Unique Findings</div></div>
    <div class="kpi"><div class="val">{metrics['alert_instances']}</div><div class="lbl">Alert Instances</div></div>
    <div class="kpi"><div class="val">{metrics['confirmed']}</div><div class="lbl">Confirmed</div></div>
    <div class="kpi"><div class="val">{metrics['informational']}</div><div class="lbl">Informational</div></div>
    <div class="kpi"><div class="val">{metrics['false_positives']}</div><div class="lbl">False Positives</div></div>
    <div class="kpi"><div class="val">{metrics['cve_matches']}</div><div class="lbl">CVE Matches</div></div>
  </div>

  <div class="charts">{sev_svg}{triage_svg}</div>

  <h2>Host Security Ranking</h2>
  <table>
    <thead>
      <tr><th>IP Address</th><th>Name / Vendor</th><th>MAC</th><th>OS</th><th>Ports</th><th>Risk Score</th><th>Grade</th><th>Active Unique</th></tr>
    </thead>
    <tbody>{''.join(host_risk_rows) or '<tr><td colspan="8">No hosts recorded.</td></tr>'}</tbody>
  </table>

  {findings_section}
  {tech_section}
  {fp_section}
</body>
</html>
"""

    @staticmethod
    def export_html(
        session: ScanSession,
        output_path: str | Path,
        triage_map: Optional[Dict[str, dict]] = None,
        scope: str = "Full Technical",
        target_host_ip: Optional[str] = None,
        include_info: bool = True,
        include_false_positives: bool = False,
        include_evidence: bool = True,
    ) -> Path:
        path = Path(output_path)
        html_doc = ReportExporter.render_html(
            session=session,
            triage_map=triage_map,
            scope=scope,
            target_host_ip=target_host_ip,
            include_info=include_info,
            include_false_positives=include_false_positives,
            include_evidence=include_evidence,
        )
        path.write_text(html_doc, encoding="utf-8")
        _restore_sudo_owner(path)
        return path

    @staticmethod
    def export_pdf(
        session: ScanSession,
        output_path: str | Path,
        triage_map: Optional[Dict[str, dict]] = None,
        scope: str = "Full Technical",
        target_host_ip: Optional[str] = None,
        include_info: bool = True,
        include_false_positives: bool = False,
        include_evidence: bool = True,
    ) -> Path:
        """Export a formatted PDF report using built-in PyQt6 QTextDocument + QPdfWriter (zero heavy deps)."""
        from PyQt6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

        path = Path(output_path)
        html_doc = ReportExporter.render_html(
            session=session,
            triage_map=triage_map,
            scope=scope,
            target_host_ip=target_host_ip,
            include_info=include_info,
            include_false_positives=include_false_positives,
            include_evidence=include_evidence,
        )
        # Swap dark bg to crisp print-friendly styling for PDF readability
        printable = html_doc.replace("background: #0f172a; color: #e2e8f0;", "background: #ffffff; color: #0f172a;")
        printable = printable.replace("background: #1e293b;", "background: #f8fafc;")
        printable = printable.replace("color: #f8fafc;", "color: #0f172a;")
        printable = printable.replace("background: #0b1220;", "background: #f1f5f9;")
        printable = printable.replace("color: #cbd5e1;", "color: #334155;")

        writer = QPdfWriter(str(path))
        writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        writer.setPageOrientation(QPageLayout.Orientation.Portrait)
        writer.setResolution(120)

        doc = QTextDocument()
        doc.setHtml(printable)
        doc.print(writer)
        _restore_sudo_owner(path)
        return path

from __future__ import annotations

import html
from typing import Any, Dict, List

from app.models import DeviceRecord, TopologyEdge, TraceResult


def export_drawio_xml(devices: List[DeviceRecord], edges: List[TopologyEdge]) -> str:
    """Export current topology into Draw.io / diagrams.net native XML format."""
    cells: List[str] = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
    ]
    role_style = {
        "firewall": "rounded=1;fillColor=#7f1d1d;strokeColor=#f87171;fontColor=#ffffff;",
        "router": "ellipse;fillColor=#0c4a6e;strokeColor=#38bdf8;fontColor=#ffffff;",
        "switch": "rounded=0;fillColor=#065f46;strokeColor=#34d399;fontColor=#ffffff;",
        "load_balancer": "rounded=1;fillColor=#78350f;strokeColor=#fbbf24;fontColor=#ffffff;",
        "sdwan": "ellipse;shape=cloud;fillColor=#4c1d95;strokeColor=#c4b5fd;fontColor=#ffffff;",
        "cloud": "ellipse;shape=cloud;fillColor=#1e293b;strokeColor=#94a3b8;fontColor=#ffffff;",
    }
    id_map: Dict[str, str] = {}
    for idx, d in enumerate(devices):
        cid = f"node_{idx + 2}"
        id_map[d.id] = cid
        x = int(d.x if d.x is not None else 150 + (idx % 4) * 240)
        y = int(d.y if d.y is not None else 150 + (idx // 4) * 160)
        label = html.escape(f"{d.hostname}\n{d.vendor.value} ({d.mgmt_ip})")
        style = role_style.get(d.role.value, "rounded=1;fillColor=#1e293b;strokeColor=#38bdf8;fontColor=#ffffff;")
        cells.append(
            f'<mxCell id="{cid}" value="{label}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="150" height="72" as="geometry"/></mxCell>'
        )

    e_idx = 200
    for e in edges:
        if e.source not in id_map or e.target not in id_map:
            continue
        eid = f"edge_{e_idx}"
        e_idx += 1
        lbl = html.escape(e.label or e.subnet or e.edge_type)
        dashed = "dashed=1;" if e.edge_type in ("vpn", "sdwan") else ""
        cells.append(
            f'<mxCell id="{eid}" value="{lbl}" style="endArrow=none;{dashed}strokeColor=#64748b;fontColor=#cbd5e1;" '
            f'edge="1" parent="1" source="{id_map[e.source]}" target="{id_map[e.target]}">'
            f'<mxGeometry relative="1" as="geometry"/></mxCell>'
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mxfile host="NetFlow Atlas"><diagram name="Topology">'
        '<mxGraphModel dx="1420" dy="900" grid="1" gridSize="10" page="1">'
        f'<root>{"".join(cells)}</root>'
        '</mxGraphModel></diagram></mxfile>'
    )


def export_html_rca_report(trace: TraceResult, health_summary: Dict[str, Any]) -> str:
    """Generate a clean standalone HTML RCA / CAB ticket report (printable straight to PDF)."""
    req = trace.request
    color = "#10b981" if trace.verdict == "ALLOWED" else ("#f59e0b" if "WARNING" in trace.verdict else "#ef4444")
    brk_html = ""
    brk = trace.break_point or trace.return_break_point
    if brk:
        brk_html = f"""
        <section class="card break">
          <h2>Root-Cause Break Point</h2>
          <p><strong>Device:</strong> {html.escape(brk.hostname)} ({html.escape(brk.vendor)}) &nbsp;|&nbsp;
             <strong>Stage:</strong> {html.escape(brk.stage)} &nbsp;|&nbsp;
             <strong>Rule:</strong> <code>{html.escape(brk.matched_rule or 'none')}</code></p>
          <p>{html.escape(brk.reason)}</p>
          <h3>Recommended Remediation: {html.escape(brk.remediation_title)}</h3>
          <pre>{html.escape(brk.remediation_cli)}</pre>
        </section>
        """
    hop_rows = "".join(
        f"<tr><td>{h.hop_index}</td><td><strong>{html.escape(h.hostname)}</strong></td><td>{html.escape(h.vendor)}</td>"
        f"<td>{html.escape(h.ingress_interface or 'local')} → {html.escape(h.egress_interface or 'drop')}</td>"
        f"<td>{html.escape(h.status.upper())}</td>"
        f"<td>{html.escape('; '.join(c.stage + ': ' + c.summary for c in h.checks))}</td></tr>"
        for h in trace.hops
    )
    warns = "".join(f"<li>{html.escape(w)}</li>" for w in (trace.warnings + trace.mtu_warnings))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>NetFlow Atlas — RCA Report</title>
<style>
  body {{ font-family: Segoe UI, system-ui, sans-serif; margin: 28px; color: #0f172a; background: #f8fafc; }}
  .banner {{ border-left: 6px solid {color}; background: #fff; padding: 16px 20px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,.06); }}
  .card {{ background: #fff; padding: 16px 20px; border-radius: 8px; margin-top: 16px; box-shadow: 0 2px 8px rgba(0,0,0,.05); }}
  .break {{ border: 1px solid #fecaca; background: #fef2f2; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 8px; text-align: left; vertical-align: top; }}
  pre {{ background: #0f172a; color: #7dd3fc; padding: 12px; border-radius: 6px; overflow-x: auto; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; background: {color}; color: #fff; font-weight: 700; font-size: 12px; }}
</style></head><body>
  <div class="banner">
    <span class="badge">{html.escape(trace.verdict)}</span>
    <h1 style="margin:8px 0 4px 0">NetFlow Atlas — Traffic Flow &amp; RCA Report</h1>
    <p style="margin:0;color:#475569">{html.escape(req.src_ip)} → {html.escape(req.dst_ip)} ({html.escape(req.protocol.upper())}/{req.dst_port})
    {f' • FQDN: {html.escape(req.fqdn)}' if req.fqdn else ''} • Path Min MTU: <strong>{trace.min_mtu} bytes</strong></p>
    <p style="margin:8px 0 0 0">{html.escape(trace.summary)}</p>
  </div>
  {brk_html}
  {f'<section class="card"><h2>Warnings &amp; MTU/MSS Notes</h2><ul>{warns}</ul></section>' if warns else ''}
  <section class="card">
    <h2>Forward Hop-by-Hop Analysis ({len(trace.hops)} hops)</h2>
    <table><thead><tr><th>#</th><th>Device</th><th>Vendor</th><th>Interfaces</th><th>Status</th><th>Checks</th></tr></thead><tbody>{hop_rows}</tbody></table>
  </section>
  <section class="card">
    <h2>Network Health Snapshot</h2>
    <p>Nodes Online: <strong>{health_summary.get('nodes_online')}/{health_summary.get('total_nodes')}</strong> &nbsp;|&nbsp;
       Critical Alerts: <strong>{health_summary.get('critical_alerts')}</strong> &nbsp;|&nbsp;
       Total Alerts: <strong>{health_summary.get('total_alerts')}</strong></p>
  </section>
  <p style="font-size:11px;color:#64748b;margin-top:20px">Generated by NetFlow Atlas • Print this page (Ctrl+P) to save as PDF for CAB/change tickets.</p>
</body></html>"""

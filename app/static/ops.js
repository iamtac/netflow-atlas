/* NetFlow Atlas — Operations, Audit, What-If, Export & RBAC Suite */

let currentOpsTab = "snapshots";

document.getElementById("btnOpenOps").onclick = () => {
  document.getElementById("opsModal").classList.remove("hidden");
  renderOpsTab();
};

document.querySelectorAll("#opsTabs .tab").forEach((t) => {
  t.onclick = () => {
    document.querySelectorAll("#opsTabs .tab").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    currentOpsTab = t.dataset.otab;
    renderOpsTab();
  };
});

async function renderOpsTab() {
  const body = document.getElementById("opsBody");
  body.innerHTML = `<p class="muted">Loading…</p>`;
  try {
    if (currentOpsTab === "snapshots") await renderSnapshotsTab(body);
    else if (currentOpsTab === "whatif") renderWhatIfTab(body);
    else if (currentOpsTab === "bulkaudit") renderBulkAuditTab(body);
    else if (currentOpsTab === "fwaudit") await renderFwAuditTab(body);
    else if (currentOpsTab === "trdiff") renderTracerouteTab(body);
    else if (currentOpsTab === "l2ha") await renderL2HaTab(body);
    else if (currentOpsTab === "polling") await renderPollingTab(body);
    else if (currentOpsTab === "exports") await renderExportsTab(body);
  } catch (err) {
    body.innerHTML = `<div class="warn-banner">Error: ${esc(err.message)}</div>`;
  }
}

// 1. Snapshots & Drift Diff
async function renderSnapshotsTab(body) {
  const snaps = await api("/api/snapshots");
  const opts = snaps.map((s) => `<option value="${s.id}">#${s.id} ${esc(s.label)} (${s.device_count} dev • ${esc(s.created_at.slice(0, 16))})</option>`).join("");
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>Create Snapshot</h4>
        <div class="form-inline-row">
          <input id="snapLabel" placeholder="Pre-change baseline…" />
          <button id="btnSaveSnap" class="btn btn-primary small">Save Snapshot</button>
        </div>
        <h4 class="mt8" style="margin-top:14px">Compare Drift</h4>
        <label><span>Baseline Snapshot</span><select id="snapOld">${opts || '<option value="">No snapshots yet</option>'}</select></label>
        <label class="mt8"><span>Compare Against</span><select id="snapNew"><option value="">Current Live State</option>${opts}</select></label>
        <button id="btnDiffSnap" class="btn btn-accent small mt8">Run Drift Diff</button>
      </div>
      <div class="ops-card">
        <h4>Drift Findings</h4>
        <div id="snapDiffOut" class="muted small">Save a baseline snapshot, then make changes (e.g. simulate a node down or import new config) and run Drift Diff to detect route, policy, neighbor, VIP, and MAC port-move changes.</div>
      </div>
    </div>
  `;
  document.getElementById("btnSaveSnap").onclick = async () => {
    const lbl = document.getElementById("snapLabel").value.trim() || "Manual Snapshot";
    await api("/api/snapshots", { method: "POST", body: JSON.stringify({ label: lbl }) });
    toast(`Snapshot '${lbl}' saved`, "success");
    renderSnapshotsTab(body);
  };
  document.getElementById("btnDiffSnap").onclick = async () => {
    const oid = document.getElementById("snapOld").value;
    if (!oid) return toast("Create a snapshot first.", "error");
    const nid = document.getElementById("snapNew").value;
    const url = `/api/snapshots/diff?old_id=${oid}${nid ? `&new_id=${nid}` : ""}`;
    const d = await api(url);
    const out = document.getElementById("snapDiffOut");
    if (!d.changes.length) {
      out.innerHTML = `<strong>✅ Zero drift</strong> between ${esc(d.old_label)} and ${esc(d.new_label)}.`;
      return;
    }
    out.innerHTML = `<strong>${d.total_changes} change(s)</strong> (${d.critical} crit, ${d.warnings} warn)<div class="mt8">${d.changes.map((c) => `
      <div class="alert-item ${esc(c.severity)}" style="padding:6px 9px;cursor:default">
        <strong>${esc(c.category)}</strong> — ${esc(c.device)}<br/><span>${esc(c.detail)}</span>
      </div>`).join("")}</div>`;
  };
}

// 2. Pre-Change What-If Simulator
function renderWhatIfTab(body) {
  const devOpts = state.topology.devices.map((d) => `<option value="${esc(d.id)}">${esc(d.hostname)} (${esc(vendorLabel(d.vendor))})</option>`).join("");
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>Simulated Change (In-Memory Only — Safe!)</h4>
        <label><span>Flow to Test (Src → Dst : Port)</span>
          <div class="field-row three">
            <input id="wiSrc" value="10.30.10.25" />
            <input id="wiDst" value="10.60.20.15" />
            <input id="wiPort" type="number" value="5432" />
          </div>
        </label>
        <label class="mt8"><span>Inject Permit Policy on Device</span>
          <div class="field-row">
            <select id="wiPolDev"><option value="">(None)</option>${devOpts}</select>
            <input id="wiPolDst" placeholder="dst CIDR e.g. 10.60.20.0/24" />
          </div>
        </label>
        <label class="mt8"><span>Inject Static Route on Device</span>
          <div class="field-row three">
            <select id="wiRtDev"><option value="">(None)</option>${devOpts}</select>
            <input id="wiRtPfx" placeholder="10.99.99.0/24" />
            <input id="wiRtNh" placeholder="next-hop IP" />
          </div>
        </label>
        <label class="mt8"><span>Simulate Node Down</span><select id="wiDownDev"><option value="">(None)</option>${devOpts}</select></label>
        <button id="btnRunWhatIf" class="btn btn-accent small mt8">Run What-If Trace</button>
      </div>
      <div class="ops-card">
        <h4>What-If Result</h4>
        <div id="wiResult" class="muted small">Test adding a firewall rule, static route, or taking a node down without modifying live DB state.</div>
      </div>
    </div>
  `;
  document.getElementById("btnRunWhatIf").onclick = async () => {
    const overrides = { down_devices: [], add_routes: [], add_policies: [] };
    if (document.getElementById("wiDownDev").value) overrides.down_devices.push(document.getElementById("wiDownDev").value);
    if (document.getElementById("wiRtDev").value && document.getElementById("wiRtPfx").value) {
      overrides.add_routes.push({
        device_id: document.getElementById("wiRtDev").value,
        prefix: document.getElementById("wiRtPfx").value.trim(),
        next_hop: document.getElementById("wiRtNh").value.trim() || null,
      });
    }
    if (document.getElementById("wiPolDev").value) {
      overrides.add_policies.push({
        device_id: document.getElementById("wiPolDev").value,
        dst_cidr: document.getElementById("wiPolDst").value.trim() || "0.0.0.0/0",
        dst_port: document.getElementById("wiPort").value,
        action: "allow",
      });
    }
    const res = await api("/api/trace/what-if", {
      method: "POST",
      body: JSON.stringify({
        trace: {
          src_ip: document.getElementById("wiSrc").value.trim(),
          dst_ip: document.getElementById("wiDst").value.trim(),
          protocol: "tcp",
          dst_port: parseInt(document.getElementById("wiPort").value || "443", 10),
        },
        overrides,
      }),
    });
    const out = document.getElementById("wiResult");
    const cls = res.allowed ? "allow" : "drop";
    out.innerHTML = `<div class="verdict-card ${cls}"><div class="verdict-title">${esc(res.verdict)}</div><div>${esc(res.summary)}</div></div>
      <div class="small muted">Hops: ${res.hops.map((h) => esc(h.hostname)).join(" → ")}</div>`;
  };
}

// 3. Bulk Flow Audit Matrix (CSV -> Pass/Fail Report)
function renderBulkAuditTab(body) {
  body.innerHTML = `
    <div class="ops-card">
      <h4>Bulk Flow Audit Matrix (CSV → Pass / Drop / No-Route Report)</h4>
      <textarea id="bulkAuditCsv" rows="5">label,src_ip,dst_ip,protocol,dst_port
ERP-HTTPS,10.30.10.25,10.10.50.100,tcp,443
DB-Direct,10.30.10.25,10.60.20.15,tcp,5432
Missing-Net,10.30.10.25,10.99.99.50,tcp,22
Legacy-VIP,10.30.10.25,10.10.50.200,tcp,8080
WAF-Block,198.51.100.250,198.51.100.50,tcp,443</textarea>
      <div class="form-inline-row mt8">
        <input type="file" id="bulkAuditFile" accept=".csv,.txt" style="max-width:240px" />
        <div>
          <button id="btnRunBulkAudit" class="btn btn-accent small">Run Bulk Audit</button>
          <button id="btnDownloadBulkCsv" class="btn btn-secondary small hidden">⬇ Download CSV Report</button>
        </div>
      </div>
      <div id="bulkAuditOut" class="mt8"></div>
    </div>
  `;
  let lastCsvReport = "";
  document.getElementById("bulkAuditFile").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (f) document.getElementById("bulkAuditCsv").value = await f.text();
  });
  document.getElementById("btnRunBulkAudit").onclick = async () => {
    const fd = new FormData();
    fd.append("csv_text", document.getElementById("bulkAuditCsv").value);
    const resp = await fetch("/api/audit/bulk-trace", { method: "POST", body: fd });
    const data = await resp.json();
    lastCsvReport = data.csv_report || "";
    document.getElementById("btnDownloadBulkCsv").classList.toggle("hidden", !lastCsvReport);
    document.getElementById("bulkAuditOut").innerHTML = `
      <div class="small" style="margin-bottom:6px"><strong>${data.total} flows</strong> • ✅ ${data.allowed} allowed • 🛑 ${data.blocked} blocked</div>
      ${table(["Label", "Flow", "Verdict", "Break", "MTU"],
        data.rows.map((r) => [r.label, `${r.src_ip}→${r.dst_ip}:${r.dst_port}`, `<span class="mini-pill ${r.allowed ? "up" : "down"}">${esc(r.verdict)}</span>`, r.break_device ? `${r.break_device} (${r.break_stage})` : "—", r.min_mtu || "—"]), true)}
    `;
  };
  document.getElementById("btnDownloadBulkCsv").onclick = () => {
    const blob = new Blob([lastCsvReport], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "netflow_bulk_audit_report.csv";
    a.click();
    URL.revokeObjectURL(url);
  };
}

// 4. Firewall Rule Auditor
async function renderFwAuditTab(body) {
  const data = await api("/api/audit/firewall-rules");
  body.innerHTML = `
    <div class="kpi-row">
      <div class="kpi-card ${data.shadowed ? "warn" : "ok"}"><div class="kpi-label">Shadowed Rules</div><div class="kpi-val">${data.shadowed}</div></div>
      <div class="kpi-card ${data.risky ? "crit" : "ok"}"><div class="kpi-label">Risky ANY/ANY</div><div class="kpi-val">${data.risky}</div></div>
      <div class="kpi-card info"><div class="kpi-label">0-Hit Stale</div><div class="kpi-val">${data.unused}</div></div>
    </div>
    ${data.findings.length
      ? data.findings.map((f) => `<div class="alert-item ${esc(f.severity)}" style="cursor:default"><div class="alert-title"><span>${esc(f.hostname)} • ${esc(f.rule_name)}</span><span class="mini-pill ${f.severity === "critical" ? "down" : "info"}">${esc(f.type)}</span></div><div class="small muted">${esc(f.detail)}</div></div>`).join("")
      : `<div class="empty-state">No shadowed, risky ANY/ANY, or 0-hit rules detected.</div>`}
  `;
}

// 5. Real Traceroute / MTR Comparator
function renderTracerouteTab(body) {
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>Paste Real Traceroute / MTR Output</h4>
        <div class="field-row three" style="margin-bottom:8px">
          <input id="trSrc" value="10.30.10.25" placeholder="src IP" />
          <input id="trDst" value="10.50.10.10" placeholder="dst IP" />
          <input id="trPort" type="number" value="443" placeholder="port" />
        </div>
        <textarea id="trRaw" rows="7">1  10.30.10.1  1.2 ms
2  198.51.100.2  8.5 ms
3  10.255.0.2  9.1 ms
4  10.255.4.2  10.4 ms
5  10.255.6.2  11.0 ms</textarea>
        <button id="btnCompareTr" class="btn btn-accent small mt8">Compare vs Simulated Path</button>
      </div>
      <div class="ops-card">
        <h4>Side-by-Side Comparison</h4>
        <div id="trCompareOut" class="muted small">Paste traceroute output to spot where live routing diverges from modeled topology.</div>
      </div>
    </div>
  `;
  document.getElementById("btnCompareTr").onclick = async () => {
    const res = await api("/api/trace/compare", {
      method: "POST",
      body: JSON.stringify({
        raw_traceroute: document.getElementById("trRaw").value,
        trace: {
          src_ip: document.getElementById("trSrc").value.trim(),
          dst_ip: document.getElementById("trDst").value.trim(),
          protocol: "tcp",
          dst_port: parseInt(document.getElementById("trPort").value || "443", 10),
        },
      }),
    });
    document.getElementById("trCompareOut").innerHTML = `
      <div style="margin-bottom:6px"><strong>${esc(res.summary)}</strong> (Sim verdict: ${esc(res.sim_verdict)})</div>
      ${table(["Hop", "Real IP", "Real Node", "Simulated Node", "Match"],
        res.comparison.map((c) => [c.hop, c.real_ip, c.real_hostname, c.sim_hostname, `<span class="mini-pill ${c.match ? "up" : "down"}">${c.match ? "MATCH" : "DIFF"}</span>`]), true)}
    `;
  };
}

// 6. L2 Trunk, STP & HA Pairs
async function renderL2HaTab(body) {
  const data = await api("/api/audit/l2");
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>HA / Redundancy Pairs (${data.ha_pairs.length})</h4>
        ${data.ha_pairs.length ? table(["Node", "Protocol", "Role", "Peer / VIP"],
          data.ha_pairs.map((h) => [h.hostname, h.protocol, `<span class="mini-pill up">${esc(h.role.toUpperCase())}</span>`, `${h.peer_hostname} (${h.vip || "—"})`]), true) : `<p class="muted">No HA pairs configured.</p>`}
        <h4 class="mt8" style="margin-top:14px">STP Root Bridge(s)</h4>
        <p class="small">${data.stp_roots.length ? data.stp_roots.map(esc).join(", ") : "None detected"}</p>
      </div>
      <div class="ops-card">
        <h4>Port-Channels / LAGs (${data.port_channels.length})</h4>
        ${data.port_channels.length ? table(["Switch", "LAG", "Members", "VLANs", "Status"],
          data.port_channels.map((p) => [p.hostname, p.name, (p.members || []).join(","), (p.vlans || []).join(","), `<span class="mini-pill up">${esc(p.status.toUpperCase())}</span>`]), true) : `<p class="muted">No Port-Channels detected.</p>`}
        <h4 class="mt8" style="margin-top:14px">Trunk VLAN Mismatch Alerts (${data.trunk_issues.length})</h4>
        ${data.trunk_issues.length ? data.trunk_issues.map((t) => `<div class="warn-banner">${esc(t.detail)}</div>`).join("") : `<p class="small" style="color:#6ee7b7">✅ Zero trunk allowed-VLAN mismatches found.</p>`}
      </div>
    </div>
  `;
}

// 7. Scheduled Polling & Webhook Alerts
async function renderPollingTab(body) {
  const cfg = await api("/api/polling/config");
  body.innerHTML = `
    <div class="ops-card" style="max-width:680px">
      <h4>Scheduled Live Polling &amp; Webhook Alerts (Slack / Teams / Custom)</h4>
      <div class="field-row">
        <label class="checkbox-label"><input id="pollEnabled" type="checkbox" ${cfg.enabled ? "checked" : ""} /><span>Enable scheduled polling</span></label>
        <label><span>Interval (minutes)</span><input id="pollInterval" type="number" min="1" value="${cfg.interval_minutes}" /></label>
      </div>
      <label class="mt8"><span>Webhook URL (optional Slack/Teams/JSON endpoint)</span><input id="pollWebhook" value="${esc(cfg.webhook_url || "")}" placeholder="https://hooks.slack.com/services/…" /></label>
      <div class="small muted mt8">Last Run: ${esc(cfg.last_run || "Never")} • Summary: ${esc(cfg.last_summary || "—")}</div>
      <div class="form-inline-row mt8">
        <button id="btnSavePoll" class="btn btn-primary small">Save Polling Config</button>
        <button id="btnRunPollNow" class="btn btn-accent small">⚡ Run Alert Check &amp; Send Webhook Now</button>
      </div>
    </div>
  `;
  document.getElementById("btnSavePoll").onclick = async () => {
    await api("/api/polling/config", {
      method: "POST",
      body: JSON.stringify({
        enabled: document.getElementById("pollEnabled").checked,
        interval_minutes: parseInt(document.getElementById("pollInterval").value || "15", 10),
        webhook_url: document.getElementById("pollWebhook").value.trim(),
      }),
    });
    toast("Polling configuration saved", "success");
    renderPollingTab(body);
  };
  document.getElementById("btnRunPollNow").onclick = async () => {
    const r = await api("/api/polling/run-now", { method: "POST" });
    toast(`Check complete: ${r.summary.total_alerts} alert(s), webhook: ${r.webhook_status}`, "success");
    renderPollingTab(body);
  };
}

// 8. Exports, Audit Log & RBAC Users
async function renderExportsTab(body) {
  const [logs, users] = await Promise.all([api("/api/audit-log"), api("/api/users")]);
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>Export Topology &amp; Reports</h4>
        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px">
          <button id="btnExpSvg" class="btn btn-secondary small">⬇ Export SVG</button>
          <button id="btnExpPng" class="btn btn-secondary small">⬇ Export PNG</button>
          <a class="btn btn-secondary small" href="/api/export/drawio" download="netflow_atlas_topology.drawio">⬇ Export Draw.io</a>
        </div>
        <h4>RBAC Users (${users.length})</h4>
        <div class="field-row three">
          <input id="rbacUser" placeholder="username" />
          <input id="rbacPass" type="password" placeholder="password" />
          <select id="rbacRole"><option value="admin">Admin</option><option value="readonly">Read-Only NOC</option></select>
        </div>
        <button id="btnAddUser" class="btn btn-primary small mt8">Add / Update User</button>
        <div class="mt8">${users.length ? table(["User", "Role"], users.map((u) => [u.username, u.role.toUpperCase()])) : `<p class="small muted">No RBAC users created yet (local open mode).</p>`}</div>
      </div>
      <div class="ops-card">
        <h4>Audit Log (Recent Actions)</h4>
        <div style="max-height:260px;overflow-y:auto">
          ${logs.length ? table(["Action", "Actor", "Detail"], logs.map((l) => [l.action, l.actor, l.detail])) : `<p class="small muted">No audited events yet.</p>`}
        </div>
      </div>
    </div>
  `;
  document.getElementById("btnExpSvg").onclick = () => {
    const svg = document.getElementById("topologySvg");
    const data = new XMLSerializer().serializeToString(svg);
    const blob = new Blob([data], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "netflow_atlas_topology.svg";
    a.click();
    URL.revokeObjectURL(url);
    toast("Exported SVG diagram", "success");
  };
  document.getElementById("btnExpPng").onclick = () => {
    const svg = document.getElementById("topologySvg");
    const rect = svg.getBoundingClientRect();
    const data = new XMLSerializer().serializeToString(svg);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1200, Math.round(rect.width * 2));
      canvas.height = Math.max(700, Math.round(rect.height * 2));
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#0b1120";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      const a = document.createElement("a");
      a.href = canvas.toDataURL("image/png");
      a.download = "netflow_atlas_topology.png";
      a.click();
      toast("Exported PNG diagram", "success");
    };
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(data);
  };
  document.getElementById("btnAddUser").onclick = async () => {
    await api("/api/users", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("rbacUser").value.trim(),
        password: document.getElementById("rbacPass").value,
        role: document.getElementById("rbacRole").value,
      }),
    });
    toast("RBAC user saved", "success");
    renderExportsTab(body);
  };
}

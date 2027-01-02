/* NetFlow Atlas — Live SSE Alert Hub, Syslog/Traps, NetFlow/HW, MAC OUI/Flaps, Compliance, Remediation, ITSM/NetBox/Cloud & PCAP */

// 1. Live SSE Push Notifications (started after authentication succeeds!)
let _liveSse = null;
function initLiveEventStream() {
  if (typeof EventSource === "undefined" || _liveSse) return;
  try {
    _liveSse = new EventSource("/api/events/stream");
    _liveSse.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        const title = msg.data?.event?.message || `Live ${msg.type} alert`;
        const sev = msg.data?.event?.severity || "info";
        toast(`📡 ${title}`, sev === "critical" ? "error" : "info");
        if (window.Notification && Notification.permission === "granted" && sev !== "info") {
          new Notification("NetFlow Atlas Alert", { body: title });
        }
        if (msg.type === "topology_updated") {
          if (typeof loadTopology === "function") await loadTopology();
          if (typeof state !== "undefined" && state.selectedDeviceId && typeof openInspector === "function") {
            const cur = (state.topology.devices || []).find((x) => x.id === state.selectedDeviceId);
            if (cur) renderInspectorBody(cur);
          }
          return;
        }
        if (typeof refreshHealthSummary === "function") await refreshHealthSummary();
        if (typeof renderTopology === "function") renderTopology();
      } catch {}
    };
  } catch {}
}
function stopLiveEventStream() {
  if (_liveSse) {
    _liveSse.close();
    _liveSse = null;
  }
}

// Extend Ops Suite renderer cleanly for all Next-Gen NOC tabs
const _origRenderOpsTab = renderOpsTab;
renderOpsTab = async function () {
  const body = document.getElementById("opsBody");
  if (currentOpsTab === "polling") return renderEnhancedPollingTab(body);
  if (currentOpsTab === "events") return renderSyslogEventsTab(body);
  if (currentOpsTab === "telemetry") return renderTelemetryHwTab(body);
  if (currentOpsTab === "macanomalies") return renderMacAnomaliesTab(body);
  if (currentOpsTab === "compliance") return renderComplianceTab(body);
  if (currentOpsTab === "remediate") return renderRemediationTab(body);
  if (currentOpsTab === "integrations") return renderIntegrationsTab(body);
  if (currentOpsTab === "pcap") return renderPcapTab(body);
  return _origRenderOpsTab();
};

// Re-bind tab click handlers so they invoke the extended renderOpsTab
document.querySelectorAll("#opsTabs .tab").forEach((t) => {
  t.onclick = () => {
    document.querySelectorAll("#opsTabs .tab").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    currentOpsTab = t.dataset.otab;
    renderOpsTab();
  };
});

// 2. Enhanced Auto-Monitor (Background Loop + Webhook + SMTP Email + Desktop Notification)
async function renderEnhancedPollingTab(body) {
  const cfg = await api("/api/polling/config");
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>Background Auto-Monitor Loop <span class="mini-pill ${cfg.monitor_running ? "up" : "down"}">${cfg.monitor_running ? "LOOP ACTIVE" : "STOPPED"}</span></h4>
        <div class="field-row">
          <label class="checkbox-label"><input id="pollEnabled" type="checkbox" ${cfg.enabled ? "checked" : ""} /><span>Enable auto-polling</span></label>
          <label><span>Interval (minutes)</span><input id="pollInterval" type="number" min="1" value="${cfg.interval_minutes}" /></label>
        </div>
        <label class="mt8"><span>Slack / Teams / Discord Webhook URL</span><input id="pollWebhook" value="${esc(cfg.webhook_url || "")}" placeholder="https://hooks.slack.com/services/…" /></label>
        <div class="form-inline-row mt8">
          <label class="checkbox-label"><input id="pollDesktop" type="checkbox" ${cfg.desktop_notify !== false ? "checked" : ""} /><span>Desktop pop-up alerts</span></label>
          <button id="btnReqDesktop" type="button" class="btn btn-secondary small">Enable Browser Notifs</button>
        </div>
        <div class="small muted mt8">Alerts fire <strong>only on state changes</strong> (UP → DOWN or recovery — no spam).<br/>Last Run: ${esc(cfg.last_run || "Never")} • ${esc(cfg.last_summary || "")}</div>
      </div>
      <div class="ops-card">
        <h4>SMTP Email Alerts (Optional)</h4>
        <div class="field-row">
          <label><span>SMTP Host</span><input id="smtpHost" value="${esc(cfg.smtp_host || "")}" placeholder="smtp.office365.com" /></label>
          <label><span>Port</span><input id="smtpPort" type="number" value="${cfg.smtp_port || 587}" /></label>
        </div>
        <div class="field-row">
          <label><span>Username</span><input id="smtpUser" value="${esc(cfg.smtp_user || "")}" /></label>
          <label><span>Password</span><input id="smtpPass" type="password" placeholder="${cfg.has_smtp_pass ? "(saved)" : ""}" /></label>
        </div>
        <label><span>Alert Recipient Email</span><input id="smtpTo" value="${esc(cfg.smtp_to || "")}" placeholder="noc-team@company.com" /></label>
        <div class="form-inline-row mt8">
          <button id="btnSavePoll" class="btn btn-primary small">Save Monitor Settings</button>
          <button id="btnRunPollNow" class="btn btn-accent small">⚡ Check &amp; Alert Now</button>
        </div>
      </div>
    </div>
  `;
  document.getElementById("btnReqDesktop").onclick = async () => {
    if (!window.Notification) return toast("Browser does not support Desktop Notifications", "error");
    const perm = await Notification.requestPermission();
    toast(`Desktop notification permission: ${perm}`, perm === "granted" ? "success" : "info");
  };
  document.getElementById("btnSavePoll").onclick = async () => {
    await api("/api/polling/config", {
      method: "POST",
      body: JSON.stringify({
        enabled: document.getElementById("pollEnabled").checked,
        interval_minutes: parseInt(document.getElementById("pollInterval").value || "5", 10),
        webhook_url: document.getElementById("pollWebhook").value.trim(),
        desktop_notify: document.getElementById("pollDesktop").checked,
        smtp_host: document.getElementById("smtpHost").value.trim(),
        smtp_port: parseInt(document.getElementById("smtpPort").value || "587", 10),
        smtp_user: document.getElementById("smtpUser").value.trim(),
        smtp_pass: document.getElementById("smtpPass").value,
        smtp_to: document.getElementById("smtpTo").value.trim(),
      }),
    });
    toast("Auto-monitor & alert settings saved!", "success");
    renderEnhancedPollingTab(body);
  };
  document.getElementById("btnRunPollNow").onclick = async () => {
    const r = await api("/api/polling/run-now", { method: "POST" });
    toast(`Check done: ${r.summary.total_alerts} alerts (webhook: ${r.webhook_status}, email: ${r.email_status})`, "success");
    renderEnhancedPollingTab(body);
  };
}

// 3. Live Syslog & SNMP Trap Hub
async function renderSyslogEventsTab(body) {
  const events = await api("/api/events");
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>Ingest Syslog / SNMP Trap Event</h4>
        <textarea id="syslogInput" rows="4">HQ-CORE-RTR: %BGP-5-ADJCHANGE: neighbor 198.51.100.254 Down BGP Notification sent</textarea>
        <div class="form-inline-row mt8">
          <select id="syslogSrc" style="max-width:140px"><option value="syslog">Syslog</option><option value="snmp_trap">SNMP Trap</option></select>
          <button id="btnIngestSyslog" class="btn btn-accent small">Push Live Event</button>
        </div>
      </div>
      <div class="ops-card">
        <h4>Live Event Stream (${events.length})</h4>
        <div style="max-height:260px;overflow-y:auto">
          ${events.length ? events.map((e) => `<div class="alert-item ${esc(e.severity)}" style="padding:6px 9px;cursor:default"><div class="alert-title"><span>${esc(e.device)} • ${esc(e.category)}</span><span class="mini-pill ${e.severity === "critical" ? "down" : "info"}">${esc(e.source)}</span></div><div class="small muted">${esc(e.message)}</div></div>`).join("") : `<p class="muted small">No events yet. Push a test BGP/OSPF/Link syslog event to see real-time SSE pop-up alerts!</p>`}
        </div>
      </div>
    </div>
  `;
  document.getElementById("btnIngestSyslog").onclick = async () => {
    await api("/api/events/ingest", {
      method: "POST",
      body: JSON.stringify({
        source: document.getElementById("syslogSrc").value,
        message: document.getElementById("syslogInput").value,
      }),
    });
    renderSyslogEventsTab(body);
  };
}

// 4. NetFlow Top-Talkers & Hardware Health
async function renderTelemetryHwTab(body) {
  const [nf, hw] = await Promise.all([api("/api/telemetry/netflow"), api("/api/telemetry/hardware")]);
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>NetFlow / sFlow Top Talkers (${nf.total_mbps} Mbps total)</h4>
        ${table(["Src → Dst : Port", "Proto", "Mbps", "Packets"],
          nf.top_talkers.map((f) => [`${f.src_ip} → ${f.dst_ip}:${f.dst_port}`, f.protocol, f.mbps.toFixed(1), f.packets.toLocaleString()]))}
        <div class="mt8">${nf.top_apps.map((a) => `<span class="proto-chip">${esc(a.app)} (${a.mbps}M)</span>`).join("")}</div>
      </div>
      <div class="ops-card">
        <h4>Hardware &amp; OS Health (${hw.length} nodes)</h4>
        ${table(["Node", "CPU / Mem / Temp", "PSU / Fan", "Uptime / EOS"],
          hw.map((h) => [
            h.hostname,
            `${h.cpu_pct}% / ${h.mem_pct}% / ${h.temp_c}°C`,
            `<span class="mini-pill ${h.psu_status === "ok" ? "up" : "down"}">PSU:${esc(h.psu_status.toUpperCase())}</span>`,
            h.eos_warning ? `⚠️ ${h.eos_warning}` : (h.uptime || "—"),
          ]), true)}
      </div>
    </div>
  `;
}

// 5. MAC OUI Vendor Lookup, Duplicate-IP & MAC Flap Detector
async function renderMacAnomaliesTab(body) {
  const d = await api("/api/audit/mac-anomalies");
  body.innerHTML = `
    <div class="kpi-row">
      <div class="kpi-card ${d.duplicate_ips.length ? "crit" : "ok"}"><div class="kpi-label">Duplicate IPs</div><div class="kpi-val">${d.duplicate_ips.length}</div></div>
      <div class="kpi-card ${d.mac_flaps.length ? "warn" : "ok"}"><div class="kpi-label">MAC Flaps</div><div class="kpi-val">${d.mac_flaps.length}</div></div>
      <div class="kpi-card ok"><div class="kpi-label">Unique MACs</div><div class="kpi-val">${d.oui_inventory.length}</div></div>
      <div class="kpi-card ${d.unknown_vendors ? "warn" : "ok"}"><div class="kpi-label">Unknown OUIs</div><div class="kpi-val">${d.unknown_vendors}</div></div>
    </div>
    ${d.duplicate_ips.map((x) => `<div class="alert-item critical" style="cursor:default">${esc(x.detail)}</div>`).join("")}
    ${d.mac_flaps.map((x) => `<div class="alert-item warning" style="cursor:default">${esc(x.detail)}</div>`).join("")}
    <h4 class="mt8">MAC Address OUI Vendor Inventory</h4>
    ${table(["MAC Address", "OUI Vendor", "IP (ARP)", "Seen On"], d.oui_inventory.map((o) => [o.mac, o.vendor, o.ip || "—", o.seen_on]))}
  `;
}

// 6. Config Backup, Diff & Golden-Config Compliance
async function renderComplianceTab(body) {
  const [scan, backups] = await Promise.all([api("/api/compliance/scan"), api("/api/compliance/backups")]);
  const bOpts = backups.map((b) => `<option value="${b.id}">#${b.id} ${esc(b.hostname)} (${b.size_bytes}B • ${esc(b.created_at.slice(0, 16))})</option>`).join("");
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>Golden-Config Compliance Score: <span style="color:${scan.compliance_score >= 80 ? "#34d399" : "#fbbf24"}">${scan.compliance_score}%</span></h4>
        <div style="max-height:220px;overflow-y:auto">
          ${scan.findings.length ? scan.findings.map((f) => `<div class="alert-item ${esc(f.severity)}" style="padding:6px 9px;cursor:default"><strong>${esc(f.device)} • ${esc(f.check)}</strong><br/><span class="small muted">${esc(f.detail)}</span></div>`).join("") : `<p class="small" style="color:#6ee7b7">✅ All devices passed golden-config checks!</p>`}
        </div>
      </div>
      <div class="ops-card">
        <h4>Running-Config Backups (${backups.length})</h4>
        <button id="btnBackupAll" class="btn btn-primary small">Backup All Device Configs</button>
        <div class="field-row mt8">
          <select id="cfgOld">${bOpts || '<option value="">No backups</option>'}</select>
          <select id="cfgNew">${bOpts || '<option value="">No backups</option>'}</select>
        </div>
        <button id="btnDiffCfg" class="btn btn-secondary small mt8">Show Line Diff</button>
        <div id="cfgDiffOut" class="cli-box mt8 hidden"></div>
      </div>
    </div>
  `;
  document.getElementById("btnBackupAll").onclick = async () => {
    const r = await api("/api/compliance/backup", { method: "POST", body: JSON.stringify({}) });
    toast(`Backed up ${r.created_count} device configs`, "success");
    renderComplianceTab(body);
  };
  document.getElementById("btnDiffCfg").onclick = async () => {
    const o = document.getElementById("cfgOld").value, n = document.getElementById("cfgNew").value;
    if (!o || !n) return toast("Take at least 2 backups first.", "error");
    const r = await api(`/api/compliance/diff?old_id=${o}&new_id=${n}`);
    const box = document.getElementById("cfgDiffOut");
    box.textContent = r.diff;
    box.classList.remove("hidden");
  };
}

// 7. Approval-Gated Remediation Push (Auto Pre-Change Snapshot + Dry-Run Default)
function renderRemediationTab(body) {
  const devOpts = state.topology.devices.map((d) => `<option value="${esc(d.id)}">${esc(d.hostname)} (${esc(vendorLabel(d.vendor))})</option>`).join("");
  body.innerHTML = `
    <div class="ops-card" style="max-width:780px">
      <h4>Live Remediation Push (Approval Gate + Auto Pre-Change Rollback Snapshot)</h4>
      <label><span>Target Device</span><select id="remDev">${devOpts}</select></label>
      <label class="mt8"><span>CLI Fix Commands</span><textarea id="remCli" rows="5">ip route 10.99.99.50 255.255.255.255 10.255.1.2</textarea></label>
      <div class="csv-options mt8">
        <label class="checkbox-label"><input id="remApprove" type="checkbox" /><span>I approve this change (auto-creates rollback snapshot first)</span></label>
        <label class="checkbox-label"><input id="remLive" type="checkbox" /><span>Push live via SSH (leave unchecked for safe Dry-Run preview)</span></label>
      </div>
      <button id="btnExecRem" class="btn btn-accent small mt8">Execute Remediation</button>
      <div id="remOut" class="cli-box mt8 hidden"></div>
    </div>
  `;
  document.getElementById("btnExecRem").onclick = async () => {
    try {
      const res = await api("/api/remediation/execute", {
        method: "POST",
        body: JSON.stringify({
          device_id: document.getElementById("remDev").value,
          cli_text: document.getElementById("remCli").value,
          approved: document.getElementById("remApprove").checked,
          live_push: document.getElementById("remLive").checked,
        }),
      });
      const out = document.getElementById("remOut");
      out.textContent = `Mode: ${res.mode} | Rollback Snapshot: #${res.rollback_snapshot_id}\nCommands: ${res.commands.join("; ")}\n\n${res.output}`;
      out.classList.remove("hidden");
      toast(`Remediation ${res.status} (rollback snapshot #${res.rollback_snapshot_id})`, "success");
    } catch (err) {
      toast(`Remediation blocked: ${err.message}`, "error");
    }
  };
}

// 8. ITSM (ServiceNow / Jira), NetBox CMDB & Cloud / Hybrid (AWS / Azure / GCP)
async function renderIntegrationsTab(body) {
  const [cfg, tickets, clouds] = await Promise.all([
    api("/api/integrations/config"),
    api("/api/integrations/tickets"),
    api("/api/cloud/resources"),
  ]);
  body.innerHTML = `
    <div class="ops-grid">
      <div class="ops-card">
        <h4>ITSM Ticketing (ServiceNow / Jira)</h4>
        <div class="field-row three">
          <select id="itsmProv"><option value="local_queue" ${cfg.itsm_provider === "local_queue" ? "selected" : ""}>Local Queue</option><option value="servicenow" ${cfg.itsm_provider === "servicenow" ? "selected" : ""}>ServiceNow</option><option value="jira" ${cfg.itsm_provider === "jira" ? "selected" : ""}>Jira</option></select>
          <input id="itsmUrl" value="${esc(cfg.itsm_url || "")}" placeholder="https://instance.service-now.com" />
          <input id="itsmToken" type="password" placeholder="${cfg.has_itsm_token ? "(saved)" : "API token"}" />
        </div>
        <div class="form-inline-row mt8">
          <button id="btnSaveItsm" class="btn btn-secondary small">Save ITSM Config</button>
          <button id="btnCreateTicket" class="btn btn-accent small">+ Create Incident Ticket</button>
        </div>
        <div class="mt8">${tickets.length ? table(["ID", "Provider", "Title", "Status"], tickets.map((t) => [t.external_id || `#${t.id}`, t.provider, t.title, t.status])) : `<p class="small muted">No tickets created yet.</p>`}</div>
      </div>
      <div class="ops-card">
        <h4>Cloud &amp; Hybrid Networks (AWS / Azure / GCP)</h4>
        ${table(["Cloud", "Resource / CIDR", "On-Prem Link", "Status"],
          clouds.map((c) => [c.provider, `${c.resource} (${c.cidr})`, c.attachment, `<span class="mini-pill ${c.status === "available" ? "up" : "down"}">${esc(c.status.toUpperCase())}</span>`]), true)}
        <h4 class="mt8" style="margin-top:12px">NetBox / CMDB Sync</h4>
        <div class="field-row">
          <input id="nbUrl" value="${esc(cfg.netbox_url || "")}" placeholder="https://netbox.local" />
          <input id="nbToken" type="password" placeholder="${cfg.has_netbox_token ? "(saved)" : "NetBox Token"}" />
        </div>
        <button id="btnSyncNb" class="btn btn-primary small mt8">Sync Devices from NetBox</button>
      </div>
    </div>
  `;
  document.getElementById("btnSaveItsm").onclick = async () => {
    await api("/api/integrations/config", {
      method: "POST",
      body: JSON.stringify({
        itsm_provider: document.getElementById("itsmProv").value,
        itsm_url: document.getElementById("itsmUrl").value.trim(),
        itsm_token: document.getElementById("itsmToken").value,
        netbox_url: document.getElementById("nbUrl").value.trim(),
        netbox_token: document.getElementById("nbToken").value,
      }),
    });
    toast("Integration settings saved", "success");
  };
  document.getElementById("btnCreateTicket").onclick = async () => {
    const t = await api("/api/integrations/ticket", {
      method: "POST",
      body: JSON.stringify({ title: "BGP Neighbor Down on HQ-CORE-RTR", description: "Automated escalation from NetFlow Atlas.", priority: "P1" }),
    });
    toast(`Ticket created (${t.provider}: ${t.status})`, "success");
    renderIntegrationsTab(body);
  };
  document.getElementById("btnSyncNb").onclick = async () => {
    try {
      const r = await api("/api/integrations/netbox/sync", {
        method: "POST",
        body: JSON.stringify({ url: document.getElementById("nbUrl").value.trim(), token: document.getElementById("nbToken").value }),
      });
      toast(`Fetched ${r.count} device(s) from NetBox!`, "success");
    } catch (err) {
      toast(`NetBox sync failed: ${err.message}`, "error");
    }
  };
}

// 9. PCAP / tcpdump Analyzer
function renderPcapTab(body) {
  body.innerHTML = `
    <div class="ops-card">
      <h4>PCAP / tcpdump Packet Capture Analyzer (Pure Python — No tshark required)</h4>
      <input type="file" id="pcapFile" accept=".pcap,.cap" style="max-width:260px" />
      <label class="mt8"><span>Or Paste tcpdump Output</span><textarea id="tcpdumpText" rows="5">12:01:02.111 IP 10.30.10.25.52431 > 10.60.20.15.5432: Flags [S], seq 12345
12:01:02.120 IP 10.60.20.15.5432 > 10.30.10.25.52431: Flags [R.], seq 0, ack 12346</textarea></label>
      <button id="btnAnalyzePcap" class="btn btn-accent small mt8">Analyze Capture</button>
      <div id="pcapOut" class="mt8"></div>
    </div>
  `;
  document.getElementById("btnAnalyzePcap").onclick = async () => {
    const fd = new FormData();
    const f = document.getElementById("pcapFile").files?.[0];
    if (f) fd.append("file", f);
    else fd.append("tcpdump_text", document.getElementById("tcpdumpText").value);
    const r = await (await fetch("/api/pcap/analyze", { method: "POST", body: fd })).json();
    document.getElementById("pcapOut").innerHTML = `
      <div class="small">Format: <strong>${esc(r.format)}</strong> • Packets: <strong>${r.packet_count}</strong> • SYN: <strong>${r.syn_count || 0}</strong> • RST: <strong>${r.rst_count || 0}</strong></div>
      ${(r.alerts || []).map((a) => `<div class="warn-banner mt8">⚠️ ${esc(a)}</div>`).join("")}
      ${r.flows && r.flows.length ? table(["Src:Port → Dst:Port", "Proto", "Packets", "Flags"], r.flows.map((fl) => [`${fl.src_ip}:${fl.src_port} → ${fl.dst_ip}:${fl.dst_port}`, fl.proto, fl.packets, (fl.flags || []).join(",")])) : ""}
    `;
  };
}

/* NetFlow Atlas — Zero-build Interactive Topology & Packet Flow Analyzer UI */

const state = {
  topology: { devices: [], edges: [], discovered_nodes: [], vips: [], scenarios: [], mode: "sample" },
  labs: [],
  activeLabId: localStorage.getItem("netflow_active_lab") || "sample",
  vendors: [],
  layer: "all",
  showVipNodes: true,
  showUnmappedGateways: true,
  showDiscovered: false,
  groupBySite: false,
  selectedDeviceId: null,
  selectedVipId: null,
  hoveredDeviceId: null,
  hoveredVipId: null,
  searchHighlightDevices: new Set(),
  searchHighlightVips: new Set(),
  inspectorTab: "interfaces",
  traceResult: null,
  healthReport: null,
  healthTab: "alerts",
  nbrFilter: "all",
  addDashTab: "discovered",
  quickAddSubmitMode: "poll",
  allDevSourceFilter: "all",
  allDevCompanyFilter: "all",
  allDevLabScope: "active",
  view: { x: 0, y: 0, scale: 1 },
  draggingNode: null,
  panning: null,
};

const SVG_NS = "http://www.w3.org/2000/svg";
const NODE_W = 158;
const NODE_H = 82;

// ---------- Helpers ----------
function el(tag, attrs = {}, parent = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (parent) parent.appendChild(node);
  return node;
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toast(msg, kind = "info") {
  const box = document.getElementById("toastContainer");
  const t = document.createElement("div");
  t.className = `toast ${kind}`;
  t.textContent = msg;
  box.appendChild(t);
  setTimeout(() => t.remove(), 3800);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const err = await res.json();
      detail = err.detail || JSON.stringify(err);
    } catch {}
    throw new Error(detail);
  }
  return res.json();
}

function vendorLabel(v) {
  const map = {
    cisco_ios: "Cisco IOS/XE",
    cisco_asa: "Cisco ASA",
    palo_alto: "Palo Alto",
    fortinet: "FortiGate",
    checkpoint: "Check Point",
    f5_bigip: "F5 BIG-IP",
    hp_aruba: "HP / Aruba",
    silverpeak: "Silver Peak",
    generic: "WAN / Cloud",
  };
  return map[v] || v;
}

function roleColor(role) {
  const map = {
    firewall: "#ef4444",
    router: "#38bdf8",
    switch: "#10b981",
    sdwan: "#a78bfa",
    load_balancer: "#f59e0b",
    cloud: "#94a3b8",
    server: "#6ee7b7",
  };
  return map[role] || "#38bdf8";
}

// Classic industry-standard network device symbols drawn crisp inside SVG
function drawDeviceSymbol(parent, role, x, y) {
  const g = el("g", { transform: `translate(${x}, ${y})`, "pointer-events": "none" }, parent);
  if (role === "router") {
    // Classic circular blue Cisco-style Router symbol with 4 directional arrows
    el("circle", { cx: 0, cy: 0, r: 14, fill: "#0c4a6e", stroke: "#38bdf8", "stroke-width": 1.8 }, g);
    el("path", {
      d: "M-9,0 H-2 M-5,-3 L-2,0 L-5,3 M9,0 H2 M5,-3 L2,0 L5,3 M0,-9 V-2 M-3,-5 L0,-2 L3,-5 M0,9 V2 M-3,5 L0,2 L3,5",
      fill: "none", stroke: "#e0f2fe", "stroke-width": 1.5, "stroke-linecap": "round", "stroke-linejoin": "round",
    }, g);
  } else if (role === "switch") {
    // Classic isometric rectangular L2/L3 Switch symbol with alternating arrows
    el("polygon", { points: "-16,-4 10,-4 16,-9 -10,-9", fill: "#065f46", stroke: "#34d399", "stroke-width": 1.2 }, g);
    el("rect", { x: -16, y: -4, width: 26, height: 14, rx: 1.5, fill: "#047857", stroke: "#34d399", "stroke-width": 1.3 }, g);
    el("polygon", { points: "10,-4 16,-9 16,5 10,10", fill: "#064e3b", stroke: "#34d399", "stroke-width": 1.1 }, g);
    el("path", {
      d: "M-12,0 H4 M1,-2 L4,0 L1,2 M4,5 H-12 M-9,3 L-12,5 L-9,7",
      fill: "none", stroke: "#ecfdf5", "stroke-width": 1.4, "stroke-linecap": "round", "stroke-linejoin": "round",
    }, g);
  } else if (role === "firewall") {
    // Classic brick wall Firewall symbol with glowing shield/flame core
    el("rect", { x: -14, y: -11, width: 28, height: 22, rx: 3, fill: "#7f1d1d", stroke: "#f87171", "stroke-width": 1.6 }, g);
    el("path", {
      d: "M-14,-4 H14 M-14,3 H14 M-5,-11 V-4 M5,-11 V-4 M0,-4 V3 M-8,3 V11 M4,3 V11",
      fill: "none", stroke: "#fecaca", "stroke-width": 1.1, opacity: 0.78,
    }, g);
    el("path", {
      d: "M0,-7 C3,-3 5,-1 4,3 C3,6 1,7 0,7 C-2,7 -4,5 -4,2 C-4,-1 -2,-2 -1,-5 C-1,-3 0,-3 0,-7 Z",
      fill: "#f59e0b", stroke: "#fef08a", "stroke-width": 0.9,
    }, g);
  } else if (role === "load_balancer") {
    // Classic F5 BIG-IP round-robin fan-out Load Balancer symbol
    el("circle", { cx: -5, cy: 0, r: 10, fill: "#78350f", stroke: "#fbbf24", "stroke-width": 1.7 }, g);
    el("text", { x: -5, y: 3.5, fill: "#fef3c7", "font-size": "9", "font-weight": "800", "text-anchor": "middle" }, g).textContent = "LB";
    el("path", {
      d: "M5,0 H14 M11,-3 L14,0 L11,3 M4,-5 L13,-10 M9,-10 L13,-10 L11,-6 M4,5 L13,10 M9,10 L13,10 L11,6",
      fill: "none", stroke: "#fde68a", "stroke-width": 1.5, "stroke-linecap": "round", "stroke-linejoin": "round",
    }, g);
  } else if (role === "sdwan") {
    // SD-WAN EdgeConnect cloud + dual encrypted overlay tunnel arrows
    el("path", {
      d: "M-12,4 A5.5,5.5 0 0,1 -5,-4 A7,7 0 0,1 8,-2 A5,5 0 0,1 12,6 H-9 A4,4 0 0,1 -12,4 Z",
      fill: "#4c1d95", stroke: "#c4b5fd", "stroke-width": 1.5,
    }, g);
    el("path", {
      d: "M-6,1 H6 M3,-1.5 L6,1 L3,3.5 M6,5 H-6 M-3,2.5 L-6,5 L-3,7.5",
      fill: "none", stroke: "#f5f3ff", "stroke-width": 1.3, "stroke-linecap": "round",
    }, g);
  } else if (role === "cloud") {
    // Layered WAN / Internet Cloud silhouette
    el("path", {
      d: "M-13,5 A5.5,5.5 0 0,1 -6,-4 A7.5,7.5 0 0,1 9,-2 A5,5 0 0,1 14,6 H-10 A4,4 0 0,1 -13,5 Z",
      fill: "#1e293b", stroke: "#94a3b8", "stroke-width": 1.6,
    }, g);
    el("text", { x: 0.5, y: 3, fill: "#cbd5e1", "font-size": "7", "font-weight": "700", "text-anchor": "middle" }, g).textContent = "WAN";
  } else {
    // Server Rack icon
    el("rect", { x: -10, y: -11, width: 20, height: 22, rx: 3, fill: "#0f766e", stroke: "#5eead4", "stroke-width": 1.5 }, g);
    el("path", { d: "M-7,-4 H7 M-7,3 H7", stroke: "#ccfbf1", "stroke-width": 1.2 }, g);
    el("circle", { cx: -5, cy: -7.5, r: 1.2, fill: "#34d399" }, g);
    el("circle", { cx: -5, cy: -0.5, r: 1.2, fill: "#34d399" }, g);
    el("circle", { cx: -5, cy: 6.5, r: 1.2, fill: "#fbbf24" }, g);
  }
}

// Compute connected neighbor IDs for highlight mode
function getConnectedHighlightSet() {
  const focusDev = state.hoveredDeviceId || state.selectedDeviceId;
  const focusVip = state.hoveredVipId || state.selectedVipId;
  const devs = new Set();
  const edges = new Set();
  const vips = new Set();

  if (focusVip) {
    const v = (state.topology.vips || []).find((x) => x.id === focusVip);
    if (v) {
      vips.add(v.id);
      v.connected_device_ids.forEach((id) => devs.add(id));
      for (const e of state.topology.edges) {
        if (devs.has(e.source) && devs.has(e.target)) edges.add(e.id);
      }
    }
    return { active: true, devs, edges, vips };
  }

  if (focusDev) {
    devs.add(focusDev);
    for (const e of state.topology.edges) {
      if (e.source === focusDev || e.target === focusDev) {
        edges.add(e.id);
        devs.add(e.source);
        devs.add(e.target);
      }
    }
    for (const v of state.topology.vips || []) {
      if (v.owner_device_id === focusDev || v.connected_device_ids.includes(focusDev)) {
        vips.add(v.id);
        v.connected_device_ids.forEach((id) => devs.add(id));
      }
    }
    return { active: true, devs, edges, vips };
  }

  if (state.searchHighlightDevices.size || state.searchHighlightVips.size) {
    state.searchHighlightDevices.forEach((id) => devs.add(id));
    state.searchHighlightVips.forEach((id) => vips.add(id));
    for (const e of state.topology.edges) {
      if (devs.has(e.source) && devs.has(e.target)) edges.add(e.id);
    }
    return { active: true, devs, edges, vips, isSearch: true };
  }

  return { active: false, devs, edges, vips };
}

// Compute positions for floating VIP nodes anchored around their owner device
function computeVipPositions(devMap) {
  const byOwner = new Map();
  for (const v of state.topology.vips || []) {
    if (!byOwner.has(v.owner_device_id)) byOwner.set(v.owner_device_id, []);
    byOwner.get(v.owner_device_id).push(v);
  }
  const positions = new Map();
  for (const [ownerId, list] of byOwner.entries()) {
    const owner = devMap.get(ownerId);
    if (!owner) continue;
    const isBelow = owner.role === "load_balancer" || owner.role === "firewall" || owner.y >= 380;
    const yBase = isBelow ? owner.y + 108 : owner.y - 108;
    const spacing = 138;
    list.forEach((v, i) => {
      const xOff = (i - (list.length - 1) / 2) * spacing;
      positions.set(v.id, { x: owner.x + xOff, y: yBase });
    });
  }
  return positions;
}

// Compute positions for visible discovered nodes (Unmapped Gateways sit cleanly centered ABOVE pointing devices!)
function visibleDiscoveredNodes() {
  return (state.topology.discovered_nodes || []).filter((dn) =>
    state.showDiscovered || (state.showUnmappedGateways && dn.is_gateway)
  );
}

function computeDiscoveredPositions(devMap) {
  const discNodes = visibleDiscoveredNodes();
  const positions = new Map();
  const occupied = [];
  for (const d of devMap.values()) occupied.push({ x: d.x, y: d.y });

  // 1. Place Unmapped Gateways cleanly centered ABOVE all devices pointing to them
  const gwNodes = discNodes.filter((dn) => dn.is_gateway);
  const nonGwNodes = discNodes.filter((dn) => !dn.is_gateway);
  const gwByIdx = [];
  gwNodes.forEach((gw) => {
    const parentEdges = (state.topology.edges || []).filter((e) =>
      e.details && e.details.discovered && e.target === gw.id && devMap.has(e.source) &&
      (state.showDiscovered || (e.details.direction === "uplink" && String(e.details.source_via || "").startsWith("ROUTE")))
    );
    const parents = parentEdges.map((e) => devMap.get(e.source));
    let px = 460, py = -20;
    if (parents.length) {
      px = Math.round(parents.reduce((s, p) => s + p.x, 0) / parents.length);
      py = Math.round(Math.min(...parents.map((p) => p.y)) - 150);
    }
    for (let tries = 0; tries < 14; tries++) {
      const hit = occupied.some((o) => Math.abs(o.x - px) < 168 && Math.abs(o.y - py) < 88);
      if (!hit) break;
      px += (tries % 2 === 0 ? 1 : -1) * (175 + Math.floor(tries / 2) * 30);
    }
    occupied.push({ x: px, y: py });
    positions.set(gw.id, { x: px, y: py });
    gwByIdx.push(gw.id);
  });

  // 2. Place remaining auto-discovered neighbors fanned outward around parent device
  const byParent = new Map();
  for (const dn of nonGwNodes) {
    const edge = (state.topology.edges || []).find((e) => e.details && e.details.discovered && e.target === dn.id);
    if (!edge || !devMap.has(edge.source)) continue;
    if (!byParent.has(edge.source)) byParent.set(edge.source, []);
    byParent.get(edge.source).push(dn);
  }

  for (const [parentId, list] of byParent.entries()) {
    const parent = devMap.get(parentId);
    // Aim outward away from topology centroid
    let sumX = 0, sumY = 0, cnt = 0;
    for (const d of devMap.values()) {
      if (d.id !== parentId) { sumX += d.x; sumY += d.y; cnt++; }
    }
    const baseAngle = cnt > 0
      ? Math.atan2(parent.y - sumY / cnt, parent.x - sumX / cnt)
      : -Math.PI / 2;

    list.forEach((dn, idx) => {
      const ring = Math.floor(idx / 6);
      const slot = idx % 6;
      const inRing = Math.min(6, list.length - ring * 6);
      const spread = Math.min(Math.PI * 1.45, Math.max(0.7, (inRing - 1) * 0.44));
      const angle = baseAngle + (inRing > 1 ? (slot - (inRing - 1) / 2) * (spread / (inRing - 1)) : 0);
      const radius = 178 + ring * 98;
      let px = Math.round(parent.x + Math.cos(angle) * radius);
      let py = Math.round(parent.y + Math.sin(angle) * radius);
      // Avoid overlapping managed nodes, VIPs, or already-placed ghost nodes
      for (let tries = 0; tries < 14; tries++) {
        const hit = occupied.some((o) => Math.abs(o.x - px) < 144 && Math.abs(o.y - py) < 82);
        if (!hit) break;
        const nudgeAngle = angle + (tries % 2 === 0 ? 1 : -1) * 0.28 * Math.ceil(tries / 2);
        const nudgeR = radius + Math.floor(tries / 3) * 32;
        px = Math.round(parent.x + Math.cos(nudgeAngle) * nudgeR);
        py = Math.round(parent.y + Math.sin(nudgeAngle) * nudgeR);
      }
      occupied.push({ x: px, y: py });
      positions.set(dn.id, { x: px, y: py });
    });
  }
  return positions;
}

// ---------- Data Loading ----------
function activeLabObj() {
  return (state.labs || []).find((l) => l.id === state.activeLabId) || null;
}

async function loadLabs() {
  state.labs = await api("/api/labs");
  if (!state.labs.some((l) => l.id === state.activeLabId) && state.labs.length) {
    state.activeLabId = state.labs[0].id;
    localStorage.setItem("netflow_active_lab", state.activeLabId);
  }
  const sel = document.getElementById("labSelect");
  if (sel) {
    sel.innerHTML = state.labs.map((l) => `<option value="${esc(l.id)}">${esc(l.name)} [${l.device_count}]</option>`).join("");
    sel.value = state.activeLabId;
  }
  const delBtn = document.getElementById("btnDeleteLab");
  const cur = activeLabObj();
  if (delBtn) delBtn.classList.toggle("hidden", !cur || cur.is_sample || state.labs.length <= 1);
  // Pre-fill default company on Quick Add / Creds / Import forms for custom labs
  if (cur && !cur.is_sample && cur.company) {
    const qaC = document.getElementById("qaCompany");
    if (qaC && (!qaC.value || qaC.value === "Default")) qaC.value = cur.company;
  }
}

async function init() {
  try {
    state.vendors = await api("/api/vendors");
    populateVendorSelects();
    await loadLabs();
    await loadTopology();
    fitView();
  } catch (err) {
    toast(`Initialization failed: ${err.message}`, "error");
  }
}

async function loadTopology() {
  const t0 = performance.now();
  // Preserve current client-side coordinates so refreshing/polling never snaps nodes back to default!
  const prevPos = new Map();
  for (const old of state.topology.devices || []) {
    if (old.x != null && old.y != null) prevPos.set(old.id, { x: old.x, y: old.y });
  }
  state.topology = await api(`/api/topology?lab_id=${encodeURIComponent(state.activeLabId)}`);
  if (!state.topology.vips) state.topology.vips = [];
  if (!state.topology.discovered_nodes) state.topology.discovered_nodes = [];
  for (const d of state.topology.devices) {
    if ((d.x == null || d.y == null) && prevPos.has(d.id)) {
      d.x = prevPos.get(d.id).x;
      d.y = prevPos.get(d.id).y;
    }
  }
  assignMissingCoordinates();
  const badge = document.getElementById("modeBadge");
  const mode = state.topology.mode;
  badge.className = `badge badge-${mode === "live" ? "live" : mode === "mixed" ? "mixed" : "sample"}`;
  badge.textContent = mode === "live" ? "LIVE DEVICES" : mode === "mixed" ? "MIXED MODE" : mode === "empty" ? "BLANK LAB" : "SAMPLE LAB";
  // Toggle friendly blank lab overlay
  const emptyOv = document.getElementById("emptyLabOverlay");
  if (emptyOv) {
    const isEmpty = state.topology.devices.length === 0;
    emptyOv.classList.toggle("hidden", !isEmpty);
    if (isEmpty) {
      const cur = activeLabObj();
      document.getElementById("emptyLabTitle").textContent = cur ? `${cur.name} — Blank Lab Ready` : "Blank Lab Ready";
    }
  }
  await refreshHealthSummary();
  await loadLabs();
  const gwBtn = document.getElementById("btnToggleUnmappedGw");
  if (gwBtn) {
    const gc = (state.topology.discovered_nodes || []).filter((d) => d.is_gateway).length;
    gwBtn.classList.toggle("active", state.showUnmappedGateways);
    gwBtn.textContent = `Unmapped GW${gc ? ` (${gc})` : ""}: ${state.showUnmappedGateways ? "ON" : "OFF"}`;
  }
  const discBtn = document.getElementById("btnToggleDiscovered");
  if (discBtn) {
    const dc = (state.topology.discovered_nodes || []).length;
    discBtn.classList.toggle("active", state.showDiscovered);
    discBtn.textContent = `Auto-Discover${dc ? ` (${dc})` : ""}: ${state.showDiscovered ? "ON" : "OFF"}`;
  }
  const durMs = Math.round(performance.now() - t0);
  const pill = document.getElementById("fetchDurationPill");
  if (pill) pill.textContent = `⏱ Fetch: ${durMs} ms`;
  renderScenarios();
  renderTopology();
}

async function refreshHealthSummary() {
  try {
    state.healthReport = await api(`/api/health-report?lab_id=${encodeURIComponent(state.activeLabId)}`);
    const s = state.healthReport.summary;
    const btn = document.getElementById("btnOpenHealth");
    const lbl = document.getElementById("healthBtnLabel");
    if (s.total_alerts > 0) {
      btn.classList.remove("ok");
      lbl.textContent = `${s.total_alerts} Alert${s.total_alerts === 1 ? "" : "s"}`;
    } else {
      btn.classList.add("ok");
      lbl.textContent = "All Healthy";
    }
  } catch {}
}

function assignMissingCoordinates() {
  const devs = state.topology.devices;
  const occupied = devs
    .filter((d) => d.x != null && d.y != null)
    .map((d) => ({ x: d.x, y: d.y }));
  let slot = 0;
  for (const d of devs) {
    if (d.x != null && d.y != null) continue;
    // Pick the first free wide-spaced grid slot so newly added devices NEVER overlap!
    let px = 220, py = 160;
    for (let tries = 0; tries < 200; tries++) {
      const col = slot % 3;
      const row = Math.floor(slot / 3);
      slot++;
      const cx = 220 + col * 300;
      const cy = 160 + row * 220 + (col === 1 && row === 0 && devs.length === 3 ? -40 : 0);
      const collides = occupied.some((o) => Math.abs(o.x - cx) < 195 && Math.abs(o.y - cy) < 115);
      if (!collides) {
        px = cx;
        py = cy;
        break;
      }
    }
    d.x = px;
    d.y = py;
    occupied.push({ x: px, y: py });
    // Persist initial auto-assigned position so future additions & reloads never collide!
    api(`/api/devices/${encodeURIComponent(d.id)}/position`, {
      method: "PATCH",
      body: JSON.stringify({ x: px, y: py }),
    }).catch(() => {});
  }
}

function populateVendorSelects() {
  for (const id of ["credVendorSelect", "importVendorSelect", "qaVendorSelect"]) {
    const sel = document.getElementById(id);
    if (sel) sel.innerHTML = state.vendors.map((v) => `<option value="${esc(v.id)}">${esc(v.name)}</option>`).join("");
  }
  updateVendorHints();
}

function updateVendorHints() {
  const vid = document.getElementById("credVendorSelect").value;
  const v = state.vendors.find((x) => x.id === vid);
  document.getElementById("credVendorHint").textContent = v
    ? `Collection: ${v.api_hint} • Order of Ops: ${v.order_of_ops}`
    : "";
  const impId = document.getElementById("importVendorSelect").value;
  const iv = state.vendors.find((x) => x.id === impId);
  document.getElementById("importCmdHint").textContent = iv
    ? `Supported commands: ${iv.ssh_commands.slice(0, 4).join(", ")}`
    : "";
}

// ---------- Universal IP / MAC / VLAN / VIP Search ----------
let searchTimer = null;
const searchInput = document.getElementById("globalSearchInput");
const searchDrop = document.getElementById("searchDropdown");
const clearSearchBtn = document.getElementById("btnClearSearch");

searchInput.addEventListener("input", () => {
  const q = searchInput.value.trim();
  clearSearchBtn.classList.toggle("hidden", !q);
  clearTimeout(searchTimer);
  if (!q) {
    clearSearchHighlight();
    return;
  }
  searchTimer = setTimeout(() => executeSearch(q), 180);
});

searchInput.addEventListener("focus", () => {
  if (searchInput.value.trim() && searchDrop.innerHTML) searchDrop.classList.remove("hidden");
});

clearSearchBtn.onclick = () => {
  searchInput.value = "";
  clearSearchBtn.classList.add("hidden");
  clearSearchHighlight();
};

document.addEventListener("click", (e) => {
  if (!e.target.closest(".search-wrap")) searchDrop.classList.add("hidden");
});

function clearSearchHighlight() {
  searchDrop.classList.add("hidden");
  searchDrop.innerHTML = "";
  state.searchHighlightDevices.clear();
  state.searchHighlightVips.clear();
  renderTopology();
}

async function executeSearch(q) {
  try {
    const data = await api(`/api/search?q=${encodeURIComponent(q)}&lab_id=${encodeURIComponent(state.activeLabId)}`);
    state.searchHighlightDevices = new Set(data.highlight_device_ids || []);
    state.searchHighlightVips = new Set(data.highlight_vip_ids || []);
    renderSearchDropdown(data);
    renderTopology();
  } catch (err) {
    toast(`Search error: ${err.message}`, "error");
  }
}

function renderSearchDropdown(data) {
  const items = data.results || [];
  if (!items.length) {
    searchDrop.innerHTML = `<div class="muted small" style="padding:10px">No matches for "${esc(data.query)}". Try an IP (10.50.10.10), MAC (00:50:56:aa:10:10 or 0050.56aa.1010), VLAN (50 or ERP_APP), or VIP name.</div>`;
    searchDrop.classList.remove("hidden");
    return;
  }

  searchDrop.innerHTML = items.map((r, idx) => {
    let body = "";
    if (r.kind === "endpoint" || r.kind === "mac_only") {
      const macLine = r.mac_entries.length
        ? r.mac_entries.map((m) => `Learned on <strong>${esc(m.hostname)}</strong> port <strong>${esc(m.port)}</strong> • VLAN <strong>${esc(m.vlan)}${m.vlan_name ? ` (${esc(m.vlan_name)})` : ""}</strong>`).join("<br/>")
        : (r.vlan ? `VLAN <strong>${esc(r.vlan)}${r.vlan_name ? ` (${esc(r.vlan_name)})` : ""}</strong>` : "No MAC table entry yet");
      const arpLine = r.arp_entries.length
        ? r.arp_entries.map((a) => `ARP: <strong>${esc(a.hostname)}</strong> ${esc(a.interface)} (VRF: ${esc(a.vrf)})`).join("<br/>")
        : (r.gateways.length ? `Subnet: <strong>${esc(r.gateways[0].subnet)}</strong> via ${esc(r.gateways[0].hostname)} ${esc(r.gateways[0].interface)}` : "");
      const vipLine = r.related_vips.length
        ? `<br/>VIP Link: ${r.related_vips.map((v) => `<strong>${esc(v.name)}</strong> (${esc(v.vip_ip)}:${esc(v.port)} • ${esc(v.health.toUpperCase())})`).join(", ")}`
        : "";
      body = `${macLine}${arpLine ? `<br/>${arpLine}` : ""}${vipLine}`;
    } else if (r.kind === "vlan") {
      const hosts = r.learned_hosts.map((h) => `${esc(h.mac)}${h.ip ? ` (${esc(h.ip)})` : ""} @ ${esc(h.port)}`).join("<br/>");
      body = `SVI: ${esc(r.svi_ips.join(", ") || "L2 only")}${hosts ? `<br/><strong>Learned Hosts (${r.learned_hosts.length}):</strong><br/>${hosts}` : "<br/>No MACs learned on this VLAN"}`;
    } else if (r.kind === "vip") {
      const mems = r.members.map((m) => `${esc(m.ip)}:${m.port} (${esc(m.status.toUpperCase())}${m.vlan ? `, VLAN ${m.vlan}` : ""}${m.switch_port ? ` @ ${esc(m.switch_port)}` : ""})`).join("<br/>");
      body = `Owner: <strong>${esc(r.owner)}</strong> • Health: <strong>${esc(r.health.toUpperCase())}</strong>${r.pool_name ? ` • Pool: ${esc(r.pool_name)}` : ""}<br/>${mems}`;
    } else if (r.kind === "gtm") {
      const mems = (r.members || []).map((m) => `${esc(m.dc)}: ${esc(m.ip)} (${esc(m.status.toUpperCase())})`).join("<br/>");
      body = `Pool: <strong>${esc(r.pool_name)}</strong> • Method: ${esc(r.lb_method)}<br/>${mems}`;
    } else if (r.kind === "apm" || r.kind === "asm") {
      body = `Click to open F5 module configuration on the owning ADC.`;
    } else {
      body = `Mgmt IP: ${esc(r.mgmt_ip || "—")} • Role: ${esc(r.role)}`;
    }
    return `
      <div class="sr-item" data-sr="${idx}">
        <div class="sr-head">
          <span>${esc(r.title)}</span>
          <span class="sr-kind ${esc(r.kind)}">${esc(r.kind.replace("_", " "))}</span>
        </div>
        <div class="sr-meta">${body}</div>
      </div>
    `;
  }).join("");
  searchDrop.classList.remove("hidden");

  searchDrop.querySelectorAll(".sr-item").forEach((node) => {
    node.onclick = () => {
      const item = items[parseInt(node.dataset.sr, 10)];
      searchDrop.classList.add("hidden");
      if (item.kind === "vip") {
        openVipInspector(item.vip_id);
      } else if (item.device_ids && item.device_ids.length) {
        if (item.kind === "vlan" || item.kind === "endpoint" || item.kind === "mac_only") state.inspectorTab = "l2";
        else if (item.kind === "gtm" || item.kind === "apm" || item.kind === "asm") state.inspectorTab = "lb";
        openInspector(item.device_ids[0]);
      }
    };
  });
}

// ---------- Scenarios ----------
function renderScenarios() {
  const sec = document.getElementById("scenariosSection");
  const list = document.getElementById("scenarioList");
  const scenarios = state.topology.scenarios || [];
  if (!scenarios.length) {
    sec.classList.add("hidden");
    return;
  }
  sec.classList.remove("hidden");
  list.innerHTML = "";
  for (const sc of scenarios) {
    const btn = document.createElement("button");
    btn.className = "scenario-chip";
    btn.type = "button";
    const tagCls = sc.expected === "ALLOWED" ? "allow" : sc.expected.includes("WARN") ? "warn" : "drop";
    btn.innerHTML = `
      <div>
        <span class="sc-title">${esc(sc.title)}</span>
        <span class="sc-desc">${esc(sc.description)}</span>
      </div>
      <span class="sc-tag ${tagCls}">${esc(sc.expected)}</span>
    `;
    btn.onclick = () => {
      document.getElementById("srcIp").value = sc.src_ip;
      document.getElementById("dstIp").value = sc.dst_ip;
      document.getElementById("protocol").value = sc.protocol;
      document.getElementById("dstPort").value = sc.dst_port;
      document.getElementById("fqdnInput").value = sc.fqdn || "";
      document.getElementById("vrfInput").value = "";
      runTrace();
    };
    list.appendChild(btn);
  }
}

// ---------- SVG Rendering ----------
function applyTransform() {
  document.getElementById("viewport").setAttribute(
    "transform",
    `translate(${state.view.x}, ${state.view.y}) scale(${state.view.scale})`
  );
}

function fitView() {
  const devs = state.topology.devices;
  const svg = document.getElementById("topologySvg");
  const rect = svg.getBoundingClientRect();
  if (!devs.length || !rect.width) return;

  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const d of devs) {
    minX = Math.min(minX, d.x - NODE_W / 2 - 60);
    maxX = Math.max(maxX, d.x + NODE_W / 2 + 60);
    minY = Math.min(minY, d.y - NODE_H / 2 - 110);
    maxY = Math.max(maxY, d.y + NODE_H / 2 + 120);
  }
  const devMap = new Map(devs.map((d) => [d.id, d]));
  const discPos = visibleDiscoveredNodes().filter((d) => d.is_gateway).length ? computeDiscoveredPositions(devMap) : new Map();
  for (const dn of visibleDiscoveredNodes().filter((d) => d.is_gateway)) {
    const p = discPos.get(dn.id);
    if (!p) continue;
    minX = Math.min(minX, p.x - 95);
    maxX = Math.max(maxX, p.x + 95);
    minY = Math.min(minY, p.y - 60);
    maxY = Math.max(maxY, p.y + 60);
  }
  const w = maxX - minX;
  const h = maxY - minY;
  const scale = Math.min(1.05, Math.max(0.45, Math.min(rect.width / w, rect.height / h) * 0.92));
  state.view.scale = scale;
  state.view.x = (rect.width - w * scale) / 2 - minX * scale;
  state.view.y = (rect.height - h * scale) / 2 - minY * scale;
  applyTransform();
}

function renderTopology() {
  const sitesLayer = document.getElementById("sitesLayer");
  const edgesLayer = document.getElementById("edgesLayer");
  const flowLayer = document.getElementById("flowLayer");
  const nodesLayer = document.getElementById("nodesLayer");
  if (sitesLayer) sitesLayer.innerHTML = "";
  edgesLayer.innerHTML = "";
  flowLayer.innerHTML = "";
  nodesLayer.innerHTML = "";

  // Optional Site bounding frames
  if (state.groupBySite && sitesLayer) {
    const bySite = new Map();
    for (const d of state.topology.devices) {
      const sname = d.site || "Default";
      if (!bySite.has(sname)) bySite.set(sname, []);
      bySite.get(sname).push(d);
    }
    for (const [sname, list] of bySite.entries()) {
      const minX = Math.min(...list.map((d) => d.x - NODE_W / 2)) - 26;
      const maxX = Math.max(...list.map((d) => d.x + NODE_W / 2)) + 26;
      const minY = Math.min(...list.map((d) => d.y - NODE_H / 2)) - 34;
      const maxY = Math.max(...list.map((d) => d.y + NODE_H / 2)) + 26;
      el("rect", { x: minX, y: minY, width: maxX - minX, height: maxY - minY, rx: 14, class: "site-frame" }, sitesLayer);
      el("text", { x: minX + 12, y: minY + 16, class: "site-label" }, sitesLayer).textContent = sname;
    }
  }

  const devMap = new Map(state.topology.devices.map((d) => [d.id, d]));
  const vipPositions = computeVipPositions(devMap);
  const visDisc = visibleDiscoveredNodes();
  const visDiscIds = new Set(visDisc.map((d) => d.id));
  const discPositions = visDisc.length ? computeDiscoveredPositions(devMap) : new Map();
  const hl = getConnectedHighlightSet();
  const trace = state.traceResult;

  const hopStatusByDev = new Map();
  if (trace) {
    for (const h of trace.hops) {
      if (h.status === "drop") hopStatusByDev.set(h.device_id, "hop-drop");
      else if (["translated", "lb_resolved", "redirected", "tunneled", "warn"].includes(h.status)) {
        if (hopStatusByDev.get(h.device_id) !== "hop-drop") hopStatusByDev.set(h.device_id, "hop-warn");
      } else {
        if (!hopStatusByDev.has(h.device_id)) hopStatusByDev.set(h.device_id, "hop-allow");
      }
    }
  }

  // Group parallel edges between same pair (managed edges only)
  const managedEdges = state.topology.edges.filter((e) => !(e.details && e.details.discovered));
  // When Auto-Discover is OFF, only draw edges to Unmapped GW from devices that actually route to it (not bare ARP!)
  const discEdges = visDisc.length
    ? state.topology.edges.filter((e) => {
        if (!e.details || !e.details.discovered || !visDiscIds.has(e.target)) return false;
        if (state.showDiscovered) return true;
        return e.details.direction === "uplink" && String(e.details.source_via || "").startsWith("ROUTE");
      })
    : [];
  const pairCounts = new Map();
  const pairIdx = new Map();
  for (const e of managedEdges) {
    const key = [e.source, e.target].sort().join("|");
    pairCounts.set(key, (pairCounts.get(key) || 0) + 1);
  }

  // Draw base edges
  const edgeGeometry = new Map();
  for (const e of managedEdges) {
    const s = devMap.get(e.source);
    const t = devMap.get(e.target);
    if (!s || !t) continue;
    const key = [e.source, e.target].sort().join("|");
    const total = pairCounts.get(key);
    const idx = pairIdx.get(key) || 0;
    pairIdx.set(key, idx + 1);
    const offset = total > 1 ? (idx - (total - 1) / 2) * 34 : 0;

    const dx = t.x - s.x, dy = t.y - s.y, len = Math.hypot(dx, dy) || 1;
    const cx = (s.x + t.x) / 2 + (-dy / len) * offset;
    const cy = (s.y + t.y) / 2 + (dx / len) * offset;
    edgeGeometry.set(e.id, { s, t, cx, cy, offset });

    const layerMatch =
      state.layer === "all" ||
      (state.layer === "l3" && e.edge_type === "l3") ||
      (state.layer === "vpn" && (e.edge_type === "vpn" || e.edge_type === "sdwan")) ||
      (state.layer === "l2" && e.edge_type.startsWith("l2"));

    const isHlEdge = hl.active && hl.edges.has(e.id);
    const dimmed = !layerMatch || (hl.active && !isHlEdge);

    const dPath = offset === 0 ? `M${s.x},${s.y} L${t.x},${t.y}` : `M${s.x},${s.y} Q${cx},${cy} ${t.x},${t.y}`;
    const line = el(
      "path",
      {
        d: dPath,
        "data-edge": e.id,
        class: `edge-line edge-${e.edge_type} ${dimmed ? "edge-dimmed" : ""} ${isHlEdge ? "edge-connected-hl" : ""}`,
      },
      edgesLayer
    );
    if (e.status === "down") {
      line.setAttribute("stroke", "#ef4444");
      line.setAttribute("stroke-dasharray", "3 4");
    }

    if (!dimmed && e.label) {
      const lx = offset === 0 ? (s.x + t.x) / 2 : 0.25 * s.x + 0.5 * cx + 0.25 * t.x;
      const ly = offset === 0 ? (s.y + t.y) / 2 : 0.25 * s.y + 0.5 * cy + 0.25 * t.y;
      const bw = Math.max(46, e.label.length * 5.6 + 10);
      el("rect", { x: lx - bw / 2, y: ly - 8, width: bw, height: 15, rx: 4, class: "edge-label-bg" }, edgesLayer);
      el("text", { x: lx, y: ly, class: "edge-label" }, edgesLayer).textContent = e.label;
    }
  }

  // Draw VIP -> Owner & VIP -> Backend Member Edges
  const showVips = state.showVipNodes || state.layer === "vips";
  if (showVips) {
    for (const v of state.topology.vips || []) {
      const pos = vipPositions.get(v.id);
      const owner = devMap.get(v.owner_device_id);
      if (!pos || !owner) continue;
      const isVipHl = hl.active && hl.vips.has(v.id);
      const vipDim = (hl.active && !isVipHl) || (state.layer !== "all" && state.layer !== "vips" && !isVipHl);

      // Anchor line: Owner -> VIP
      el("line", {
        x1: owner.x, y1: owner.y, x2: pos.x, y2: pos.y,
        class: `edge-line ${v.health === "down" ? "edge-vip-down" : "edge-vip"} ${vipDim ? "edge-dimmed" : ""} ${isVipHl ? "edge-vip-backend hl" : ""}`,
      }, edgesLayer);

      // Backend pool / mapped device dashed links
      const backendSet = new Set();
      for (const m of v.members) {
        for (const did of m.device_ids || []) {
          if (did !== owner.id && devMap.has(did)) backendSet.add(did);
        }
      }
      for (const bId of backendSet) {
        const bDev = devMap.get(bId);
        const mx = (pos.x + bDev.x) / 2;
        const my = (pos.y + bDev.y) / 2 + 22;
        el("path", {
          d: `M${pos.x},${pos.y} Q${mx},${my} ${bDev.x},${bDev.y}`,
          class: `edge-line edge-vip-backend ${v.health === "down" ? "down" : ""} ${vipDim ? "edge-dimmed" : ""} ${isVipHl ? "hl" : ""}`,
        }, edgesLayer);
      }
    }
  }

  // Draw dashed edges to visible unmapped gateways & auto-discovered neighbors
  if (discEdges.length) {
    for (const e of discEdges) {
      const s = devMap.get(e.source);
      const tPos = discPositions.get(e.target);
      if (!s || !tPos) continue;
      const dimmed = hl.active && !hl.devs.has(e.source);
    const labelTxt = e.label || "";
    const dir = e.details && e.details.direction;
    const prefix = dir === "uplink" ? "↑ UPLINK • " : dir === "downlink" ? "↓ DOWNLINK • " : "";
    const fullLbl = dir === "uplink" ? `↑ UPLINK${e.source_interface ? ` (${e.source_interface})` : ""}` : `${prefix}${labelTxt}`;
    el("line", {
        x1: s.x, y1: s.y, x2: tPos.x, y2: tPos.y,
        "data-edge": e.id,
        "data-disc-src": e.source,
        class: `edge-line edge-discovered ${dir === "uplink" ? "edge-uplink" : ""} ${dimmed ? "edge-dimmed" : ""}`,
      }, edgesLayer);
      if (!dimmed && fullLbl) {
        const lx = (s.x + tPos.x) / 2;
        const ly = (s.y + tPos.y) / 2;
        const bw = Math.max(48, Math.min(180, fullLbl.length * 4.8 + 10));
        el("rect", { x: lx - bw / 2, y: ly - 7, width: bw, height: 14, rx: 3, class: "edge-label-bg" }, edgesLayer);
        el("text", { x: lx, y: ly, class: `edge-label ${dir === "uplink" ? "lbl-up" : ""}`, "font-size": "7.8" }, edgesLayer).textContent = fullLbl.slice(0, 30);
      }
    }
  }

  // Animated Trace Paths
  if (trace) {
    if (trace.return_hops && trace.return_hops.length > 0) {
      for (const h of trace.return_hops) {
        if (!h.next_device_id) continue;
        const s = devMap.get(h.device_id);
        const t = devMap.get(h.next_device_id);
        if (!s || !t) continue;
        const dx = t.x - s.x, dy = t.y - s.y, len = Math.hypot(dx, dy) || 1;
        const cx = (s.x + t.x) / 2 + (-dy / len) * 20;
        const cy = (s.y + t.y) / 2 + (dx / len) * 20;
        el("path", { d: `M${s.x},${s.y} Q${cx},${cy} ${t.x},${t.y}`, class: "flow-line-return", "marker-end": "url(#arrowReturn)" }, flowLayer);
      }
    }
    for (const h of trace.hops) {
      if (!h.next_device_id) continue;
      const s = devMap.get(h.device_id);
      const t = devMap.get(h.next_device_id);
      if (!s || !t) continue;
      const geom = h.edge_id ? edgeGeometry.get(h.edge_id) : null;
      const dPath = geom && geom.offset !== 0 ? `M${s.x},${s.y} Q${geom.cx},${geom.cy} ${t.x},${t.y}` : `M${s.x},${s.y} L${t.x},${t.y}`;
      const isWarn = ["translated", "lb_resolved", "redirected", "tunneled", "warn"].includes(h.status);
      const stroke = trace.allowed ? (isWarn ? "#f59e0b" : "#10b981") : (isWarn ? "#f59e0b" : "#38bdf8");
      el("path", { d: dPath, class: "flow-line", stroke, "stroke-width": "3.5", "marker-end": stroke === "#10b981" ? "url(#arrowAllow)" : "url(#arrowWarn)" }, flowLayer);
    }
  }

  // Draw Device Nodes with classic network symbols
  const vipCountByOwner = new Map();
  for (const v of state.topology.vips || []) {
    vipCountByOwner.set(v.owner_device_id, (vipCountByOwner.get(v.owner_device_id) || 0) + 1);
  }

  const activeIncidentsMap = (state.healthReport && state.healthReport.active_incidents) || {};

  for (const d of state.topology.devices) {
    const devInc = activeIncidentsMap[d.id] || [];
    const hasCritInc = devInc.some((i) => i.severity === "critical");
    const hasWarnInc = devInc.some((i) => i.severity === "warning");

    const cls = ["node-group"];
    if (d.status === "offline" || d.status === "down") cls.push("node-down");
    if (hasCritInc) cls.push("incident-critical");
    else if (hasWarnInc) cls.push("incident-warning");
    if (d.id === state.selectedDeviceId) cls.push("selected");
    if (hopStatusByDev.has(d.id)) cls.push(hopStatusByDev.get(d.id));
    if (hl.active) {
      if (hl.isSearch && state.searchHighlightDevices.has(d.id)) cls.push("search-hl");
      else if (hl.devs.has(d.id)) cls.push("connected-hl");
      else cls.push("dimmed");
    }

    const g = el("g", { class: cls.join(" "), transform: `translate(${d.x}, ${d.y})`, "data-id": d.id }, nodesLayer);

    el("rect", { x: -NODE_W / 2, y: -NODE_H / 2, width: NODE_W, height: NODE_H, rx: 12, class: "node-card" }, g);
    el("rect", { x: -NODE_W / 2 + 12, y: -NODE_H / 2 + 1.5, width: NODE_W - 24, height: 3, rx: 1.5, fill: roleColor(d.role), opacity: 0.95 }, g);
    // Subtle ↑U ↓D link-role indicator chip on card bottom-right
    const lr = (state.topology.link_roles && state.topology.link_roles[d.id]) || null;
    if (lr && (lr.uplinks.length || lr.downlinks.length)) {
      const tag = `${lr.uplinks.length ? `↑${lr.uplinks.length}` : ""}${lr.uplinks.length && lr.downlinks.length ? " " : ""}${lr.downlinks.length ? `↓${lr.downlinks.length}` : ""}`;
      const tw = Math.max(28, tag.length * 5.2 + 8);
      const lg = el("g", { transform: `translate(${NODE_W / 2 - tw / 2 - 5}, ${-NODE_H / 2 + 12})` }, g);
      el("rect", { x: -tw / 2, y: -6.5, width: tw, height: 12, rx: 6, fill: "rgba(15,23,42,0.85)", stroke: "rgba(56,189,248,0.4)", "stroke-width": 0.9 }, lg);
      el("text", { x: 0, y: 0.5, fill: "#bae6fd", "font-size": "7.2", "font-weight": "700", "text-anchor": "middle", "dominant-baseline": "middle" }, lg).textContent = tag;
    }

    // Crisp live status dot (top-left inside card)
    el("circle", {
      cx: -NODE_W / 2 + 10, cy: -NODE_H / 2 + 12, r: 3.4,
      fill: (d.status === "offline" || d.status === "down") ? "#ef4444" : (hasCritInc ? "#ef4444" : hasWarnInc ? "#f59e0b" : "#10b981"),
    }, g);

    // Real network engineering symbol
    drawDeviceSymbol(g, d.role, 0, -16);

    el("text", { x: 0, y: 12, class: "node-title" }, g).textContent = d.hostname;
    el("text", { x: 0, y: 23, class: "node-vendor" }, g).textContent = `${vendorLabel(d.vendor)} • ${d.role.replace("_", " ")}`;
    el("text", { x: 0, y: 34, class: "node-sub" }, g).textContent = d.mgmt_ip || d.site || "";

    // VIP count badge on devices hosting VIPs
    const vCount = vipCountByOwner.get(d.id) || 0;
    if (vCount > 0) {
      const vb = el("g", { transform: `translate(${-NODE_W / 2 + 18}, ${-NODE_H / 2 + 12})` }, g);
      el("rect", { x: -16, y: -7, width: 32, height: 14, rx: 7, fill: "#f59e0b", stroke: "#fef3c7", "stroke-width": 1 }, vb);
      el("text", { x: 0, y: 0.5, class: "vip-count-badge" }, vb).textContent = `${vCount} VIP`;
    }

    // F5 BIG-IP Module pills (LTM / GTM / APM / ASM)
    if (d.f5_modules && d.f5_modules.length) {
      const modColors = { LTM: "#f59e0b", GTM: "#38bdf8", APM: "#a78bfa", ASM: "#ef4444" };
      const spacing = 30;
      d.f5_modules.forEach((mod, idx) => {
        const mx = (idx - (d.f5_modules.length - 1) / 2) * spacing;
        const mg = el("g", { transform: `translate(${mx}, ${NODE_H / 2 - 2})` }, g);
        el("rect", { x: -13, y: -6, width: 26, height: 12, rx: 6, fill: modColors[mod] || "#94a3b8", stroke: "#0b1120", "stroke-width": 1 }, mg);
        el("text", { x: 0, y: 0.5, class: "f5-mod-pill", fill: "#0b1120" }, mg).textContent = mod;
      });
    }

    // Persistent Incident Badge (positioned cleanly above top-right border — never covers router icon!)
    if (devInc.length > 0) {
      const topInc = devInc.find((i) => i.severity === "critical") || devInc[0];
      const labelTxt = devInc.length > 1 ? `${topInc.badge} +${devInc.length - 1}` : topInc.badge;
      const bw = Math.max(66, labelTxt.length * 5.6 + 12);
      const nb = el("g", { transform: `translate(${NODE_W / 2 - bw / 2 + 8}, ${-NODE_H / 2 - 14})` }, g);
      const inner = el("g", { class: hasCritInc ? "break-badge" : "" }, nb);
      el("rect", {
        x: -bw / 2, y: -9, width: bw, height: 17, rx: 8.5,
        fill: hasCritInc ? "#b91c1c" : "#f59e0b",
        stroke: hasCritInc ? "#fecaca" : "#fef3c7",
        "stroke-width": 1.2,
      }, inner);
      el("text", { x: 0, y: 2.8, fill: hasCritInc ? "#ffffff" : "#0f172a", "font-size": "8.2", "font-weight": "800", "text-anchor": "middle" }, inner).textContent = labelTxt;
    }

    // Floating "↻ Poll Now" button above every device node
    const pollBtn = el("g", {
      class: "poll-node-btn",
      transform: `translate(${devInc.length > 0 ? -NODE_W / 2 + 28 : 0}, ${-NODE_H / 2 - 14})`,
    }, g);
    el("rect", { x: -28, y: -9, width: 56, height: 17, rx: 8.5 }, pollBtn);
    const pollTxt = el("text", { x: 0, y: 0.5 }, pollBtn);
    pollTxt.textContent = "↻ Poll";
    pollBtn.addEventListener("mousedown", (ev) => ev.stopPropagation());
    pollBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      if (pollBtn.classList.contains("polling")) return;
      pollBtn.classList.add("polling");
      pollTxt.textContent = "Polling…";
      try {
        const res = await api(`/api/devices/${encodeURIComponent(d.id)}/poll`, { method: "POST" });
        toast(`Polled ${d.hostname} in ${res.duration_ms ?? "?"} ms (${res.device.interfaces.length} intf, ${res.device.routes.length} routes)`, "success");
        await loadTopology();
        if (state.selectedDeviceId === d.id) openInspector(d.id);
      } catch (err) {
        toast(`Poll failed: ${err.message}`, "error");
        pollBtn.classList.remove("polling");
        pollTxt.textContent = "↻ Poll";
      }
    });

    // Break badge overlay on failing node (wrapped so pulse animation never overrides translate!)
    if (trace && ((trace.break_point && trace.break_point.device_id === d.id) || (trace.return_break_point && trace.return_break_point.device_id === d.id))) {
      const stage = trace.break_point?.device_id === d.id ? trace.break_point.stage : trace.return_break_point.stage;
      const bg = el("g", { transform: `translate(${NODE_W / 2 - 22}, ${NODE_H / 2 + 10})` }, g);
      const inner = el("g", { class: "break-badge" }, bg);
      el("rect", { x: -38, y: -9, width: 76, height: 18, rx: 9, fill: "#ef4444", stroke: "#fecaca", "stroke-width": 1.2 }, inner);
      el("text", { x: 0, y: 3, fill: "#fff", "font-size": "8.4", "font-weight": "800", "text-anchor": "middle" }, inner).textContent = `BREAK:${stage.slice(0, 6)}`;
    }

    g.addEventListener("mousedown", (ev) => {
      if (ev.button !== 0) return;
      ev.stopPropagation();
      const pt = clientToSvg(ev.clientX, ev.clientY);
      state.draggingNode = { dev: d, startX: pt.x - d.x, startY: pt.y - d.y, moved: false };
    });
    g.addEventListener("mouseenter", (ev) => {
      state.hoveredDeviceId = d.id;
      showTooltip(ev, d);
      updateHighlightClassesOnly();
    });
    g.addEventListener("mousemove", (ev) => moveTooltip(ev));
    g.addEventListener("mouseleave", () => {
      state.hoveredDeviceId = null;
      hideTooltip();
      updateHighlightClassesOnly();
    });
  }

  // Draw Floating VIP Nodes
  if (showVips) {
    for (const v of state.topology.vips || []) {
      const pos = vipPositions.get(v.id);
      if (!pos) continue;
      const isHl = hl.active && hl.vips.has(v.id);
      const isDim = (hl.active && !isHl) || (state.layer !== "all" && state.layer !== "vips" && !isHl);
      const stroke = v.health === "down" ? "#ef4444" : (v.health === "degraded" ? "#f59e0b" : "#fbbf24");
      const fill = v.health === "down" ? "#450a0a" : "#291b06";

      const vg = el("g", {
        class: `vip-node ${isHl ? "hl" : ""} ${isDim ? "dimmed" : ""}`,
        transform: `translate(${pos.x}, ${pos.y})`,
        "data-vip": v.id,
      }, nodesLayer);

      el("rect", { x: -64, y: -19, width: 128, height: 38, rx: 19, fill, stroke, "stroke-width": 1.6 }, vg);
      el("circle", { cx: -50, cy: 0, r: 4.5, fill: v.health === "down" ? "#ef4444" : "#10b981" }, vg);
      el("text", { x: 4, y: -3, class: "vip-node-title" }, vg).textContent = `${v.vip_ip}:${v.port}`;
      el("text", { x: 4, y: 10, class: "vip-node-sub" }, vg).textContent = `${v.name.slice(0, 14)} (${v.healthy_count}/${v.total_count} UP)`;

      vg.addEventListener("click", (ev) => {
        ev.stopPropagation();
        openVipInspector(v.id);
      });
      vg.addEventListener("mouseenter", (ev) => {
        state.hoveredVipId = v.id;
        showVipTooltip(ev, v);
        updateHighlightClassesOnly();
      });
      vg.addEventListener("mousemove", (ev) => moveTooltip(ev));
      vg.addEventListener("mouseleave", () => {
        state.hoveredVipId = null;
        hideTooltip();
        updateHighlightClassesOnly();
      });
    }
  }

  // Draw Unmapped Gateways (default ON) & Auto-Discovered Ghost Nodes
  if (visDisc.length) {
    const DW = 152, DH = 64;
    for (const dn of visDisc) {
      const pos = discPositions.get(dn.id);
      if (!pos) continue;
      const isGw = Boolean(dn.is_gateway);
      const dg = el("g", {
        class: `node-discovered ${isGw ? "node-unmapped-gw" : ""} ${dn.status === "down" ? "disc-down" : ""}`,
        transform: `translate(${pos.x}, ${pos.y})`,
        "data-disc": dn.id,
      }, nodesLayer);
      el("rect", { x: -DW / 2, y: -DH / 2, width: DW, height: DH, rx: 10, class: "disc-card" }, dg);
      // Top status badge pill ("UNMAPPED GW" / "DISCOVERED" / "PEER DOWN")
      const pillLabel = dn.status === "down" ? "PEER DOWN" : (isGw ? "UNMAPPED GW" : "DISCOVERED");
      const pillFill = dn.status === "down" ? "#ef4444" : (isGw ? "#10b981" : "#38bdf8");
      const pillW = isGw ? 84 : 68;
      el("rect", { x: -pillW / 2, y: -DH / 2 - 7, width: pillW, height: 14, rx: 7, fill: pillFill }, dg);
      el("text", { x: 0, y: -DH / 2, class: "disc-pill" }, dg).textContent = pillLabel;

      drawDeviceSymbol(dg, isGw ? "cloud" : (dn.role_hint === "router" || dn.role_hint === "switch" ? dn.role_hint : "server"), -49, -1);
      el("text", { x: 14, y: -9, class: "disc-title" }, dg).textContent = (isGw ? (dn.ip || dn.hostname) : String(dn.hostname || "")).slice(0, 16);
      const srcLabel = isGw ? (dn.is_default_gw ? "Default GW (0.0.0.0/0)" : "Unmapped Gateway") : (dn.sources || []).slice(0, 2).join(" • ");
      el("text", { x: 14, y: 5, class: "disc-src" }, dg).textContent = srcLabel.slice(0, 22);
      el("text", { x: 14, y: 18, class: "disc-sub" }, dg).textContent = isGw ? "Click to map & add →" : (dn.ip || dn.mac || dn.vendor_hint || "").slice(0, 18);

      dg.addEventListener("click", (ev) => {
        ev.stopPropagation();
        openAddDeviceDashboard("quick", dn);
      });
      dg.addEventListener("mouseenter", (ev) => {
        const tt = document.getElementById("hoverTooltip");
        tt.innerHTML = `
          <strong>${esc(isGw ? `Unmapped Gateway: ${dn.ip || dn.hostname}` : dn.hostname)}</strong> <span style="color:${isGw ? "#34d399" : "#38bdf8"}">(${isGw ? "NOT IN NETFLOW ATLAS" : "AUTO-DISCOVERED"})</span><br/>
          ${dn.ip ? `IP: <code>${esc(dn.ip)}</code><br/>` : ""}${dn.mac ? `MAC: <code>${esc(dn.mac)}</code><br/>` : ""}${dn.vlan != null ? `VLAN: ${esc(dn.vlan)}<br/>` : ""}Vendor/OUI: ${esc(dn.vendor_hint || "Unknown")}<br/>
          <strong>Learned via:</strong><br/>${(dn.discovered_from || []).map((f) => `• ${esc(f)}`).join("<br/>")}<br/>
          <span style="color:#34d399;font-weight:700">Click to add credentials &amp; map this ${isGw ? "gateway" : "device"} →</span>
        `;
        tt.classList.remove("hidden");
        moveTooltip(ev);
      });
      dg.addEventListener("mousemove", (ev) => moveTooltip(ev));
      dg.addEventListener("mouseleave", hideTooltip);
    }
  }
}

// Fast hover highlight update without rebuilding SVG DOM (avoids losing mouseenter state!)
function updateHighlightClassesOnly() {
  const hl = getConnectedHighlightSet();
  document.querySelectorAll("#nodesLayer .node-group").forEach((g) => {
    const id = g.dataset.id;
    g.classList.remove("dimmed", "connected-hl", "search-hl");
    if (hl.active) {
      if (hl.isSearch && state.searchHighlightDevices.has(id)) g.classList.add("search-hl");
      else if (hl.devs.has(id)) g.classList.add("connected-hl");
      else g.classList.add("dimmed");
    }
  });
  document.querySelectorAll("#nodesLayer .vip-node").forEach((g) => {
    const vid = g.dataset.vip;
    g.classList.remove("dimmed", "hl");
    if (hl.active) {
      if (hl.vips.has(vid)) g.classList.add("hl");
      else g.classList.add("dimmed");
    }
  });
  document.querySelectorAll("#edgesLayer .edge-line[data-edge]").forEach((edgeEl) => {
    const eid = edgeEl.dataset.edge;
    const isDisc = Boolean(edgeEl.dataset.discSrc);
    const isHl = hl.active && (hl.edges.has(eid) || (isDisc && hl.devs.has(edgeEl.dataset.discSrc)));
    edgeEl.classList.toggle("edge-connected-hl", isHl && !isDisc);
    edgeEl.classList.toggle("edge-dimmed", hl.active && !isHl);
  });
  document.querySelectorAll("#nodesLayer .node-discovered").forEach((g) => {
    const id = g.dataset.disc;
    const isHl = hl.active && hl.devs.has(id);
    g.classList.toggle("connected-hl", isHl);
    g.classList.toggle("dimmed", hl.active && !isHl);
  });
}

function clientToSvg(cx, cy) {
  const rect = document.getElementById("topologySvg").getBoundingClientRect();
  return {
    x: (cx - rect.left - state.view.x) / state.view.scale,
    y: (cy - rect.top - state.view.y) / state.view.scale,
  };
}

function showTooltip(ev, d) {
  const tt = document.getElementById("hoverTooltip");
  const vips = (state.topology.vips || []).filter((v) => v.owner_device_id === d.id);
  const incs = (state.healthReport && state.healthReport.active_incidents && state.healthReport.active_incidents[d.id]) || [];
  const incHtml = incs.length
    ? `<div style="margin-top:5px;padding-top:4px;border-top:1px solid rgba(239,68,68,0.4);color:#fca5a5">${incs.map((i) => `<strong>${esc(i.badge)}:</strong> ${esc(i.reason)}`).join("<br/>")}</div>`
    : "";
  const durLine = d.last_pull_duration_ms != null ? ` • Pull: ${d.last_pull_duration_ms} ms` : "";
  const lr = (state.topology.link_roles && state.topology.link_roles[d.id]) || { uplinks: [], downlinks: [], peers: [] };
  const upLine = lr.uplinks.length
    ? `<div style="margin-top:4px;color:#6ee7b7"><strong>↑ Uplinks:</strong> ${lr.uplinks.slice(0, 3).map((u) => `${esc(u.interface)}→${esc(u.target)}`).join(", ")}</div>`
    : "";
  const dnLine = lr.downlinks.length
    ? `<div style="margin-top:2px;color:#7dd3fc"><strong>↓ Downlinks:</strong> ${lr.downlinks.slice(0, 3).map((x) => `${esc(x.interface)}→${esc(x.target)}`).join(", ")}</div>`
    : "";
  tt.innerHTML = `
    <strong>${esc(d.hostname)}</strong> <span class="muted">(${esc(vendorLabel(d.vendor))})</span><br/>
    <span class="muted">${esc(d.company || "Default")} • ${esc(d.model || d.role)} • ${esc(d.site)}${durLine}</span><br/>
    Interfaces: ${d.interfaces.length} • Routes: ${d.routes.length} • Policies: ${d.policies.length}<br/>
    NAT: ${d.nat_rules.length} • PBR: ${d.pbr_rules.length} • VIPs: ${vips.length} • VPN: ${d.vpn_tunnels.length}<br/>
    ARP: ${d.arp_table.length} • MACs: ${d.mac_table.length} • VLANs: ${d.vlans.length}${d.f5_modules && d.f5_modules.length ? `<br/><strong>F5 Modules:</strong> ${d.f5_modules.join(" • ")}` : ""}${upLine}${dnLine}${incHtml}
  `;
  tt.classList.remove("hidden");
  moveTooltip(ev);
}

function showVipTooltip(ev, v) {
  const tt = document.getElementById("hoverTooltip");
  const mems = v.members.map((m) => `${esc(m.ip)}:${m.port} [${esc(m.status.toUpperCase())}]${m.vlan ? ` V${m.vlan}` : ""}${m.switch_port ? ` @ ${esc(m.switch_port)}` : ""}`).join("<br/>");
  tt.innerHTML = `
    <strong>VIP: ${esc(v.name)}</strong><br/>
    <span style="color:#fbbf24">${esc(v.vip_ip)}:${v.port} (${esc(v.protocol)})</span> • Health: <strong>${esc(v.health.toUpperCase())}</strong><br/>
    Owner: ${esc(v.owner_hostname)}${v.pool_name ? ` • Pool: ${esc(v.pool_name)}` : ""}<br/>
    <strong>Backends:</strong><br/>${mems}
  `;
  tt.classList.remove("hidden");
  moveTooltip(ev);
}

function moveTooltip(ev) {
  const tt = document.getElementById("hoverTooltip");
  const wrap = document.querySelector(".canvas-container").getBoundingClientRect();
  const tw = tt.offsetWidth || 260;
  const th = tt.offsetHeight || 130;
  let left = ev.clientX - wrap.left + 16;
  let top = ev.clientY - wrap.top + 16;
  if (left + tw > wrap.width - 12) left = Math.max(12, ev.clientX - wrap.left - tw - 16);
  if (top + th > wrap.height - 12) top = Math.max(12, ev.clientY - wrap.top - th - 16);
  tt.style.left = `${left}px`;
  tt.style.top = `${top}px`;
}
function hideTooltip() {
  document.getElementById("hoverTooltip").classList.add("hidden");
}

// Pan, Zoom, Drag wiring
const svgEl = document.getElementById("topologySvg");
svgEl.addEventListener("mousedown", (ev) => {
  if (ev.button !== 0) return;
  state.panning = { startX: ev.clientX - state.view.x, startY: ev.clientY - state.view.y };
});
window.addEventListener("mousemove", (ev) => {
  if (state.draggingNode) {
    const pt = clientToSvg(ev.clientX, ev.clientY);
    state.draggingNode.dev.x = Math.round(pt.x - state.draggingNode.startX);
    state.draggingNode.dev.y = Math.round(pt.y - state.draggingNode.startY);
    state.draggingNode.moved = true;
    renderTopology();
  } else if (state.panning) {
    state.view.x = ev.clientX - state.panning.startX;
    state.view.y = ev.clientY - state.panning.startY;
    applyTransform();
  }
});
window.addEventListener("mouseup", async () => {
  if (state.draggingNode) {
    const { dev, moved } = state.draggingNode;
    state.draggingNode = null;
    if (moved) {
      try {
        await api(`/api/devices/${encodeURIComponent(dev.id)}/position`, {
          method: "PATCH",
          body: JSON.stringify({ x: dev.x, y: dev.y }),
        });
      } catch {}
    } else {
      openInspector(dev.id);
    }
  }
  state.panning = null;
});
svgEl.addEventListener("wheel", (ev) => {
  ev.preventDefault();
  const rect = svgEl.getBoundingClientRect();
  const mx = ev.clientX - rect.left;
  const my = ev.clientY - rect.top;
  const factor = ev.deltaY < 0 ? 1.12 : 0.89;
  const nextScale = Math.min(2.4, Math.max(0.35, state.view.scale * factor));
  state.view.x = mx - (mx - state.view.x) * (nextScale / state.view.scale);
  state.view.y = my - (my - state.view.y) * (nextScale / state.view.scale);
  state.view.scale = nextScale;
  applyTransform();
}, { passive: false });

// ---------- Trace Engine UI ----------
async function runTrace(ev) {
  if (ev) ev.preventDefault();
  const body = {
    src_ip: document.getElementById("srcIp").value.trim(),
    dst_ip: document.getElementById("dstIp").value.trim(),
    protocol: document.getElementById("protocol").value,
    dst_port: parseInt(document.getElementById("dstPort").value || "0", 10),
    vrf: document.getElementById("vrfInput").value.trim() || null,
    fqdn: document.getElementById("fqdnInput").value.trim() || null,
    lab_id: state.activeLabId,
    check_return_path: document.getElementById("checkReturn").checked,
  };
  const btn = document.getElementById("btnTrace");
  btn.disabled = true;
  btn.textContent = "Tracing...";
  try {
    const res = await api("/api/trace", { method: "POST", body: JSON.stringify(body) });
    state.traceResult = res;
    renderTraceResult(res);
    renderTopology();
  } catch (err) {
    toast(`Trace failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Trace Flow";
  }
}

function renderTraceResult(res) {
  const out = document.getElementById("traceOutput");
  const cls = res.verdict === "ALLOWED" ? "allow" : res.verdict === "ASYMMETRIC_WARNING" ? "warn" : "drop";
  const icon = cls === "allow" ? "✅" : cls === "warn" ? "⚠️" : "🛑";

  let html = `
    <div class="verdict-card ${cls}">
      <div class="verdict-title">${icon} ${esc(res.verdict.replace(/_/g, " "))}</div>
      <div style="font-size:11.5px;line-height:1.45">${esc(res.summary)}</div>
  `;

  const brk = res.break_point || res.return_break_point;
  if (brk) {
    html += `
      <div class="break-box">
        <h4>Break Point: ${esc(brk.hostname)} • Stage: ${esc(brk.stage)}</h4>
        <div class="small muted">Rule: <code>${esc(brk.matched_rule || "none")}</code> • VRF: <code>${esc(brk.vrf || "default")}</code>${brk.zone ? ` • Zone: <code>${esc(brk.zone)}</code>` : ""}</div>
        <div style="margin-top:5px;font-size:11.5px">${esc(brk.reason)}</div>
        <div style="margin-top:6px;font-weight:700;font-size:11px;color:#7dd3fc">Suggested Fix: ${esc(brk.remediation_title)}</div>
        <div class="cli-box">
          <button type="button" class="copy-btn" data-copy="${esc(brk.remediation_cli)}">Copy</button>${esc(brk.remediation_cli)}
        </div>
      </div>
    `;
  }
  html += `</div>`;

  if (res.warnings && res.warnings.length) {
    for (const w of res.warnings) html += `<div class="warn-banner">⚠️ ${esc(w)}</div>`;
  }
  if (res.mtu_warnings && res.mtu_warnings.length) {
    for (const w of res.mtu_warnings) html += `<div class="warn-banner">📦 MTU/MSS: ${esc(w)}</div>`;
  }
  if (res.ecmp_paths && res.ecmp_paths.length) {
    html += `<div class="small muted" style="margin-bottom:6px"><strong>ECMP Multi-Path:</strong> ${res.ecmp_paths.map((ep) => `${esc(ep.device)} (${esc(ep.prefix)} → ${ep.paths.map(esc).join(" | ")})`).join("; ")}</div>`;
  }
  html += `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px"><span class="small muted">Path Min MTU: <strong>${res.min_mtu || 1500} bytes</strong></span><button type="button" class="btn btn-secondary small" id="btnExportRca">📄 Export RCA Report</button></div>`;
  if (res.nat_translations && res.nat_translations.length) {
    html += `<div class="small muted" style="margin-bottom:6px"><strong>NAT / LB Translations:</strong><br/>${res.nat_translations.map(esc).join("<br/>")}</div>`;
  }

  html += `<h3 class="section-title mt8">Forward Path (${res.hops.length} hop${res.hops.length === 1 ? "" : "s"})</h3><div class="hop-timeline">`;
  for (const h of res.hops) html += renderHopCard(h, false);
  html += `</div>`;

  if (res.return_hops && res.return_hops.length) {
    html += `<h3 class="section-title mt8" style="margin-top:12px">Return Path (${res.return_hops.length} hop${res.return_hops.length === 1 ? "" : "s"} ${res.asymmetric ? "• ASYMMETRIC" : "• Symmetric"})</h3><div class="hop-timeline">`;
    for (const h of res.return_hops) html += renderHopCard(h, true);
    html += `</div>`;
  }

  out.innerHTML = html;
  out.querySelectorAll(".copy-btn").forEach((b) => {
    b.onclick = () => {
      navigator.clipboard?.writeText(b.dataset.copy || "");
      toast("Remediation CLI copied", "success");
    };
  });
  out.querySelectorAll(".hop-card").forEach((card) => {
    card.onclick = () => openInspector(card.dataset.dev);
  });
  const expBtn = document.getElementById("btnExportRca");
  if (expBtn) {
    expBtn.onclick = async () => {
      const resp = await fetch("/api/export/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(res.request),
      });
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "netflow_rca_report.html";
      a.click();
      URL.revokeObjectURL(url);
      toast("Downloaded HTML RCA report (Ctrl+P → Save as PDF)", "success");
    };
  }
}

function renderHopCard(h, isReturn) {
  const pktIn = `${h.packet_in.src_ip} → ${h.packet_in.dst_ip}:${h.packet_in.dst_port}`;
  const pktOut = `${h.packet_out.src_ip} → ${h.packet_out.dst_ip}:${h.packet_out.dst_port}`;
  const changed = pktIn !== pktOut;
  return `
    <div class="hop-card ${esc(h.status)} ${isReturn ? "return-hop" : ""}" data-dev="${esc(h.device_id)}" title="${esc(h.order_of_ops)}">
      <div class="hop-head">
        <span>${h.hop_index}. ${esc(h.hostname)}</span>
        <span class="mini-pill ${h.status === "drop" ? "drop" : h.status === "delivered" ? "allow" : "info"}">${esc(h.status.toUpperCase())}</span>
      </div>
      <div class="hop-sub">${esc(vendorLabel(h.vendor))} • in:${esc(h.ingress_interface || "local")} → out:${esc(h.egress_interface || "drop")}<br/>${esc(pktIn)}${changed ? ` ⇒ ${esc(pktOut)}` : ""}</div>
      <div class="hop-checks">
        ${h.checks.map((c) => `
          <div class="check-line">
            <span class="check-stage ${esc(c.status)}">${esc(c.stage)}</span>
            <span>${esc(c.summary)}</span>
          </div>
        `).join("")}
      </div>
    </div>
  `;
}

// ---------- Device & VIP Inspector ----------
function openVipInspector(vipId) {
  const v = (state.topology.vips || []).find((x) => x.id === vipId);
  if (!v) return;
  state.selectedVipId = vipId;
  state.selectedDeviceId = null;
  document.getElementById("inspectorDrawer").classList.remove("hidden");
  document.getElementById("inspTitle").textContent = `VIP: ${v.name}`;
  document.getElementById("inspMeta").textContent = `${v.vip_ip}:${v.port} (${v.protocol}) • Owner: ${v.owner_hostname} • Health: ${v.health.toUpperCase()}`;
  document.getElementById("inspOrderOps").textContent = v.note || `Type: ${v.vip_type.toUpperCase()}${v.snat_mode ? ` • SNAT: ${v.snat_mode}` : ""}`;
  document.getElementById("inspBody").innerHTML = `
    <div class="f5-badge-row">
      ${v.gtm_wide_ip ? `<span class="mod-chip gtm">GTM: ${esc(v.gtm_wide_ip)}</span>` : ""}
      <span class="mod-chip ltm">LTM: ${esc(v.pool_name || v.vip_type.toUpperCase())}</span>
      ${v.apm_profile ? `<span class="mod-chip apm">APM: ${esc(v.apm_profile)}</span>` : ""}
      ${v.asm_policy ? `<span class="mod-chip asm">ASM: ${esc(v.asm_policy)}</span>` : ""}
      ${(v.irules || []).map((ir) => `<span class="mod-chip ltm">iRule: ${esc(ir)}</span>`).join("")}
    </div>
    <h4>Backend Members / Mapped Hosts (${v.healthy_count}/${v.total_count} UP)</h4>
    ${table(["IP:Port", "Status", "MAC", "VLAN", "Switch / Port"],
      v.members.map((m) => [
        `${m.ip}:${m.port}`,
        `<span class="mini-pill ${m.status === "up" ? "up" : "down"}">${esc(m.status.toUpperCase())}</span>`,
        m.mac || "—",
        m.vlan ? `${m.vlan}${m.vlan_name ? ` (${m.vlan_name})` : ""}` : "—",
        `${m.learned_on || "—"}${m.switch_port ? ` @ ${m.switch_port}` : ""}`,
      ]), true)}
    <h4 class="mt8">Connected Topology Nodes</h4>
    <p class="small muted">${v.connected_device_ids.map((id) => esc(state.topology.devices.find((d) => d.id === id)?.hostname || id)).join(" → ")}</p>
    <button class="btn btn-accent small mt8" id="btnTraceThisVip">Trace To This VIP</button>
  `;
  document.getElementById("btnTraceThisVip").onclick = () => {
    document.getElementById("dstIp").value = v.vip_ip;
    document.getElementById("dstPort").value = v.port || 443;
    document.getElementById("protocol").value = (v.protocol || "TCP").toLowerCase();
    runTrace();
  };
  renderTopology();
}

function openInspector(deviceId) {
  const d = state.topology.devices.find((x) => x.id === deviceId);
  if (!d) return;
  state.selectedDeviceId = deviceId;
  state.selectedVipId = null;
  document.getElementById("inspectorDrawer").classList.remove("hidden");
  document.getElementById("inspTitle").textContent = d.hostname;
  const durMeta = d.last_pull_duration_ms != null ? ` • Pulled in ${d.last_pull_duration_ms} ms` : "";
  document.getElementById("inspMeta").textContent = `${d.company || "Default"} • ${vendorLabel(d.vendor)} • ${d.model || d.role} • ${d.mgmt_ip || "no mgmt IP"} • ${d.source_type}${durMeta}`;
  const v = state.vendors.find((x) => x.id === d.vendor);
  document.getElementById("inspOrderOps").textContent = v ? `Order of Ops: ${v.order_of_ops}` : "";
  const incBox = document.getElementById("inspIncidents");
  if (incBox) {
    const incs = (state.healthReport && state.healthReport.active_incidents && state.healthReport.active_incidents[d.id]) || [];
    if (incs.length) {
      const hasCrit = incs.some((i) => i.severity === "critical");
      incBox.className = `insp-incidents ${hasCrit ? "" : "warn"}`;
      incBox.innerHTML = incs.map((i) => `<div class="inc-line">🚨 <strong>${esc(i.badge)}:</strong> ${esc(i.reason)}${i.remark ? `<br/><span class="remark-chip">🛠 ${esc(i.remark.incident_number)} • ${esc(i.remark.reason)} (until ${esc(String(i.remark.expires_at).slice(0, 16))} UTC)</span>` : ""}</div>`).join("");
    } else {
      incBox.className = "insp-incidents hidden";
      incBox.innerHTML = "";
    }
  }
  document.querySelectorAll("#inspTabs .tab").forEach((x) => x.classList.toggle("active", x.dataset.tab === state.inspectorTab));
  renderInspectorBody(d);
  renderTopology();
}

function renderInspectorBody(d) {
  const body = document.getElementById("inspBody");
  const tab = state.inspectorTab;
  if (tab === "interfaces") {
    const lr = (state.topology.link_roles && state.topology.link_roles[d.id]) || { uplinks: [], downlinks: [], peers: [] };
    let roleHtml = "";
    if (lr.uplinks.length || lr.downlinks.length || lr.peers.length) {
      roleHtml += `<div class="link-roles-box">`;
      if (lr.uplinks.length) {
        roleHtml += `<div class="lr-section"><div class="lr-head up">↑ UPLINKS (Gateway / WAN / Upstream)</div>` +
          lr.uplinks.map((u) => `<div class="lr-row"><span class="lr-pill up">UPLINK</span> <strong>${esc(u.interface)}</strong> → <code>${esc(u.target)}</code> <span class="muted">• ${esc(u.reason)}</span></div>`).join("") +
          `</div>`;
      }
      if (lr.downlinks.length) {
        roleHtml += `<div class="lr-section"><div class="lr-head down">↓ DOWNLINKS (LAN / Connected Nodes)</div>` +
          lr.downlinks.map((x) => `<div class="lr-row"><span class="lr-pill down">DOWNLINK</span> <strong>${esc(x.interface)}</strong> → <code>${esc(x.target)}</code> <span class="muted">• ${esc(x.reason)}</span></div>`).join("") +
          `</div>`;
      }
      if (lr.peers.length) {
        roleHtml += `<div class="lr-section"><div class="lr-head peer">⇄ PEER LINKS</div>` +
          lr.peers.map((p) => `<div class="lr-row"><span class="lr-pill peer">PEER</span> <strong>${esc(p.interface)}</strong> ↔ <code>${esc(p.target)}</code> <span class="muted">• ${esc(p.reason)}</span></div>`).join("") +
          `</div>`;
      }
      roleHtml += `</div>`;
    }
    body.innerHTML = roleHtml + table(["Name", "IP/Mask", "VRF", "Zone", "VLAN/State"],
      d.interfaces.map((i) => [i.name, i.ip ? `${i.ip}/${i.mask_len}` : "—", i.vrf, i.zone || "—", `${i.is_trunk ? "Trunk" : (i.vlan ? `V${i.vlan}` : "")} ${i.oper_up ? "UP" : "DOWN"}`]));
  } else if (tab === "routes") {
    let h = table(["Prefix", "Next-Hop / Tunnel", "Interface", "Proto", "AD"],
      d.routes.map((r) => [r.prefix, r.tunnel_name ? `tun:${r.tunnel_name}` : (r.next_hop || (r.is_blackhole ? "NULL0" : "connected")), r.interface || "—", r.protocol.toUpperCase(), r.admin_distance]));
    if (d.routing_neighbors && d.routing_neighbors.length) {
      h += `<h4 class="mt8">Routing Neighbors (BGP / OSPF / EIGRP / RIP / Static)</h4>` + table(["Proto", "Peer IP", "State", "Info"],
        d.routing_neighbors.map((n) => [
          n.protocol.toUpperCase(),
          n.peer_ip,
          `<span class="mini-pill ${n.is_up ? "up" : "down"}">${esc(n.state.toUpperCase())}</span>`,
          n.remote_as ? `AS ${n.remote_as} (${n.prefixes_received} pfx)` : (n.area ? `Area ${n.area}` : (n.track_object || n.note || "—")),
        ]), true);
    }
    if (d.traffic_patterns && d.traffic_patterns.length) {
      h += `<h4 class="mt8">Interface Traffic Patterns</h4>` + d.traffic_patterns.map((t) => `
        <div class="small" style="margin-bottom:6px">
          <strong>${esc(t.interface)}</strong> • RX ${t.rx_mbps} / TX ${t.tx_mbps} Mbps (${t.utilization_pct}% — <strong>${esc(t.pattern.toUpperCase())}</strong>)
          <div class="util-track"><div class="util-fill ${esc(t.pattern)}" style="width:${Math.min(100, t.utilization_pct)}%"></div></div>
        </div>
      `).join("");
    }
    body.innerHTML = h;
  } else if (tab === "pbr") {
    body.innerHTML = d.pbr_rules.length
      ? table(["Seq", "Name", "Src → Dst", "Proto/Port", "Action / Target"],
          d.pbr_rules.map((r) => [r.seq, r.name, `${r.src_cidrs.join(",")} → ${r.dst_cidrs.join(",")}`, `${r.protocol}/${r.dst_ports}`, r.set_tunnel || r.set_next_hop || r.action]))
      : `<p class="muted">No PBR / SD-WAN overlay steering rules on this device.</p>`;
  } else if (tab === "nat") {
    body.innerHTML = d.nat_rules.length
      ? table(["Seq", "Name", "Type", "Match", "Translate"],
          d.nat_rules.map((n) => [n.seq, n.name, n.nat_type.toUpperCase(), `${n.src_cidrs.join(",")} → ${n.dst_cidrs.join(",")}:${n.dst_ports}`, `${n.translated_src ? `src=${n.translated_src}` : ""} ${n.translated_dst ? `dst=${n.translated_dst}${n.translated_port ? ":" + n.translated_port : ""}` : ""}`]))
      : `<p class="muted">No NAT rules configured on this device.</p>`;
  } else if (tab === "policies") {
    body.innerHTML = d.policies.length
      ? table(["Seq", "Name", "Zones", "Match", "Action"],
          d.policies.map((p) => [p.seq, p.name, `${p.src_zone || "any"}→${p.dst_zone || "any"}`, `${p.src_cidrs.join(",")} → ${p.dst_cidrs.join(",")} ${p.protocol}/${p.dst_ports}`, `<span class="mini-pill ${p.action === "allow" ? "allow" : "deny"}">${esc(p.action.toUpperCase())}</span>`]), true)
      : `<p class="muted">No explicit policies/ACLs (default action: <strong>${esc(d.default_policy_action.toUpperCase())}</strong>).</p>`;
  } else if (tab === "lb") {
    const devVips = (state.topology.vips || []).filter((v) => v.owner_device_id === d.id);
    if (!devVips.length && !d.lb_pools.length && !d.gtm_wide_ips.length && !d.apm_profiles.length && !d.asm_policies.length) {
      body.innerHTML = `<p class="muted">No F5 LTM/GTM/APM/ASM objects or Firewall VIPs on this device.</p>`;
      return;
    }
    let h = "";
    if (d.f5_modules && d.f5_modules.length) {
      h += `<div class="f5-badge-row">${d.f5_modules.map((m) => `<span class="mod-chip ${m.toLowerCase()}">${esc(m)} ENABLED</span>`).join("")}</div>`;
    }
    if (d.gtm_wide_ips && d.gtm_wide_ips.length) {
      h += `<h4>GTM / DNS Wide IPs (${d.gtm_wide_ips.length})</h4>` + table(["FQDN", "Method / TTL", "Status", "DC Members"],
        d.gtm_wide_ips.map((w) => [w.name, `${w.lb_method} (${w.ttl}s)`, `<span class="mini-pill ${w.status === "available" ? "up" : "down"}">${esc(w.status.toUpperCase())}</span>`, w.members.map((m) => `${m.dc}:${m.ip} (${m.status})`).join(", ")]), true);
    }
    if (devVips.length) {
      h += `<h4 class="mt8">LTM / Firewall VIPs (${devVips.length})</h4>` + table(["Name", "VIP:Port", "Health", "Attached Modules"],
        devVips.map((v) => {
          const mods = [v.gtm_wide_ip ? "GTM" : "", v.apm_profile ? "APM" : "", v.asm_policy ? "ASM" : "", (v.irules || []).length ? `${v.irules.length} iRule` : ""].filter(Boolean).join(", ");
          return [v.name, `${v.vip_ip}:${v.port}`, `<span class="mini-pill ${v.health === "up" ? "up" : "down"}">${esc(v.health.toUpperCase())}</span>`, mods || (v.pool_name || v.vip_type)];
        }), true);
    }
    if (d.lb_pools.length) {
      h += `<h4 class="mt8">LTM Pools &amp; Members</h4>` + table(["Pool", "Method", "Members"],
        d.lb_pools.map((p) => [p.name, p.lb_method, p.members.map((m) => `${m.ip}:${m.port} (${m.status.toUpperCase()})`).join(", ")]));
    }
    if (d.apm_profiles && d.apm_profiles.length) {
      h += `<h4 class="mt8">APM Access Profiles (${d.apm_profiles.length})</h4>` + table(["Profile", "Auth / MFA", "Lease / Split", "Resource ACLs"],
        d.apm_profiles.map((a) => [a.name, `${a.auth_method}${a.mfa_enabled ? " + MFA" : ""}`, `${a.lease_pool || "—"} | ${(a.split_tunnel_cidrs || []).join(",")}`, (a.allowed_resources || []).map((r) => `${r.action.toUpperCase()} :${r.port} (${r.dst_cidr})`).join("; ")]));
    }
    if (d.asm_policies && d.asm_policies.length) {
      h += `<h4 class="mt8">ASM / AWAF Security Policies (${d.asm_policies.length})</h4>` + table(["Policy", "Mode", "Protections", "Blocked IPs / Score"],
        d.asm_policies.map((p) => [p.name, `<span class="mini-pill ${p.enforcement_mode === "blocking" ? "deny" : "info"}">${esc(p.enforcement_mode.toUpperCase())}</span>`, `${p.bot_defense ? "BotDef " : ""}${p.ip_intelligence ? "IP-Intel " : ""}${(p.signature_sets || []).slice(0, 2).join(", ")}`, `${(p.blocked_ips || []).join(", ") || "none"} (Score ${p.learning_score}%, ${p.violation_count} hits)`]), true);
    }
    body.innerHTML = h;
  } else if (tab === "vpn") {
    body.innerHTML = d.vpn_tunnels.length
      ? table(["Tunnel", "Type", "Peer", "Selectors", "Status"],
          d.vpn_tunnels.map((t) => [t.name, t.overlay_type, t.peer_ip || t.peer_device_id || "—", `L:${t.local_selectors.join(",")} R:${t.remote_selectors.join(",")}`, `<span class="mini-pill ${t.status === "up" ? "up" : "down"}">${esc(t.status.toUpperCase())}</span>`]), true)
      : `<p class="muted">No VPN or SD-WAN tunnels on this device.</p>`;
  } else if (tab === "l2") {
    let h = "";
    if (d.vlans.length) h += `<h4>VLANs (${d.vlans.length})</h4>` + table(["ID", "Name", "Status"], d.vlans.map((v) => [v.vlan_id, v.name, v.status]));
    if (d.arp_table.length) h += `<h4 class="mt8">ARP Table (${d.arp_table.length})</h4>` + table(["IP", "MAC", "Interface"], d.arp_table.map((a) => [a.ip, a.mac, a.interface || "—"]));
    if (d.mac_table.length) {
      h += `<h4 class="mt8">MAC Learning Table (${d.mac_table.length})</h4>` + table(["MAC", "VLAN", "Port", "IP (ARP)"],
        d.mac_table.map((m) => {
          const vname = d.vlans.find((v) => v.vlan_id === m.vlan)?.name;
          const ipHit = d.arp_table.find((a) => a.mac.replace(/[^0-9a-f]/gi, "").toLowerCase() === m.mac.replace(/[^0-9a-f]/gi, "").toLowerCase())?.ip;
          return [m.mac, `${m.vlan}${vname ? ` (${vname})` : ""}`, m.interface, ipHit || "—"];
        }));
    }
    if (d.neighbors.length) h += `<h4 class="mt8">LLDP / CDP Neighbors</h4>` + table(["Local IF", "Remote Device", "Remote IF", "Proto"], d.neighbors.map((n) => [n.local_interface, n.remote_device, n.remote_interface || "—", n.protocol.toUpperCase()]));
    body.innerHTML = h || `<p class="muted">No L2 VLAN, ARP, MAC, or LLDP/CDP neighbor entries.</p>`;
  } else if (tab === "raw") {
    const entries = Object.entries(d.raw_outputs || {});
    body.innerHTML = entries.length
      ? entries.map(([k, v]) => `<h4>${esc(k)}</h4><div class="cli-box">${esc(v)}</div>`).join("")
      : `<p class="muted">No raw CLI outputs attached (${esc(d.source_type)}).</p>`;
  }
}

function table(headers, rows, allowHtmlAny = false) {
  return `<table class="data-table"><thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows
    .map((r) => `<tr>${r.map((c) => `<td>${allowHtmlAny && String(c).startsWith("<span") ? c : esc(c)}</td>`).join("")}</tr>`)
    .join("")}</tbody></table>`;
}

// ---------- Credentials Modal ----------
async function openCredsModal() {
  document.getElementById("credsModal").classList.remove("hidden");
  await refreshCredsList();
}

async function refreshCredsList() {
  const list = document.getElementById("credsList");
  const creds = await api("/api/credentials");
  if (!creds.length) {
    list.innerHTML = `<div class="empty-state">No live devices saved yet. Add SSH or REST API credentials on the left to pull real routing, NAT, PBR, policy, VIP, MAC, ARP, and tunnel data.</div>`;
    return;
  }
  list.innerHTML = creds.map((c) => `
    <div class="cred-item">
      <div class="cred-item-head">
        <strong>${esc(c.hostname)}</strong>
        <span class="mini-pill ${c.last_status === "success" ? "up" : c.last_status === "error" ? "down" : "info"}">${esc(c.last_status.toUpperCase())}</span>
      </div>
      <div class="muted small">${esc(c.company || "Default")} • ${esc(vendorLabel(c.vendor))} • ${esc(c.mgmt_ip)}:${c.port} (${esc(c.transport.toUpperCase())}) • Poll: ${c.poll_interval_sec ?? 300}s • ${c.persist_credentials ? "Encrypted" : "Session-only"}${c.last_pull_duration_ms != null ? ` • ⏱ ${c.last_pull_duration_ms} ms` : ""}</div>
      ${c.last_error ? `<div class="small" style="color:#fca5a5;margin-top:4px">${esc(c.last_error)}</div>` : ""}
      <div class="cred-item-actions">
        <button class="btn btn-accent small" data-pull="${esc(c.id)}">⚡ Pull Now</button>
        <button class="btn btn-ghost small" data-del="${esc(c.id)}">Remove</button>
      </div>
    </div>
  `).join("");

  list.querySelectorAll("[data-pull]").forEach((b) => {
    b.onclick = async () => {
      b.disabled = true;
      b.textContent = "Pulling...";
      try {
        const res = await api(`/api/credentials/${b.dataset.pull}/pull`, { method: "POST" });
        toast(`Device pulled in ${res.duration_ms ?? "?"} ms & diagram updated!`, "success");
        await loadTopology();
        // Keep existing dragged node positions & viewport unchanged!
      } catch (err) {
        toast(`Pull failed: ${err.message}`, "error");
      } finally {
        refreshCredsList();
      }
    };
  });
  list.querySelectorAll("[data-del]").forEach((b) => {
    b.onclick = async () => {
      await api(`/api/credentials/${b.dataset.del}`, { method: "DELETE" });
      refreshCredsList();
    };
  });
}

// ---------- Dedicated Add Device Dashboard ----------
function openAddDeviceDashboard(tab = "discovered", prefillDisc = null) {
  document.getElementById("addDeviceModal").classList.remove("hidden");
  state.addDashTab = tab;
  if (prefillDisc) {
    document.getElementById("qaHostname").value = (prefillDisc.hostname || "").replace(/^(GW|Peer|MAC)\s+/i, "").replace(/[^a-zA-Z0-9._-]/g, "-");
    document.getElementById("qaMgmtIp").value = prefillDisc.ip || "";
    const roleMap = { router: "router", switch: "switch", firewall: "firewall", server: "switch" };
    document.getElementById("qaRoleSelect").value = roleMap[prefillDisc.role_hint] || "router";
    const banner = document.getElementById("quickAddBanner");
    banner.innerHTML = `Pre-filled from auto-discovered neighbor <strong>${esc(prefillDisc.hostname)}</strong> (${esc((prefillDisc.sources || []).join(", "))})${prefillDisc.mac ? ` • MAC ${esc(prefillDisc.mac)}` : ""}${prefillDisc.vendor_hint ? ` • ${esc(prefillDisc.vendor_hint)}` : ""}. Add credentials &amp; click <strong>Save &amp; Poll Now</strong>!`;
    banner.classList.remove("hidden");
  } else if (tab === "quick") {
    document.getElementById("quickAddBanner").classList.add("hidden");
  }
  syncAddDashTabs();
  renderAddDashKpis();
  renderDiscoveredTable();
}

function syncAddDashTabs() {
  document.querySelectorAll("#addDashTabs .mode-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.adtab === state.addDashTab);
  });
  document.getElementById("addDashDiscovered").classList.toggle("hidden", state.addDashTab !== "discovered");
  document.getElementById("addDashQuick").classList.toggle("hidden", state.addDashTab !== "quick");
  document.getElementById("addDashMethods").classList.toggle("hidden", state.addDashTab !== "methods");
}

function renderAddDashKpis() {
  const managed = (state.topology.devices || []).length;
  const disc = state.topology.discovered_nodes || [];
  const withIp = disc.filter((d) => !!d.ip).length;
  const l2Only = disc.length - withIp;
  document.getElementById("addDashKpis").innerHTML = `
    <div class="kpi-card ok"><div class="kpi-label">Managed Devices</div><div class="kpi-val">${managed}</div></div>
    <div class="kpi-card"><div class="kpi-label">Auto-Discovered Neighbors</div><div class="kpi-val">${disc.length}</div></div>
    <div class="kpi-card warn"><div class="kpi-label">With IP (Ready to Poll)</div><div class="kpi-val">${withIp}</div></div>
    <div class="kpi-card"><div class="kpi-label">L2 / MAC Only</div><div class="kpi-val">${l2Only}</div></div>
  `;
}

function srcChipClass(src) {
  const s = (src || "").toLowerCase();
  if (s.includes("lldp")) return "lldp";
  if (s.includes("cdp")) return "cdp";
  if (s.includes("bgp")) return "bgp";
  if (s.includes("ospf")) return "ospf";
  if (s.includes("eigrp")) return "eigrp";
  if (s.includes("rip")) return "rip";
  if (s.includes("arp")) return "arp";
  if (s.includes("mac")) return "mac";
  return "";
}

function renderDiscoveredTable() {
  const wrap = document.getElementById("discTableWrap");
  const q = (document.getElementById("discFilterInput")?.value || "").trim().toLowerCase();
  const all = state.topology.discovered_nodes || [];
  const list = all.filter((d) => {
    if (!q) return true;
    const blob = `${d.hostname} ${d.ip} ${d.mac} ${d.vendor_hint} ${(d.sources || []).join(" ")} ${(d.discovered_from || []).join(" ")}`.toLowerCase();
    return blob.includes(q);
  });
  const lbl = document.getElementById("discCountLabel");
  if (lbl) lbl.textContent = `Showing ${list.length} of ${all.length} unmanaged neighbors`;
  if (!list.length) {
    wrap.innerHTML = `<div class="empty-state">${all.length ? "No discovered neighbors match your filter." : "No unmanaged neighbors discovered yet. Poll or import a device with routes, ARP, MAC, or LLDP/CDP tables to auto-learn connected devices."}</div>`;
    return;
  }
  wrap.innerHTML = `<table class="data-table"><thead><tr><th>Neighbor</th><th>IP / MAC</th><th>OUI / Hint</th><th>Learned Via</th><th>Connected To</th><th>Action</th></tr></thead><tbody>${
    list.map((d, idx) => `
      <tr>
        <td><strong>${esc(d.hostname)}</strong>${d.status === "down" ? ' <span class="mini-pill down">DOWN</span>' : ""}</td>
        <td>${d.ip ? `<strong>${esc(d.ip)}</strong>` : "—"}${d.mac ? `<br/><span class="muted">${esc(d.mac)}</span>` : ""}${d.vlan != null ? `<br/><span class="muted">VLAN ${esc(d.vlan)}</span>` : ""}</td>
        <td class="muted">${esc(d.vendor_hint || "—")}</td>
        <td>${(d.sources || []).map((s) => `<span class="src-chip ${srcChipClass(s)}">${esc(s)}</span>`).join("")}</td>
        <td class="muted">${(d.discovered_from || []).map((f) => esc(f)).join("<br/>")}</td>
        <td><button type="button" class="btn btn-accent small" data-onboard-idx="${idx}">+ Onboard</button></td>
      </tr>
    `).join("")
  }</tbody></table>`;
  wrap.querySelectorAll("[data-onboard-idx]").forEach((btn) => {
    btn.onclick = () => openAddDeviceDashboard("quick", list[parseInt(btn.dataset.onboardIdx, 10)]);
  });
}

// ---------- Dedicated All Devices & Companies Dashboard ----------
function isDemoDevice(d) {
  return d.source_type === "sample" || String(d.company || "").toLowerCase() === "demo";
}

async function openAllDevicesDashboard() {
  document.getElementById("allDevicesModal").classList.remove("hidden");
  await renderAllDevicesDashboard();
}

async function renderAllDevicesDashboard() {
  let devs = state.topology.devices || [];
  let vipsAll = state.topology.vips || [];
  if (state.allDevLabScope === "all") {
    const allTopo = await api("/api/topology");
    devs = allTopo.devices || [];
    vipsAll = allTopo.vips || [];
  }
  const demoCnt = devs.filter(isDemoDevice).length;
  const liveCnt = devs.filter((d) => d.source_type === "live_ssh" || d.source_type === "live_api").length;
  const companies = Array.from(new Set(devs.map((d) => d.company || "Default"))).sort((a, b) => a.localeCompare(b));
  const onlineCnt = devs.filter((d) => d.status !== "offline" && d.status !== "down").length;

  document.getElementById("allDevKpis").innerHTML = `
    <div class="kpi-card"><div class="kpi-label">Total Devices</div><div class="kpi-val">${devs.length}</div></div>
    <div class="kpi-card warn"><div class="kpi-label">Demo Lab</div><div class="kpi-val">${demoCnt}</div></div>
    <div class="kpi-card ok"><div class="kpi-label">Live Managed</div><div class="kpi-val">${liveCnt}</div></div>
    <div class="kpi-card"><div class="kpi-label">Companies</div><div class="kpi-val">${companies.length}</div></div>
    <div class="kpi-card ${onlineCnt < devs.length ? "crit" : "ok"}"><div class="kpi-label">Online</div><div class="kpi-val">${onlineCnt}/${devs.length}</div></div>
  `;

  // Populate Company dropdown preserving current selection
  const compSel = document.getElementById("allDevCompanyFilter");
  const prevComp = state.allDevCompanyFilter;
  compSel.innerHTML = `<option value="all">All Companies (${companies.length})</option>` +
    companies.map((c) => `<option value="${esc(c)}">${esc(c)} (${devs.filter((d) => (d.company || "Default") === c).length})</option>`).join("");
  if (prevComp !== "all" && companies.includes(prevComp)) compSel.value = prevComp;
  else { compSel.value = "all"; state.allDevCompanyFilter = "all"; }

  const q = (document.getElementById("allDevSearch")?.value || "").trim().toLowerCase();
  const filtered = devs.filter((d) => {
    if (state.allDevSourceFilter === "demo" && !isDemoDevice(d)) return false;
    if (state.allDevSourceFilter === "live" && d.source_type !== "live_ssh" && d.source_type !== "live_api") return false;
    if (state.allDevSourceFilter === "offline_import" && d.source_type !== "offline_import") return false;
    if (state.allDevCompanyFilter !== "all" && (d.company || "Default") !== state.allDevCompanyFilter) return false;
    if (q) {
      const blob = `${d.hostname} ${d.company || ""} ${d.mgmt_ip || ""} ${d.vendor} ${d.role} ${d.site || ""} ${d.source_type}`.toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });

  const wrap = document.getElementById("allDevTableWrap");
  if (!filtered.length) {
    wrap.innerHTML = `<div class="empty-state">No devices match your filter. Click <strong>+ Add Device</strong> to onboard a device or <strong>Load Demo</strong> to load the sample lab.</div>`;
    return;
  }
  const vipsByOwner = new Map();
  for (const v of vipsAll) {
    vipsByOwner.set(v.owner_device_id, (vipsByOwner.get(v.owner_device_id) || 0) + 1);
  }
  wrap.innerHTML = `<table class="data-table"><thead><tr><th>Device</th><th>Company</th><th>Type</th><th>Vendor / Role</th><th>Mgmt IP / Site</th><th>Objects</th><th>Status / Pull</th><th>Actions</th></tr></thead><tbody>${
    filtered.map((d) => {
      const demo = isDemoDevice(d);
      const comp = d.company || (demo ? "Demo" : "Default");
      const srcBadge = demo
        ? `<span class="mini-pill info" style="background:rgba(167,139,250,0.18);color:#ddd6fe">DEMO</span>`
        : d.source_type === "offline_import"
          ? `<span class="mini-pill info">OFFLINE</span>`
          : `<span class="mini-pill up">${esc(d.source_type.replace("live_", "LIVE ").toUpperCase())}</span>`;
      const isDown = d.status === "offline" || d.status === "down";
      return `
        <tr>
          <td><strong>${esc(d.hostname)}</strong></td>
          <td><span class="company-chip ${demo ? "demo" : ""}">${esc(comp)} <button type="button" class="company-edit-btn" data-edit-comp="${esc(d.id)}" data-cur-comp="${esc(comp)}" title="Edit company name">✎</button></span></td>
          <td>${srcBadge}</td>
          <td>${esc(vendorLabel(d.vendor))}<br/><span class="muted">${esc(d.role.replace("_", " "))}</span></td>
          <td>${esc(d.mgmt_ip || "—")}<br/><span class="muted">${esc(d.site || "—")}</span></td>
          <td class="muted">${d.interfaces.length} IF • ${d.routes.length} RT • ${vipsByOwner.get(d.id) || 0} VIP • ${d.policies.length} Pol</td>
          <td><span class="mini-pill ${isDown ? "down" : "up"}">${isDown ? "DOWN" : "UP"}</span>${d.last_pull_duration_ms != null ? `<br/><span class="muted">${d.last_pull_duration_ms} ms</span>` : ""}</td>
          <td style="white-space:nowrap">
            <button type="button" class="btn btn-accent small" data-ad-poll="${esc(d.id)}" title="Poll device without moving it">↻</button>
            <button type="button" class="btn btn-secondary small" data-ad-insp="${esc(d.id)}">Inspect</button>
            <button type="button" class="btn btn-ghost small" data-ad-del="${esc(d.id)}" title="Delete device">🗑</button>
          </td>
        </tr>
      `;
    }).join("")
  }</tbody></table>`;

  wrap.querySelectorAll("[data-edit-comp]").forEach((btn) => {
    btn.onclick = async () => {
      const next = window.prompt("Enter Company / Organization Name (use 'Demo' for lab):", btn.dataset.curComp || "Default");
      if (next === null) return;
      try {
        await api(`/api/devices/${encodeURIComponent(btn.dataset.editComp)}/company`, {
          method: "PATCH",
          body: JSON.stringify({ company: next.trim() || "Default" }),
        });
        toast(`Updated company to '${next.trim() || "Default"}'`, "success");
        await loadTopology();
        renderAllDevicesDashboard();
      } catch (err) {
        toast(`Update failed: ${err.message}`, "error");
      }
    };
  });
  wrap.querySelectorAll("[data-ad-poll]").forEach((btn) => {
    btn.onclick = async () => {
      btn.disabled = true;
      btn.textContent = "…";
      try {
        const res = await api(`/api/devices/${encodeURIComponent(btn.dataset.adPoll)}/poll`, { method: "POST" });
        toast(`Polled ${res.device.hostname} in ${res.duration_ms ?? "?"} ms`, "success");
        await loadTopology();
        renderAllDevicesDashboard();
      } catch (err) {
        toast(`Poll failed: ${err.message}`, "error");
        btn.disabled = false;
        btn.textContent = "↻";
      }
    };
  });
  wrap.querySelectorAll("[data-ad-insp]").forEach((btn) => {
    btn.onclick = () => {
      document.getElementById("allDevicesModal").classList.add("hidden");
      openInspector(btn.dataset.adInsp);
    };
  });
  wrap.querySelectorAll("[data-ad-del]").forEach((btn) => {
    btn.onclick = async () => {
      await api(`/api/devices/${encodeURIComponent(btn.dataset.adDel)}`, { method: "DELETE" });
      toast("Device removed", "info");
      await loadTopology();
      renderAllDevicesDashboard();
    };
  });
}

// ---------- Event Listeners ----------
document.getElementById("traceForm").addEventListener("submit", runTrace);
document.getElementById("btnOpenAllDevices").onclick = openAllDevicesDashboard;
document.getElementById("allDevLabScope").onchange = (e) => { state.allDevLabScope = e.target.value; renderAllDevicesDashboard(); };
document.getElementById("labSelect").onchange = async (e) => {
  state.activeLabId = e.target.value;
  localStorage.setItem("netflow_active_lab", state.activeLabId);
  state.traceResult = null;
  state.selectedDeviceId = null;
  state.selectedVipId = null;
  document.getElementById("inspectorDrawer").classList.add("hidden");
  await loadTopology();
  fitView();
};
document.getElementById("btnNewLab").onclick = () => {
  document.getElementById("newLabName").value = "";
  document.getElementById("newLabCompany").value = "Default";
  document.getElementById("newLabDesc").value = "";
  document.getElementById("newLabModal").classList.remove("hidden");
  setTimeout(() => document.getElementById("newLabName").focus(), 50);
};
document.getElementById("btnDeleteLab").onclick = async () => {
  const cur = activeLabObj();
  if (!cur || cur.is_sample) return;
  if (!window.confirm(`Delete lab "${cur.name}" and all ${cur.device_count} device(s) inside it?`)) return;
  try {
    await api(`/api/labs/${encodeURIComponent(cur.id)}`, { method: "DELETE" });
    state.activeLabId = "sample";
    localStorage.setItem("netflow_active_lab", "sample");
    toast(`Deleted lab "${cur.name}"`, "info");
    await loadTopology();
    fitView();
  } catch (err) {
    toast(`Delete failed: ${err.message}`, "error");
  }
};
document.getElementById("newLabForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const lab = await api("/api/labs", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("newLabName").value.trim(),
        company: document.getElementById("newLabCompany").value.trim() || "Default",
        description: document.getElementById("newLabDesc").value.trim(),
      }),
    });
    document.getElementById("newLabModal").classList.add("hidden");
    state.activeLabId = lab.id;
    localStorage.setItem("netflow_active_lab", lab.id);
    state.traceResult = null;
    state.selectedDeviceId = null;
    document.getElementById("inspectorDrawer").classList.add("hidden");
    toast(`Created blank lab "${lab.name}" — ready for your devices!`, "success");
    await loadTopology();
    fitView();
  } catch (err) {
    toast(`Create lab failed: ${err.message}`, "error");
  }
});
document.getElementById("btnEmptyAddDevice").onclick = () => openAddDeviceDashboard("quick");
document.getElementById("btnEmptyCsv").onclick = () => {
  openCredsModal();
  document.querySelector('.mode-tab[data-credmode="csv"]')?.click();
};
document.getElementById("btnEmptyImport").onclick = () => document.getElementById("importModal").classList.remove("hidden");
document.getElementById("allDevCompanyFilter").onchange = (e) => { state.allDevCompanyFilter = e.target.value; renderAllDevicesDashboard(); };
document.getElementById("allDevSearch").addEventListener("input", renderAllDevicesDashboard);
document.querySelectorAll("#allDevSourceFilters .pill").forEach((p) => {
  p.onclick = () => {
    document.querySelectorAll("#allDevSourceFilters .pill").forEach((x) => x.classList.remove("active"));
    p.classList.add("active");
    state.allDevSourceFilter = p.dataset.srcfilter;
    renderAllDevicesDashboard();
  };
});
document.getElementById("btnAllDevAdd").onclick = () => {
  document.getElementById("allDevicesModal").classList.add("hidden");
  openAddDeviceDashboard("quick");
};
document.getElementById("btnAllDevLoadDemo").onclick = async () => {
  await api(`/api/topology/load-sample?replace=false&lab_id=${encodeURIComponent(state.activeLabId)}`, { method: "POST" });
  toast("Demo lab devices loaded under Company: Demo", "success");
  await loadTopology();
  renderAllDevicesDashboard();
};
document.getElementById("btnAllDevRemoveDemo").onclick = async () => {
  await api(`/api/topology/clear?only_sample=true&lab_id=${encodeURIComponent(state.activeLabId)}`, { method: "POST" });
  toast("Removed all Demo lab devices (live devices kept)", "info");
  await loadTopology();
  renderAllDevicesDashboard();
};
document.getElementById("btnOpenAddDevice").onclick = () => openAddDeviceDashboard("discovered");
document.getElementById("btnOpenHealth").onclick = openHealthModal;
document.getElementById("btnOpenCreds").onclick = openCredsModal;
document.getElementById("btnOpenImport").onclick = () => document.getElementById("importModal").classList.remove("hidden");
document.getElementById("credVendorSelect").onchange = updateVendorHints;
document.getElementById("importVendorSelect").onchange = updateVendorHints;
document.getElementById("credTransport").onchange = (e) => {
  document.getElementById("credPort").value = e.target.value === "rest_api" ? "443" : "22";
};
document.getElementById("qaTransport").onchange = (e) => {
  document.getElementById("qaPort").value = e.target.value === "rest_api" ? "443" : "22";
};
document.getElementById("discFilterInput").addEventListener("input", renderDiscoveredTable);
document.querySelectorAll("#addDashTabs .mode-tab").forEach((b) => {
  b.onclick = () => { state.addDashTab = b.dataset.adtab; syncAddDashTabs(); };
});
document.getElementById("btnDashLaunchCsv").onclick = () => {
  document.getElementById("addDeviceModal").classList.add("hidden");
  openCredsModal();
  document.querySelector('.mode-tab[data-credmode="csv"]')?.click();
};
document.getElementById("btnDashLaunchOffline").onclick = () => {
  document.getElementById("addDeviceModal").classList.add("hidden");
  document.getElementById("importModal").classList.remove("hidden");
};
document.querySelectorAll("#quickAddForm button[data-qa-mode]").forEach((b) => {
  b.addEventListener("click", () => { state.quickAddSubmitMode = b.dataset.qaMode; });
});
document.getElementById("quickAddForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const payload = {
    hostname: fd.get("hostname"),
    mgmt_ip: fd.get("mgmt_ip"),
    vendor: fd.get("vendor"),
    role: fd.get("role"),
    company: fd.get("company") || "Default",
    lab_id: state.activeLabId,
    site: fd.get("site") || "Main",
    transport: fd.get("transport"),
    port: parseInt(fd.get("port") || "22", 10),
    username: fd.get("username") || "",
    password: fd.get("password") || "",
    enable_secret: fd.get("enable_secret") || "",
    api_token: fd.get("api_token") || "",
    poll_interval_sec: Math.max(10, parseInt(fd.get("poll_interval_sec") || "300", 10)),
    persist_credentials: e.target.querySelector("[name=persist_credentials]").checked,
  };
  try {
    const saved = await api("/api/credentials", { method: "POST", body: JSON.stringify(payload) });
    if (state.quickAddSubmitMode === "poll") {
      toast(`Saved ${saved.hostname} — polling live now...`, "info");
      const polled = await api(`/api/credentials/${saved.id}/pull`, { method: "POST" });
      toast(`Onboarded & pulled ${saved.hostname} in ${polled.duration_ms ?? "?"} ms (${polled.device.interfaces.length} intf, ${polled.device.routes.length} routes)!`, "success");
    } else {
      toast(`Saved ${saved.hostname} securely`, "success");
    }
    e.target.reset();
    document.getElementById("qaPort").value = "22";
    document.getElementById("qaCompany").value = "Default";
    document.getElementById("quickAddBanner").classList.add("hidden");
    await loadTopology();
    renderAddDashKpis();
    renderDiscoveredTable();
  } catch (err) {
    toast(`Failed: ${err.message}`, "error");
  }
});

document.querySelectorAll("[data-close]").forEach((b) => {
  b.onclick = () => document.getElementById(b.dataset.close).classList.add("hidden");
});
document.querySelectorAll(".modal").forEach((m) => {
  m.addEventListener("click", (e) => {
    if (e.target === m) m.classList.add("hidden");
  });
});

document.getElementById("btnCloseInspector").onclick = () => {
  state.selectedDeviceId = null;
  state.selectedVipId = null;
  document.getElementById("inspectorDrawer").classList.add("hidden");
  renderTopology();
};
document.getElementById("btnPollInspectorDevice").onclick = async () => {
  if (!state.selectedDeviceId) return;
  const btn = document.getElementById("btnPollInspectorDevice");
  btn.disabled = true;
  btn.textContent = "Polling…";
  try {
    const res = await api(`/api/devices/${encodeURIComponent(state.selectedDeviceId)}/poll`, { method: "POST" });
    toast(`Polled ${res.device.hostname} in ${res.duration_ms ?? "?"} ms (${res.device.interfaces.length} intf, ${res.device.routes.length} routes)`, "success");
    await loadTopology();
    openInspector(state.selectedDeviceId);
  } catch (err) {
    toast(`Poll failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "↻ Poll Now";
  }
};
document.getElementById("btnDeleteDevice").onclick = async () => {
  if (!state.selectedDeviceId) return;
  await api(`/api/devices/${encodeURIComponent(state.selectedDeviceId)}`, { method: "DELETE" });
  state.selectedDeviceId = null;
  document.getElementById("inspectorDrawer").classList.add("hidden");
  toast("Device removed", "info");
  await loadTopology();
};
document.querySelectorAll("#inspTabs .tab").forEach((t) => {
  t.onclick = () => {
    document.querySelectorAll("#inspTabs .tab").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    state.inspectorTab = t.dataset.tab;
    const d = state.topology.devices.find((x) => x.id === state.selectedDeviceId);
    if (d) renderInspectorBody(d);
  };
});

document.querySelectorAll(".layer-pills .pill[data-layer]").forEach((p) => {
  p.onclick = () => {
    document.querySelectorAll(".layer-pills .pill[data-layer]").forEach((x) => x.classList.remove("active"));
    p.classList.add("active");
    state.layer = p.dataset.layer;
    renderTopology();
  };
});

document.getElementById("btnToggleVips").onclick = (e) => {
  state.showVipNodes = !state.showVipNodes;
  e.target.textContent = `Show VIP Nodes: ${state.showVipNodes ? "ON" : "OFF"}`;
  renderTopology();
};

document.getElementById("btnToggleUnmappedGw").onclick = (e) => {
  state.showUnmappedGateways = !state.showUnmappedGateways;
  const gc = (state.topology.discovered_nodes || []).filter((d) => d.is_gateway).length;
  e.target.classList.toggle("active", state.showUnmappedGateways);
  e.target.textContent = `Unmapped GW${gc ? ` (${gc})` : ""}: ${state.showUnmappedGateways ? "ON" : "OFF"}`;
  renderTopology();
};

document.getElementById("btnToggleDiscovered").onclick = (e) => {
  state.showDiscovered = !state.showDiscovered;
  const dc = (state.topology.discovered_nodes || []).length;
  e.target.classList.toggle("active", state.showDiscovered);
  e.target.textContent = `Auto-Discover${dc ? ` (${dc})` : ""}: ${state.showDiscovered ? "ON" : "OFF"}`;
  renderTopology();
};

document.getElementById("btnToggleSites").onclick = (e) => {
  state.groupBySite = !state.groupBySite;
  e.target.textContent = `Group Sites: ${state.groupBySite ? "ON" : "OFF"}`;
  renderTopology();
};

document.getElementById("btnZoomIn").onclick = () => { state.view.scale = Math.min(2.4, state.view.scale * 1.18); applyTransform(); };
document.getElementById("btnZoomOut").onclick = () => { state.view.scale = Math.max(0.35, state.view.scale * 0.85); applyTransform(); };
document.getElementById("btnFitView").onclick = fitView;

document.getElementById("btnClearTrace").onclick = () => {
  state.traceResult = null;
  state.selectedDeviceId = null;
  state.selectedVipId = null;
  document.getElementById("traceOutput").innerHTML = `<div class="empty-state"><p>Trace cleared. Enter source & destination IPs or click a scenario.</p></div>`;
  renderTopology();
};

document.getElementById("btnReloadSample").onclick = async () => {
  await api(`/api/topology/load-sample?replace=true&lab_id=${encodeURIComponent(state.activeLabId)}`, { method: "POST" });
  state.traceResult = null;
  toast("Loaded 9-device multi-vendor lab topology", "success");
  await loadTopology();
  fitView();
};

document.getElementById("credForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const payload = {
    hostname: fd.get("hostname"),
    mgmt_ip: fd.get("mgmt_ip"),
    vendor: fd.get("vendor"),
    role: fd.get("role"),
    company: fd.get("company") || "Default",
    lab_id: state.activeLabId,
    site: fd.get("site"),
    transport: fd.get("transport"),
    port: parseInt(fd.get("port") || "22", 10),
    username: fd.get("username") || "",
    password: fd.get("password") || "",
    enable_secret: fd.get("enable_secret") || "",
    api_token: fd.get("api_token") || "",
    poll_interval_sec: Math.max(10, parseInt(fd.get("poll_interval_sec") || "300", 10)),
    persist_credentials: e.target.querySelector("[name=persist_credentials]").checked,
  };
  try {
    await api("/api/credentials", { method: "POST", body: JSON.stringify(payload) });
    e.target.reset();
    document.getElementById("credPort").value = "22";
    toast("Credential profile saved securely", "success");
    await refreshCredsList();
  } catch (err) {
    toast(`Save failed: ${err.message}`, "error");
  }
});

document.getElementById("btnPullAll").onclick = async () => {
  try {
    const res = await api("/api/credentials/pull-all", { method: "POST" });
    const ok = res.results.filter((r) => r.status === "success").length;
    const fail = res.results.length - ok;
    toast(`Pulled ${ok} device(s) in ${res.total_duration_ms ?? "?"} ms${fail ? `, ${fail} failed` : ""}`, fail ? "error" : "success");
    await loadTopology();
    await refreshCredsList();
    // Keep existing dragged node positions & viewport unchanged!
  } catch (err) {
    toast(`Pull all failed: ${err.message}`, "error");
  }
};

// Single Device vs Bulk CSV Import tabs inside Devices modal
document.querySelectorAll(".mode-tab[data-credmode]").forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll(".mode-tab[data-credmode]").forEach((x) => x.classList.remove("active"));
    btn.classList.add("active");
    const isCsv = btn.dataset.credmode === "csv";
    document.getElementById("credForm").classList.toggle("hidden", isCsv);
    document.getElementById("csvCredForm").classList.toggle("hidden", !isCsv);
  };
});

function updateCsvPreviewCount(text) {
  const lines = (text || "").split(/\r?\n/).filter((ln) => ln.trim() && !ln.trim().startsWith("#"));
  const info = document.getElementById("csvPreviewInfo");
  if (lines.length >= 2) {
    info.textContent = `Ready to import ${lines.length - 1} device row(s) (header detected).`;
  } else if (lines.length === 1) {
    info.textContent = "Header detected — add at least 1 device row.";
  } else {
    info.textContent = "";
  }
}

document.getElementById("csvFileInput").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const text = await file.text();
  document.getElementById("csvPasteInput").value = text;
  document.getElementById("csvDropLabel").innerHTML = `Selected: <strong>${esc(file.name)}</strong>`;
  updateCsvPreviewCount(text);
});

document.getElementById("csvPasteInput").addEventListener("input", (e) => {
  updateCsvPreviewCount(e.target.value);
});

document.getElementById("csvCredForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = document.getElementById("csvPasteInput").value.trim();
  const file = document.getElementById("csvFileInput").files?.[0];
  if (!file && !text) {
    toast("Choose a CSV file or paste CSV rows first.", "error");
    return;
  }
  const btn = document.getElementById("btnImportCsv");
  const resBox = document.getElementById("csvImportResult");
  btn.disabled = true;
  btn.textContent = "Importing...";
  resBox.classList.add("hidden");

  try {
    const fd = new FormData();
    if (file) fd.append("file", file);
    else fd.append("csv_text", text);
    fd.append("persist_default", document.getElementById("csvPersistDefault").checked ? "true" : "false");
    fd.append("auto_pull", document.getElementById("csvAutoPull").checked ? "true" : "false");
    fd.append("lab_id", state.activeLabId);

    const resp = await fetch("/api/credentials/import-csv", { method: "POST", body: fd });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || resp.statusText);

    let html = `<strong>✅ Imported ${data.imported_count} device(s)</strong>`;
    if (data.failed_count) html += ` • <span style="color:#fca5a5">${data.failed_count} row error(s)</span>`;
    if (data.imported.length) {
      html += `<div class="muted small mt8">${data.imported.map((d) => `• ${esc(d.hostname)} (${esc(d.mgmt_ip)}, ${esc(vendorLabel(d.vendor))}, poll: ${d.poll_interval_sec ?? 300}s)`).join("<br/>")}</div>`;
    }
    if (data.errors.length) {
      html += `<div class="small mt8" style="color:#fca5a5">${data.errors.map((er) => `Row ${er.row}: ${esc(er.error)}`).join("<br/>")}</div>`;
    }
    if (data.auto_pull && data.pull_results.length) {
      const okPull = data.pull_results.filter((p) => p.status === "success").length;
      html += `<div class="small mt8">Auto-pull: ${okPull}/${data.pull_results.length} succeeded.</div>`;
    }
    resBox.innerHTML = html;
    resBox.className = `csv-result ${data.failed_count ? "err" : "ok"}`;
    toast(`Bulk imported ${data.imported_count} device(s)!`, data.failed_count ? "info" : "success");
    await refreshCredsList();
    if (data.auto_pull) {
      await loadTopology();
      fitView();
    }
  } catch (err) {
    resBox.textContent = `Import failed: ${err.message}`;
    resBox.className = "csv-result err";
    toast(`CSV import failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Import All Devices";
  }
});

document.getElementById("importFile").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  document.getElementById("importText").value = await file.text();
});

document.getElementById("importForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    const dev = await api("/api/devices/import-offline", {
      method: "POST",
      body: JSON.stringify({
        hostname: fd.get("hostname"),
        vendor: fd.get("vendor"),
        mgmt_ip: fd.get("mgmt_ip") || "",
        company: fd.get("company") || "Default",
        lab_id: state.activeLabId,
        site: fd.get("site") || "Imported",
        raw_text: fd.get("raw_text"),
      }),
    });
    document.getElementById("importModal").classList.add("hidden");
    e.target.reset();
    toast(`Parsed ${dev.hostname}: ${dev.interfaces.length} intf, ${dev.routes.length} routes, ${dev.policies.length} rules`, "success");
    await loadTopology();
    fitView();
    openInspector(dev.id);
  } catch (err) {
    toast(`Import failed: ${err.message}`, "error");
  }
});

// ---------- Health, Routing Neighbors & Traffic Modal ----------
async function openHealthModal() {
  document.getElementById("healthModal").classList.remove("hidden");
  await refreshHealthSummary();
  renderHealthModal();
}

function renderHealthModal() {
  renderHealthModalAsync();
}

async function renderHealthModalAsync() {
  const rep = state.healthReport;
  if (!rep) return;
  const s = rep.summary;
  document.getElementById("healthKpis").innerHTML = `
    <div class="kpi-card ${s.nodes_down ? "crit" : "ok"}"><div class="kpi-label">Nodes Online</div><div class="kpi-val">${s.nodes_online}/${s.total_nodes}</div></div>
    <div class="kpi-card ${s.critical_alerts ? "crit" : "ok"}"><div class="kpi-label">Critical Alerts</div><div class="kpi-val">${s.critical_alerts}</div></div>
    <div class="kpi-card ${s.protocols.bgp.down ? "crit" : "ok"}"><div class="kpi-label">BGP Peers</div><div class="kpi-val">${s.protocols.bgp.up}/${s.protocols.bgp.up + s.protocols.bgp.down}</div></div>
    <div class="kpi-card ${s.protocols.ospf.down ? "crit" : "ok"}"><div class="kpi-label">OSPF Peers</div><div class="kpi-val">${s.protocols.ospf.up}/${s.protocols.ospf.up + s.protocols.ospf.down}</div></div>
    <div class="kpi-card ${s.protocols.eigrp.down ? "warn" : "ok"}"><div class="kpi-label">EIGRP Peers</div><div class="kpi-val">${s.protocols.eigrp.up}/${s.protocols.eigrp.up + s.protocols.eigrp.down}</div></div>
    <div class="kpi-card ${s.protocols.rip.down ? "warn" : "ok"}"><div class="kpi-label">RIP Peers</div><div class="kpi-val">${s.protocols.rip.up}/${s.protocols.rip.up + s.protocols.rip.down}</div></div>
    <div class="kpi-card ${s.protocols.static.down ? "warn" : "ok"}"><div class="kpi-label">Static Track</div><div class="kpi-val">${s.protocols.static.up}/${s.protocols.static.up + s.protocols.static.down}</div></div>
  `;

  const body = document.getElementById("healthBody");
  if (state.healthTab === "alerts") {
    if (!rep.alerts.length) {
      body.innerHTML = `<div class="empty-state">All nodes, routing neighbors, tunnels, VIPs, and traffic links are healthy${s.suppressed_count ? ` (${s.suppressed_count} alert(s) suppressed under planned maintenance).` : "."}</div>`;
      return;
    }
    body.innerHTML = rep.alerts.map((a, idx) => `
      <div class="alert-item ${esc(a.severity)}" data-alert-dev="${esc(a.device_id)}">
        <div class="alert-title">
          <span>${esc(a.title)}</span>
          <div style="display:flex;align-items:center;gap:6px">
            <span class="mini-pill ${a.severity === "critical" ? "down" : "info"}">${esc(a.category)}</span>
            <button type="button" class="btn btn-secondary small" data-suppress-idx="${idx}" title="Disable or remark for planned activity">🔇 Planned / Remark</button>
          </div>
        </div>
        <div class="small muted" style="margin-top:3px">${esc(a.detail)}</div>
        ${a.suppression ? `<div class="remark-chip">🛠 <strong>${esc(a.suppression.incident_number)}</strong> • ${esc(a.suppression.reason)} • by ${esc(a.suppression.created_by)} until ${esc(String(a.suppression.expires_at).slice(0, 16))} UTC</div>` : ""}
      </div>
    `).join("");
    body.querySelectorAll("[data-alert-dev]").forEach((el) => {
      el.onclick = (ev) => {
        if (ev.target.closest("[data-suppress-idx]")) return;
        document.getElementById("healthModal").classList.add("hidden");
        openInspector(el.dataset.alertDev);
      };
    });
    body.querySelectorAll("[data-suppress-idx]").forEach((btn) => {
      btn.onclick = (ev) => {
        ev.stopPropagation();
        const a = rep.alerts[parseInt(btn.dataset.suppressIdx, 10)];
        openSuppressModal(a);
      };
    });
  } else if (state.healthTab === "suppressed") {
    const items = await api("/api/alerts/suppressions?only_active=true");
    if (!items.length) {
      body.innerHTML = `<div class="empty-state">No active planned maintenance suppressions or remarks. Click <strong>🔇 Planned / Remark</strong> on any alert to manage it with an INC/CHG number.</div>`;
      return;
    }
    body.innerHTML = `<table class="data-table"><thead><tr><th>Mode</th><th>INC / CHG</th><th>Alert / Device</th><th>Reason / By</th><th>Expires (UTC)</th><th>Action</th></tr></thead><tbody>${
      items.map((it) => `
        <tr>
          <td><span class="mini-pill ${it.mode === "suppress" ? "down" : "info"}">${it.mode === "suppress" ? "SUPPRESSED" : "REMARKED"}</span></td>
          <td><strong>${esc(it.incident_number)}</strong></td>
          <td>${esc(it.title)}<br/><span class="muted">${esc(it.hostname)}</span></td>
          <td>${esc(it.reason)}<br/><span class="muted">by ${esc(it.created_by)}</span></td>
          <td>${esc(String(it.expires_at).slice(0, 16))}${it.expired ? ' <span class="mini-pill down">EXPIRED</span>' : ""}</td>
          <td><button class="btn btn-accent small" data-restore-sup="${it.id}">Restore Alert</button></td>
        </tr>
      `).join("")
    }</tbody></table>`;
    body.querySelectorAll("[data-restore-sup]").forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/alerts/suppressions/${btn.dataset.restoreSup}`, { method: "DELETE" });
        toast("Maintenance rule removed — alert restored!", "info");
        await loadTopology();
        renderHealthModal();
      };
    });
  } else if (state.healthTab === "nodes") {
    body.innerHTML = `<div class="small muted" style="margin-bottom:6px">Health check computed in <strong>${rep.fetch_duration_ms ?? 0} ms</strong> • Impacted devices stay highlighted with reason until recovered.</div>
      <table class="data-table"><thead><tr><th>Node</th><th>Status / Active Incidents</th><th>Neighbors</th><th>Outage &amp; Failover Simulator</th></tr></thead><tbody>${
      rep.nodes.map((n) => `
        <tr>
          <td><strong>${esc(n.hostname)}</strong><br/><span class="muted">${esc(vendorLabel(n.vendor))}</span></td>
          <td><span class="mini-pill ${n.status === "down" || n.status === "critical" ? "down" : n.status === "warning" ? "info" : "up"}">${esc(n.status.toUpperCase())}</span>${
            (n.incidents || []).length ? `<br/><span class="small" style="color:#fca5a5">${n.incidents.map((i) => esc(i.badge)).join(", ")}</span>` : ""
          }</td>
          <td>${n.neighbors_up} UP / ${n.neighbors_down} DOWN</td>
          <td style="display:flex;flex-wrap:wrap;gap:4px">
            <button class="btn btn-ghost small" data-sim-inc="${esc(n.device_id)}" data-sim-kind="ha_failover">HA Failover</button>
            <button class="btn btn-ghost small" data-sim-inc="${esc(n.device_id)}" data-sim-kind="intf_down">IF Down</button>
            <button class="btn ${n.status === "down" ? "btn-accent" : "btn-ghost"} small" data-toggle-node="${esc(n.device_id)}" data-next-status="${n.status === "down" ? "online" : "offline"}">${n.status === "down" ? "Node Up" : "Node Down"}</button>
            ${(n.incidents || []).some((i) => ["NODE_DOWN", "HA_FAILOVER", "INTERFACE_DOWN"].includes(i.category)) ? `<button class="btn btn-accent small" data-sim-inc="${esc(n.device_id)}" data-sim-kind="recover">Recover</button>` : ""}
          </td>
        </tr>
      `).join("")
    }</tbody></table>`;
    body.querySelectorAll("[data-toggle-node]").forEach((btn) => {
      btn.onclick = async () => {
        const id = btn.dataset.toggleNode;
        const next = btn.dataset.nextStatus;
        await api(`/api/devices/${encodeURIComponent(id)}/status?status=${next}`, { method: "PATCH" });
        toast(`${id} marked ${next.toUpperCase()}`, next === "offline" ? "error" : "success");
        await loadTopology();
        renderHealthModal();
      };
    });
    body.querySelectorAll("[data-sim-inc]").forEach((btn) => {
      btn.onclick = async () => {
        const id = btn.dataset.simInc;
        const kind = btn.dataset.simKind;
        const r = await api(`/api/devices/${encodeURIComponent(id)}/simulate-incident?kind=${kind}`, { method: "PATCH" });
        toast(r.reason, kind === "recover" ? "success" : "error");
        await loadTopology();
        renderHealthModal();
      };
    });
  } else if (state.healthTab === "neighbors") {
    const filters = ["all", "down", "BGP", "OSPF", "EIGRP", "RIP", "STATIC"];
    const filtered = rep.routing_neighbors.filter((n) => {
      if (state.nbrFilter === "all") return true;
      if (state.nbrFilter === "down") return !n.is_up;
      return n.protocol === state.nbrFilter;
    });
    body.innerHTML = `
      <div class="filter-bar">${filters.map((f) => `<button class="pill ${state.nbrFilter === f ? "active" : ""}" data-nfilter="${f}">${f === "down" ? "Down Only" : f.toUpperCase()}</button>`).join("")}</div>
      ${table(["Node", "Proto", "Peer IP", "State", "IF / VRF", "Details"],
        filtered.map((n) => [
          n.hostname,
          n.protocol,
          `${n.peer_ip}${n.peer_hostname ? ` (${n.peer_hostname})` : ""}`,
          `<span class="mini-pill ${n.is_up ? "up" : "down"}">${esc(n.state.toUpperCase())}</span>`,
          `${n.interface || "—"} / ${n.vrf}`,
          n.remote_as ? `AS ${n.remote_as} • ${n.prefixes_received} pfx • ${n.uptime}` : (n.area ? `Area ${n.area} • ${n.uptime}` : (n.track_object || n.note || "—")),
        ]), true)}
    `;
    body.querySelectorAll("[data-nfilter]").forEach((b) => {
      b.onclick = () => { state.nbrFilter = b.dataset.nfilter; renderHealthModal(); };
    });
  } else if (state.healthTab === "traffic") {
    if (!rep.traffic_patterns.length) {
      body.innerHTML = `<div class="empty-state">No traffic telemetry ingested yet.</div>`;
      return;
    }
    body.innerHTML = rep.traffic_patterns.map((t) => `
      <div class="cred-item" style="margin-bottom:8px">
        <div class="cred-item-head">
          <strong>${esc(t.hostname)} • ${esc(t.interface)}</strong>
          <span class="mini-pill ${t.pattern === "saturated" ? "down" : t.pattern === "spike" || t.pattern === "elevated" ? "info" : "up"}">${esc(t.pattern.toUpperCase())} (${t.utilization_pct.toFixed(0)}%)</span>
        </div>
        <div class="util-track"><div class="util-fill ${esc(t.pattern)}" style="width:${Math.min(100, t.utilization_pct)}%"></div></div>
        <div class="small muted">RX ${t.rx_mbps} Mbps / TX ${t.tx_mbps} Mbps (cap ${t.capacity_mbps} Mbps) • ${t.pps.toLocaleString()} pps • Drops: ${t.drops} • Errors: ${t.errors}</div>
        <div style="margin-top:5px">${(t.top_protocols || []).map((p) => `<span class="proto-chip">${esc(p.name)} ${p.pct}%</span>`).join("")}${t.note ? `<span class="small muted"> ${esc(t.note)}</span>` : ""}</div>
      </div>
    `).join("");
  }
}

document.querySelectorAll("#healthTabs .mode-tab").forEach((t) => {
  t.onclick = () => {
    document.querySelectorAll("#healthTabs .mode-tab").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    state.healthTab = t.dataset.htab;
    renderHealthModal();
  };
});

// Planned Maintenance / Suppress or Remark Alert Modal wiring
function openSuppressModal(alert) {
  document.getElementById("supAlertId").value = alert.id;
  document.getElementById("supDeviceId").value = alert.device_id;
  document.getElementById("supHostname").value = alert.hostname;
  document.getElementById("supTitle").value = alert.title;
  document.getElementById("supAlertMeta").textContent = `${alert.title} (${alert.hostname})`;
  document.getElementById("supIncNum").value = alert.suppression?.incident_number || "";
  document.getElementById("supReason").value = alert.suppression?.reason || "";
  document.getElementById("supDuration").value = "60";
  document.getElementById("supCustomTimeWrap").classList.add("hidden");
  document.getElementById("suppressModal").classList.remove("hidden");
}

document.getElementById("supDuration").addEventListener("change", (e) => {
  document.getElementById("supCustomTimeWrap").classList.toggle("hidden", e.target.value !== "custom");
});

document.getElementById("suppressForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const durVal = document.getElementById("supDuration").value;
  const mode = document.querySelector('input[name="supMode"]:checked').value;
  const payload = {
    alert_id: document.getElementById("supAlertId").value,
    device_id: document.getElementById("supDeviceId").value,
    hostname: document.getElementById("supHostname").value,
    title: document.getElementById("supTitle").value,
    incident_number: document.getElementById("supIncNum").value.trim(),
    reason: document.getElementById("supReason").value.trim(),
    mode,
  };
  if (durVal === "custom") {
    payload.expires_at = document.getElementById("supCustomTime").value;
  } else {
    payload.duration_minutes = parseInt(durVal, 10);
  }
  try {
    await api("/api/alerts/suppress", { method: "POST", body: JSON.stringify(payload) });
    document.getElementById("suppressModal").classList.add("hidden");
    toast(
      mode === "suppress"
        ? `Alert suppressed under ${payload.incident_number}`
        : `Alert remarked under ${payload.incident_number}`,
      "success"
    );
    await loadTopology();
    renderHealthModal();
  } catch (err) {
    toast(`Failed: ${err.message}`, "error");
  }
});

// Hard Refresh every node in active lab + configurable auto-refresh interval
let _hardRefreshing = false;
let _autoHardRefreshTimer = null;

async function hardRefreshAllNodes(isAuto = false) {
  if (_hardRefreshing) return;
  _hardRefreshing = true;
  const btn = document.getElementById("btnHardRefresh");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "↻ Refreshing…";
  }
  try {
    const res = await api(`/api/topology/hard-refresh?lab_id=${encodeURIComponent(state.activeLabId)}`, { method: "POST" });
    await loadTopology();
    if (state.selectedDeviceId) {
      const cur = (state.topology.devices || []).find((x) => x.id === state.selectedDeviceId);
      if (cur) renderInspectorBody(cur);
    }
    if (!isAuto || res.failed_count > 0 || res.refreshed_count > 0) {
      const skipTxt = res.skipped_count ? `, ${res.skipped_count} skipped` : "";
      const failTxt = res.failed_count ? `, ${res.failed_count} failed` : "";
      toast(
        `Hard refreshed ${res.refreshed_count}/${res.total_devices} node(s) in ${res.total_duration_ms} ms${skipTxt}${failTxt}`,
        res.failed_count ? "error" : "success"
      );
    }
  } catch (err) {
    if (!isAuto) toast(`Hard refresh failed: ${err.message}`, "error");
  } finally {
    _hardRefreshing = false;
    if (btn) {
      btn.disabled = false;
      btn.textContent = "↻ Hard Refresh";
    }
  }
}

function applyAutoHardRefreshInterval(sec) {
  if (_autoHardRefreshTimer) {
    clearInterval(_autoHardRefreshTimer);
    _autoHardRefreshTimer = null;
  }
  const sel = document.getElementById("autoRefreshSelect");
  const n = Math.max(0, parseInt(sec || "0", 10) || 0);
  localStorage.setItem("netflow_hard_refresh_sec", String(n));
  if (sel) {
    sel.value = String(n);
    sel.classList.toggle("active", n > 0);
  }
  if (n > 0) {
    _autoHardRefreshTimer = setInterval(() => {
      if (document.hidden || state.draggingNode || state.panning || _hardRefreshing) return;
      const loginOv = document.getElementById("loginOverlay");
      if (loginOv && !loginOv.classList.contains("hidden")) return;
      hardRefreshAllNodes(true);
    }, n * 1000);
  }
}

document.getElementById("btnHardRefresh")?.addEventListener("click", () => hardRefreshAllNodes(false));
document.getElementById("autoRefreshSelect")?.addEventListener("change", (e) => {
  const sec = parseInt(e.target.value || "0", 10);
  applyAutoHardRefreshInterval(sec);
  toast(sec > 0 ? `Auto hard-refresh enabled (every ${sec >= 60 ? `${sec / 60}m` : `${sec}s`})` : "Auto hard-refresh turned OFF", "info");
});
applyAutoHardRefreshInterval(localStorage.getItem("netflow_hard_refresh_sec") || "0");

// Initialization is triggered by auth.js after successful session verification!
// Keep diagram automatically synced if another tab, CLI poll, or background monitor updates a device.
setInterval(() => {
  if (document.hidden || state.draggingNode || state.panning) return;
  const loginOv = document.getElementById("loginOverlay");
  if (loginOv && !loginOv.classList.contains("hidden")) return;
  const openModal = document.querySelector(".modal:not(.hidden)");
  if (openModal) return;
  loadTopology().catch(() => {});
}, 15000);

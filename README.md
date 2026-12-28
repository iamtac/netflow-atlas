# NetFlow Atlas

Multi-vendor network topology discovery, packet-flow break analysis, and real-time NOC monitoring dashboard.

## Supported Vendors
- **Cisco IOS / IOS-XE / NX-OS** (routing, VRFs, PBR, ACLs, NAT, BGP/OSPF/EIGRP neighbors, ARP/MAC, CDP/LLDP)
- **Cisco ASA / FTD** (nameif, security-level, twice NAT, ACLs, IPSec)
- **Palo Alto Networks (PAN-OS)** (zones, virtual-router, pre-NAT security policies, DNAT/SNAT, PBF, tunnels)
- **Fortinet FortiGate (FortiOS)** (interfaces, routes, VIPs, policies, IPSec)
- **Check Point Gaia / R8x** (interfaces, routes, rulebase, VPN)
- **F5 BIG-IP** (**LTM**, **GTM/DNS**, **APM**, **ASM/AWAF**, iRules, Virtual Servers, Pools, SNAT)
- **HP / Aruba (AOS-CX / ProCurve)** (SVIs, VLANs, trunks, ARP/MAC, static routes, LLDP)
- **Aruba Silver Peak (EdgeConnect SD-WAN)** (BIO overlays, tunnels, routes)

## Key Features
- **Interactive SVG Topology** with classic network device symbols, floating VIP nodes connected to backend pool members, connected-node highlighting, and **Group by Site** frames
- **Hop-by-Hop Packet Flow & Break Engine**: evaluates L2 ingress, F5 GTM/iRule/APM/ASM/LTM pool, DNAT, PBR/SD-WAN, VRF LPM routing, ECMP, Firewall Policies, IPSec Phase 2 selectors, SNAT, MTU/MSS clamping, loop detection, and symmetric/asymmetric return path — outputting exact vendor remediation CLI
- **Universal Search**: find endpoints by IP, MAC (colon/dash/Cisco-dot/partial), VLAN ID/name, VIP, GTM FQDN, APM profile, or ASM policy
- **Persistent Incident Highlighting & Fetch Timing**: highlights down nodes, HA failovers, down interfaces, and down `BGP / OSPF / EIGRP / RIP / Static` neighbors until recovered, with exact reasons and fetch/pull durations in milliseconds
- **Planned Maintenance Alert Suppression & Remarks**: require INC/CHG number, reason, and time frame — either suppress or continue showing with remark
- **Live Device Pulling & Bulk CSV Onboarding**: Fernet-encrypted or session-only credential vault, SSH (`netmiko`) + REST API collectors, and CSV import with per-device `poll_interval_sec` (min `10s`)
- **Operations Suite**: Snapshots & Drift Diff, Pre-Change What-If Simulator, Bulk Flow Audit CSV, Firewall Rule Auditor, Traceroute Diff, HA/STP/LAG Audit, Background Auto-Monitor (SSE + Desktop + Webhook + SMTP), Syslog/Traps, NetFlow & Hardware Health, MAC OUI / Flaps / Duplicate-IP, Config Backups & Compliance, Approval-Gated Remediation Push, ITSM (ServiceNow/Jira), NetBox sync, AWS/Azure/GCP hybrid resources, pure-Python PCAP/tcpdump analyzer, and SVG/PNG/Draw.io/HTML RCA exports
- **Session Auth & RBAC**: Full-screen login gate (`admin` / `readonly`) with HMAC-signed `HttpOnly` cookies and salted `scrypt` password hashing

## Quick Start

### Docker (Recommended)
```bash
docker compose up -d --build
```

### Python
```bash
pip install -r requirements.txt
python run.py
```

Open `http://127.0.0.1:8765`.
Default local admin login on first start: **`admin` / `admin123`** — change your password immediately via the **`🔑`** button after signing in.

## Minimum Server Requirements
- **Lab (up to ~30 devices):** 2 vCPU, 2 GB RAM, 10 GB SSD
- **Production (50–250 devices):** 4 vCPU, 4–8 GB RAM, 25–40 GB SSD
- **Software:** Python 3.12+ (no Node.js or external DB required)
- **Network:** Inbound `TCP 8765` (terminate TLS via reverse proxy in production); outbound `TCP 22` / `TCP 443` to devices

## Security Note
Never commit the `data/` directory (`netflow_atlas.db`, `credentials.enc`, `.vault.key`, `.session.key`). It is excluded via `.gitignore`.

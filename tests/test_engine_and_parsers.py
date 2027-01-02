from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.crypto_store import CryptoVault
from app.main import app
from app.models import TraceRequest, VendorType
from app.parsers.registry import get_adapter
from app.sample_topology import build_sample_topology
from app.topology_builder import build_topology, classify_device_links, discover_unmanaged_neighbors
from app.trace_engine import run_trace


class TestTraceEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.devices, self.scenarios = build_sample_topology()
        self.edges, self.subnets = build_topology(self.devices)

    def test_topology_inferred(self) -> None:
        self.assertEqual(len(self.devices), 9)
        self.assertGreaterEqual(len(self.edges), 8)
        edge_types = {e.edge_type for e in self.edges}
        self.assertIn("l3", edge_types)
        self.assertIn("sdwan", edge_types)

    def test_scenario_erp_allowed(self) -> None:
        res = run_trace(self.devices, self.edges, TraceRequest(src_ip="10.30.10.25", dst_ip="10.10.50.100", protocol="tcp", dst_port=443))
        print("\n[erp-allowed]", res.verdict, "hops:", [h.hostname for h in res.hops], "ret:", [h.hostname for h in res.return_hops], "warns:", res.warnings)
        self.assertEqual(res.verdict, "ALLOWED", res.summary)
        self.assertTrue(res.allowed)
        self.assertIn("hq-f5-ltm", [h.device_id for h in res.hops])
        self.assertTrue(any("VIP" in n for n in res.nat_translations))

    def test_scenario_inet_dnat_vip(self) -> None:
        res = run_trace(self.devices, self.edges, TraceRequest(src_ip="198.51.100.200", dst_ip="198.51.100.50", protocol="tcp", dst_port=443))
        print("[inet-dnat-vip]", res.verdict, "hops:", [h.hostname for h in res.hops], "warns:", res.warnings)
        self.assertEqual(res.verdict, "ALLOWED", res.summary)
        self.assertTrue(any("DNAT" in n for n in res.nat_translations))

    def test_scenario_pbr_8443(self) -> None:
        res = run_trace(self.devices, self.edges, TraceRequest(src_ip="10.30.10.25", dst_ip="10.50.10.10", protocol="tcp", dst_port=8443))
        print("[pbr-8443]", res.verdict, "hops:", [h.hostname for h in res.hops], "ret:", [h.hostname for h in res.return_hops])
        self.assertIn("hq-cp-sec", [h.device_id for h in res.hops])
        self.assertTrue(res.asymmetric)
        self.assertEqual(res.verdict, "ASYMMETRIC_WARNING")

    def test_scenario_db_blocked_on_checkpoint(self) -> None:
        res = run_trace(self.devices, self.edges, TraceRequest(src_ip="10.30.10.25", dst_ip="10.60.20.15", protocol="tcp", dst_port=5432))
        print("[db-blocked]", res.verdict, "break:", res.break_point.hostname if res.break_point else None, res.break_point.stage if res.break_point else None)
        self.assertFalse(res.allowed)
        self.assertEqual(res.verdict, "DROPPED")
        self.assertIsNotNone(res.break_point)
        self.assertEqual(res.break_point.device_id, "hq-cp-sec")
        self.assertEqual(res.break_point.stage, "POLICY")
        self.assertIn("mgmt_cli", res.break_point.remediation_cli)

    def test_scenario_no_route_on_core(self) -> None:
        res = run_trace(self.devices, self.edges, TraceRequest(src_ip="10.30.10.25", dst_ip="10.99.99.50", protocol="tcp", dst_port=22))
        print("[no-route]", res.verdict, "break:", res.break_point.hostname if res.break_point else None, res.break_point.stage if res.break_point else None)
        self.assertFalse(res.allowed)
        self.assertEqual(res.verdict, "NO_ROUTE")
        self.assertEqual(res.break_point.device_id, "hq-core-rtr")
        self.assertIn("ip route", res.break_point.remediation_cli)

    def test_scenario_f5_dead_pool(self) -> None:
        res = run_trace(self.devices, self.edges, TraceRequest(src_ip="10.30.10.25", dst_ip="10.10.50.200", protocol="tcp", dst_port=8080))
        print("[f5-dead-pool]", res.verdict, "break:", res.break_point.hostname if res.break_point else None, res.break_point.stage if res.break_point else None)
        self.assertFalse(res.allowed)
        self.assertEqual(res.break_point.device_id, "hq-f5-ltm")
        self.assertEqual(res.break_point.stage, "LOAD_BALANCER")

    def test_scenario_vpn_selector_drop(self) -> None:
        res = run_trace(self.devices, self.edges, TraceRequest(src_ip="10.30.99.50", dst_ip="10.50.10.10", protocol="tcp", dst_port=443))
        print("[vpn-selector-drop]", res.verdict, "break:", res.break_point.hostname if res.break_point else None, res.break_point.stage if res.break_point else None)
        self.assertFalse(res.allowed)
        self.assertEqual(res.break_point.device_id, "br-ecv-01")
        self.assertEqual(res.break_point.stage, "VPN_TUNNEL")


class TestParsersAndVault(unittest.TestCase):
    def test_all_8_vendor_parsers(self) -> None:
        samples = {
            VendorType.CISCO_IOS: "interface GigabitEthernet0/1\n ip address 10.1.1.1 255.255.255.0\n!\nip route 10.2.0.0 255.255.0.0 10.1.1.254\naccess-list 101 permit tcp any host 10.2.0.10 eq 443\nroute-map PBR permit 10\n set ip next-hop 10.1.1.250\n!",
            VendorType.CISCO_ASA: "interface GigabitEthernet0/0\n nameif inside\n security-level 100\n ip address 10.1.0.1 255.255.255.0\nroute inside 10.2.0.0 255.255.0.0 10.1.0.2\naccess-list inside_in extended permit tcp any4 host 10.2.0.5 eq 443",
            VendorType.PALO_ALTO: "ethernet1/1  16  198.51.100.2/30  default  untrust\n10.20.0.0/16  10.255.0.2  10  A S  ethernet1/2\nset rulebase security rules ALLOW-WEB from untrust to trust source any destination 10.20.1.10/32 action allow",
            VendorType.FORTINET: 'config system interface\n edit "port1"\n  set ip 10.5.0.1 255.255.255.0\n next\nend\nS* 0.0.0.0/0 [10/0] via 10.5.0.254, port1\nconfig firewall policy\n edit 1\n  set name "ALLOW-OUT"\n  set srcintf "port1"\n  set dstintf "wan1"\n  set action accept\n next\nend',
            VendorType.CHECKPOINT: "set interface eth0 ipv4-address 10.6.0.1 mask-length 24\nset static-route 10.9.0.0/16 nexthop gateway address 10.6.0.254 on\nrule ALLOW-APP src 10.6.0.0/24 dst 10.9.0.10/32 svc 443 action accept",
            VendorType.F5_BIGIP: "net self /Common/ext { address 10.7.0.5/24 vlan /Common/external \n}\nltm pool /Common/p_web { members { 10.8.0.10:443 { state up } }\n}\nltm virtual /Common/vs_web { destination 10.7.0.100:443 ip-protocol tcp pool /Common/p_web source-address-translation { type automap }\n}",
            VendorType.HP_ARUBA: "interface vlan 10\n ip address 10.10.10.1/24\nip route 0.0.0.0/0 10.10.10.254\n10 CORP_USERS active",
            VendorType.SILVERPEAK: "lan0 10.30.0.1/24 up\n10.0.0.0/8 tunnel BIO-HQ lan0\nBIO-HQ-MPLS 198.51.100.2 up\nbio VOICE dst 10.50.0.0/16 overlay BIO-HQ-MPLS",
        }
        for vendor, raw in samples.items():
            dev = get_adapter(vendor).parse(hostname=f"TEST-{vendor.value}", raw_outputs={"cfg": raw})
            self.assertGreaterEqual(len(dev.interfaces) + len(dev.routes) + len(dev.policies) + len(dev.virtual_servers), 1, f"{vendor} failed to parse")

    def test_crypto_vault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v = CryptoVault(Path(tmp))
            v.put("c1", {"hostname": "r1", "password": "SuperSecretPassword!"}, persist=True)
            v.put("c2", {"hostname": "r2", "password": "SessionOnlyPassword!"}, persist=False)
            self.assertEqual(v.get("c1")["password"], "SuperSecretPassword!")
            raw_enc = (Path(tmp) / "credentials.enc").read_bytes()
            self.assertNotIn(b"SuperSecretPassword!", raw_enc)
            # Reload new instance: persisted stays, session-only is gone
            v2 = CryptoVault(Path(tmp))
            self.assertIsNotNone(v2.get("c1"))
            self.assertIsNone(v2.get("c2"))


class TestFastApiEndpoints(unittest.TestCase):
    def _authed_client(self) -> TestClient:
        c = TestClient(app)
        # Ensure admin/admin123 exists and log in cleanly
        r = c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def test_auth_gate_and_rbac(self) -> None:
        anon = TestClient(app)
        self.assertEqual(anon.get("/api/health").status_code, 200)
        self.assertEqual(anon.get("/api/topology").status_code, 401)
        self.assertEqual(anon.get("/api/auth/me").status_code, 401)

        admin_c = self._authed_client()
        me = admin_c.get("/api/auth/me").json()
        self.assertEqual(me["username"], "admin")
        self.assertEqual(me["role"], "admin")

        # Create readonly user and verify 403 on admin mutation
        admin_c.post("/api/users", json={"username": "viewer1", "password": "ViewerPassword1!", "role": "readonly"})
        ro = TestClient(app)
        self.assertEqual(ro.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPassword1!"}).status_code, 200)
        self.assertEqual(ro.get("/api/topology").status_code, 200)
        self.assertEqual(ro.patch("/api/devices/hq-core-rtr/status?status=offline").status_code, 403)
        self.assertEqual(ro.post("/api/auth/logout").status_code, 200)
        self.assertEqual(ro.get("/api/auth/me").status_code, 401)

    def test_api_flow(self) -> None:
        client = self._authed_client()
        self.assertEqual(client.get("/api/health").status_code, 200)
        self.assertEqual(len(client.get("/api/vendors").json()), 8)
        topo = client.get("/api/topology").json()
        self.assertGreaterEqual(len(topo["devices"]), 9)
        tr = client.post("/api/trace", json={"src_ip": "10.30.10.25", "dst_ip": "10.60.20.15", "protocol": "tcp", "dst_port": 5432})
        self.assertEqual(tr.status_code, 200)
        self.assertEqual(tr.json()["break_point"]["device_id"], "hq-cp-sec")
        # Credential endpoint must never expose plaintext password
        cr = client.post("/api/credentials", json={
            "hostname": "TEST-RTR", "mgmt_ip": "192.0.2.1", "vendor": "cisco_ios",
            "username": "admin", "password": "MySecretPassword123", "persist_credentials": False
        })
        self.assertEqual(cr.status_code, 200)
        body = cr.json()
        self.assertTrue(body["has_password"])
        self.assertNotIn("MySecretPassword123", str(body))
        client.delete(f"/api/credentials/{body['id']}")
        self.assertEqual(client.get("/").status_code, 200)

    def test_vips_and_universal_search(self) -> None:
        client = self._authed_client()
        # Ensure fresh sample topology with MAC/ARP/VLAN/VIP data
        client.post("/api/topology/load-sample?replace=true")
        topo = client.get("/api/topology").json()
        self.assertGreaterEqual(len(topo["vips"]), 4)
        vip_names = {v["name"] for v in topo["vips"]}
        self.assertIn("vs_erp_https", vip_names)
        self.assertIn("vs_legacy_8080", vip_names)
        self.assertIn("VIP-DB-READONLY", vip_names)
        self.assertIn("DNAT-PUB-ERP-VIP", vip_names)

        # Search by IP -> returns MAC, VLAN 50, port 1/1/10, related VIP
        r_ip = client.get("/api/search", params={"q": "10.50.10.10"}).json()
        ep = next(x for x in r_ip["results"] if x["kind"] == "endpoint")
        self.assertEqual(ep["mac"], "00:50:56:aa:10:10")
        self.assertEqual(ep["vlan"], 50)
        self.assertEqual(ep["vlan_name"], "ERP_APP")
        self.assertEqual(ep["mac_entries"][0]["port"], "1/1/10")
        self.assertTrue(any(v["name"] == "vs_erp_https" for v in ep["related_vips"]))

        # Search by Cisco dotted MAC -> resolves exact same IP + VLAN
        r_mac_dot = client.get("/api/search", params={"q": "0050.56aa.1010"}).json()
        ep_dot = next(x for x in r_mac_dot["results"] if x["kind"] == "endpoint")
        self.assertEqual(ep_dot["ip"], "10.50.10.10")
        self.assertEqual(ep_dot["vlan"], 50)

        # Search by dash MAC (uppercase) -> resolves DB IP + VLAN 60
        r_mac_dash = client.get("/api/search", params={"q": "00-50-56-BB-20-15"}).json()
        ep_db = next(x for x in r_mac_dash["results"] if x["kind"] == "endpoint")
        self.assertEqual(ep_db["ip"], "10.60.20.15")
        self.assertEqual(ep_db["vlan"], 60)

        # Search by VLAN ID -> returns learned hosts
        r_vlan = client.get("/api/search", params={"q": "50"}).json()
        v_hit = next(x for x in r_vlan["results"] if x["kind"] == "vlan")
        self.assertEqual(v_hit["vlan_name"], "ERP_APP")
        self.assertGreaterEqual(len(v_hit["learned_hosts"]), 2)

        # Search by F5 GTM FQDN, APM profile, and ASM policy
        r_gtm = client.get("/api/search", params={"q": "erp.company.com"}).json()
        self.assertTrue(any(x["kind"] == "gtm" for x in r_gtm["results"]))
        r_asm = client.get("/api/search", params={"q": "awaf_erp_prod"}).json()
        self.assertTrue(any(x["kind"] == "asm" for x in r_asm["results"]))
        r_apm = client.get("/api/search", params={"q": "ap_erp_vpn_saml"}).json()
        self.assertTrue(any(x["kind"] == "apm" for x in r_apm["results"]))

    def test_f5_gtm_apm_asm_traces(self) -> None:
        devs, _ = build_sample_topology()
        edges, _ = build_topology(devs)

        # 1. GTM FQDN resolution -> LTM/APM/ASM/Pool -> ALLOWED
        res_gtm = run_trace(
            devs, edges,
            TraceRequest(src_ip="10.30.10.25", dst_ip="0.0.0.0", fqdn="erp.company.com", protocol="tcp", dst_port=443),
        )
        self.assertEqual(res_gtm.verdict, "ALLOWED", res_gtm.summary)
        self.assertTrue(any("GTM/DNS" in n for n in res_gtm.nat_translations))
        f5_hop = next(h for h in res_gtm.hops if h.device_id == "hq-f5-ltm")
        stages = [c.stage for c in f5_hop.checks]
        self.assertIn("LTM_IRULE", stages)
        self.assertIn("APM_ACCESS", stages)
        self.assertIn("ASM_WAF", stages)

        # 2. ASM/AWAF IP Intelligence block
        res_asm = run_trace(
            devs, edges,
            TraceRequest(src_ip="198.51.100.250", dst_ip="198.51.100.50", protocol="tcp", dst_port=443),
        )
        self.assertFalse(res_asm.allowed)
        self.assertEqual(res_asm.break_point.device_id, "hq-f5-ltm")
        self.assertEqual(res_asm.break_point.stage, "ASM_WAF")

        # 3. APM Resource ACL block on SSH/22
        res_apm = run_trace(
            devs, edges,
            TraceRequest(src_ip="10.30.10.25", dst_ip="10.10.50.101", protocol="tcp", dst_port=22),
        )
        self.assertFalse(res_apm.allowed)
        self.assertEqual(res_apm.break_point.device_id, "hq-f5-ltm")
        self.assertEqual(res_apm.break_point.stage, "APM_ACCESS")

        # 4. GTM Wide IP offline break
        res_gtm_down = run_trace(
            devs, edges,
            TraceRequest(src_ip="10.30.10.25", dst_ip="0.0.0.0", fqdn="legacy.company.com", protocol="tcp", dst_port=8080),
        )
        self.assertFalse(res_gtm_down.allowed)
        self.assertEqual(res_gtm_down.break_point.stage, "GTM_DNS")

    def test_bulk_csv_device_import(self) -> None:
        client = self._authed_client()
        tmpl = client.get("/api/credentials/csv-template")
        self.assertEqual(tmpl.status_code, 200)
        self.assertIn("hostname,mgmt_ip,vendor", tmpl.text)
        self.assertIn("poll_interval_sec", tmpl.text)

        sample_csv = "\n".join([
            "# Comment line should be skipped",
            "Hostname,IP,Vendor,Role,Site,Transport,Username,Password,Persist_Credentials,poll_interval_sec",
            "BULK-RTR-1,192.0.2.10,cisco,router,HQ,ssh,netops,TopSecret1,false,2",
            "BULK-F5-1,192.0.2.11,f5,adc,HQ,rest_api,admin,TopSecret2,false,2m",
            "BULK-BAD-1,192.0.2.12,unknown_vendor,router,HQ,ssh,admin,TopSecret3,false,60",
            "MISSING-IP,,palo_alto,firewall,HQ,ssh,admin,TopSecret4,false,60",
        ])
        res = client.post(
            "/api/credentials/import-csv",
            data={"csv_text": sample_csv, "persist_default": "false", "auto_pull": "false"},
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["imported_count"], 2)
        self.assertEqual(body["failed_count"], 2)
        # Ensure plaintext passwords are NEVER echoed back
        self.assertNotIn("TopSecret", str(body))
        vendors = {d["hostname"]: d["vendor"] for d in body["imported"]}
        intervals = {d["hostname"]: d["poll_interval_sec"] for d in body["imported"]}
        self.assertEqual(vendors["BULK-RTR-1"], "cisco_ios")
        self.assertEqual(vendors["BULK-F5-1"], "f5_bigip")
        self.assertEqual(intervals["BULK-RTR-1"], 10)   # clamped to 10s safe minimum!
        self.assertEqual(intervals["BULK-F5-1"], 120)   # 2m parsed cleanly to 120s!
        # Clean up session-only test credentials
        for d in body["imported"]:
            client.delete(f"/api/credentials/{d['id']}")

    def test_health_neighbors_traffic_and_node_down(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")
        hr = client.get("/api/health-report").json()
        cats = {a["category"] for a in hr["alerts"]}
        self.assertIn("BGP_DOWN", cats)
        self.assertIn("EIGRP_DOWN", cats)
        self.assertIn("RIP_DOWN", cats)
        self.assertIn("STATIC_DOWN", cats)
        self.assertIn("TRAFFIC_ANOMALY", cats)
        self.assertGreaterEqual(hr["summary"]["protocols"]["ospf"]["up"], 4)
        self.assertEqual(hr["summary"]["protocols"]["eigrp"]["up"], 1)
        self.assertEqual(hr["summary"]["protocols"]["eigrp"]["down"], 1)

        # Simulate HQ-CORE-RTR going DOWN -> trace must drop at NODE_DOWN!
        r_down = client.patch("/api/devices/hq-core-rtr/status?status=offline")
        self.assertEqual(r_down.status_code, 200)
        hr_down = client.get("/api/health-report").json()
        self.assertEqual(hr_down["summary"]["nodes_down"], 1)
        tr = client.post("/api/trace", json={"src_ip": "10.30.10.25", "dst_ip": "10.10.50.100", "protocol": "tcp", "dst_port": 443}).json()
        self.assertFalse(tr["allowed"])
        self.assertEqual(tr["break_point"]["device_id"], "hq-core-rtr")
        self.assertEqual(tr["break_point"]["stage"], "NODE_DOWN")

        # Recover HQ-CORE-RTR back to online
        client.patch("/api/devices/hq-core-rtr/status?status=online")
        self.assertEqual(client.get("/api/health-report").json()["summary"]["nodes_down"], 0)

        # Verify Cisco IOS BGP, OSPF & EIGRP neighbor parsing
        raw_ios = (
            "198.51.100.1    4  64512   1023   1018    1    0    0 41d12h          912\n"
            "198.51.100.254  4  65200      0      0    0    0    0 never        Active\n"
            "10.255.0.2      1   FULL/DR        00:00:35    10.255.0.2      GigabitEthernet0/1\n"
            "10.255.1.2      1   INIT/-         00:00:12    10.255.1.2      GigabitEthernet0/2\n"
            "EIGRP-IPv4 Neighbors for AS(100)\n"
            "0   10.255.3.2      Gi0/3             12 01:14:22   14   200  0  45\n"
            "1   10.255.99.2     Gi0/4              0 00:00:00   10   200  0  12\n"
        )
        dev = get_adapter(VendorType.CISCO_IOS).parse("TEST-NBR-RTR", {"nbr": raw_ios})
        self.assertEqual(len(dev.routing_neighbors), 6)
        self.assertEqual(sum(1 for n in dev.routing_neighbors if n.is_up), 3)
        self.assertEqual(sum(1 for n in dev.routing_neighbors if not n.is_up), 3)
        eigrp_peers = [n for n in dev.routing_neighbors if n.protocol == "eigrp"]
        self.assertEqual(len(eigrp_peers), 2)
        self.assertEqual(eigrp_peers[0].remote_as, 100)

    def test_full_ops_suite(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")

        # 1. MTU / MSS Check on Silver Peak tunnel trace
        tr = client.post("/api/trace", json={"src_ip": "10.30.10.25", "dst_ip": "10.10.50.100", "protocol": "tcp", "dst_port": 443}).json()
        self.assertEqual(tr["min_mtu"], 1400)
        self.assertTrue(any("1360" in w for w in tr["mtu_warnings"]))

        # 2. Snapshot & Drift Diff
        s1 = client.post("/api/snapshots", json={"label": "Baseline"}).json()
        client.patch("/api/devices/hq-core-rtr/status?status=offline")
        diff = client.get(f"/api/snapshots/diff?old_id={s1['id']}").json()
        self.assertTrue(any(c["category"] == "NODE_STATUS" for c in diff["changes"]))
        client.patch("/api/devices/hq-core-rtr/status?status=online")

        # 3. Pre-Change What-If (inject permit on Check Point ONLY -> uncovers next hidden block on FortiGate!)
        wi_partial = client.post("/api/trace/what-if", json={
            "trace": {"src_ip": "10.30.10.25", "dst_ip": "10.60.20.15", "protocol": "tcp", "dst_port": 5432},
            "overrides": {"add_policies": [{"device_id": "hq-cp-sec", "dst_cidr": "10.60.20.0/24", "dst_port": 5432, "action": "allow"}]},
        }).json()
        self.assertFalse(wi_partial["allowed"])
        self.assertEqual(wi_partial["break_point"]["device_id"], "dc-fgt-01")
        # Inject permit on BOTH Check Point AND FortiGate -> passes end-to-end!
        wi = client.post("/api/trace/what-if", json={
            "trace": {"src_ip": "10.30.10.25", "dst_ip": "10.60.20.15", "protocol": "tcp", "dst_port": 5432},
            "overrides": {"add_policies": [
                {"device_id": "hq-cp-sec", "dst_cidr": "10.60.20.0/24", "dst_port": 5432, "action": "allow"},
                {"device_id": "dc-fgt-01", "dst_cidr": "10.60.20.0/24", "dst_port": 5432, "action": "allow"},
            ]},
        }).json()
        self.assertTrue(wi["allowed"], wi["summary"])
        # Confirm live DB was NOT mutated
        live = client.post("/api/trace", json={"src_ip": "10.30.10.25", "dst_ip": "10.60.20.15", "protocol": "tcp", "dst_port": 5432}).json()
        self.assertFalse(live["allowed"])

        # 4. Bulk Flow Audit Matrix
        csv_flows = "label,src_ip,dst_ip,protocol,dst_port\nERP,10.30.10.25,10.10.50.100,tcp,443\nDB,10.30.10.25,10.60.20.15,tcp,5432\n"
        ba = client.post("/api/audit/bulk-trace", data={"csv_text": csv_flows}).json()
        self.assertEqual(ba["total"], 2)
        self.assertEqual(ba["allowed"], 1)
        self.assertEqual(ba["blocked"], 1)
        self.assertIn("ERP", ba["csv_report"])

        # 5. Firewall Rule Auditor (shadowed rule detection)
        fw = client.get("/api/audit/firewall-rules").json()
        self.assertGreaterEqual(fw["shadowed"], 1)

        # 6. Traceroute Comparator
        tr_cmp = client.post("/api/trace/compare", json={
            "raw_traceroute": "1  10.30.10.1  1ms\n2  198.51.100.2  8ms\n3  10.255.0.2  9ms\n",
            "trace": {"src_ip": "10.30.10.25", "dst_ip": "10.50.10.10", "protocol": "tcp", "dst_port": 443},
        }).json()
        self.assertGreaterEqual(len(tr_cmp["comparison"]), 3)

        # 7. L2 / HA / STP Audit
        l2 = client.get("/api/audit/l2").json()
        self.assertGreaterEqual(len(l2["ha_pairs"]), 3)
        self.assertIn("DC-ARUBA-SW1", l2["stp_roots"])
        self.assertGreaterEqual(len(l2["port_channels"]), 1)

        # 8. Draw.io XML & HTML RCA Report exports
        xml = client.get("/api/export/drawio")
        self.assertEqual(xml.status_code, 200)
        self.assertIn("<mxfile", xml.text)
        rep = client.post("/api/export/report", json={"src_ip": "10.30.10.25", "dst_ip": "10.60.20.15", "protocol": "tcp", "dst_port": 5432})
        self.assertEqual(rep.status_code, 200)
        self.assertIn("Root-Cause Break Point", rep.text)

        # 9. Polling Config & Run-Now
        client.post("/api/polling/config", json={"enabled": True, "interval_minutes": 10, "webhook_url": ""})
        pr = client.post("/api/polling/run-now").json()
        self.assertEqual(pr["status"], "ok")

        # 10. RBAC Users + Audit Log
        self.assertEqual(client.post("/api/users", json={"username": "noc_ro", "password": "SafePassword99!", "role": "readonly"}).status_code, 200)
        self.assertEqual(client.post("/api/auth/login", json={"username": "noc_ro", "password": "SafePassword99!"}).status_code, 200)
        self.assertEqual(client.post("/api/auth/login", json={"username": "noc_ro", "password": "wrong"}).status_code, 401)
        self.assertGreaterEqual(len(client.get("/api/audit-log").json()), 4)

    def test_nextgen_noc_features(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")

        # 1. Auto-monitor config & state-change deduplication
        cfg = client.get("/api/polling/config").json()
        self.assertIn("monitor_running", cfg)
        r1 = client.post("/api/polling/run-now").json()
        self.assertEqual(r1["status"], "ok")
        r2 = client.post("/api/polling/run-now").json()
        self.assertEqual(r2["new_alerts_count"], 0)  # Deduplicated — zero spam!

        # 2. Syslog / SNMP Trap ingestion
        ev = client.post("/api/events/ingest", json={"source": "syslog", "message": "HQ-CORE-RTR: %BGP-5-ADJCHANGE: neighbor 198.51.100.254 Down"}).json()
        self.assertEqual(ev["severity"], "critical")
        self.assertEqual(ev["category"], "BGP_TRAP")
        self.assertGreaterEqual(len(client.get("/api/events").json()), 1)

        # 3. NetFlow & Hardware health
        nf = client.get("/api/telemetry/netflow").json()
        self.assertGreater(nf["total_mbps"], 0)
        hw = client.get("/api/telemetry/hardware").json()
        self.assertTrue(any(h.get("psu_status") == "degraded" for h in hw))

        # 4. MAC OUI Vendor lookup
        mac_a = client.get("/api/audit/mac-anomalies").json()
        self.assertTrue(any("VMware" in o["vendor"] for o in mac_a["oui_inventory"]))

        # 5. Config Backup, Diff & Golden-Config Compliance
        bk = client.post("/api/compliance/backup", json={"device_id": "hq-core-rtr"}).json()
        self.assertEqual(bk["created_count"], 1)
        b_id = bk["backups"][0]["id"]
        df = client.get(f"/api/compliance/diff?old_id={b_id}&new_id={b_id}").json()
        self.assertIn("No configuration differences", df["diff"])
        comp = client.get("/api/compliance/scan").json()
        self.assertGreater(comp["total_findings"], 0)

        # 6. Approval-gated Remediation Push (dry-run + auto rollback snapshot)
        blocked = client.post("/api/remediation/execute", json={"device_id": "hq-core-rtr", "cli_text": "ip route 10.99.99.50 255.255.255.255 10.255.1.2", "approved": False})
        self.assertEqual(blocked.status_code, 400)
        ok_rem = client.post("/api/remediation/execute", json={"device_id": "hq-core-rtr", "cli_text": "ip route 10.99.99.50 255.255.255.255 10.255.1.2", "approved": True, "live_push": False}).json()
        self.assertEqual(ok_rem["mode"], "dry_run")
        self.assertIsNotNone(ok_rem["rollback_snapshot_id"])

        # 7. ITSM Ticket & Cloud/Hybrid resources
        tkt = client.post("/api/integrations/ticket", json={"title": "Test BGP Alert", "priority": "P1"}).json()
        self.assertEqual(tkt["status"], "queued_locally")
        clouds = client.get("/api/cloud/resources").json()
        self.assertEqual({c["provider"] for c in clouds}, {"AWS", "Azure", "GCP"})

        # 8. PCAP / tcpdump Analyzer
        pcap = client.post("/api/pcap/analyze", data={"tcpdump_text": "12:01:02.1 IP 10.30.10.25.5000 > 10.60.20.15.5432: Flags [S]\n12:01:02.2 IP 10.60.20.15.5432 > 10.30.10.25.5000: Flags [R.]"}).json()
        self.assertEqual(pcap["packet_count"], 2)
        self.assertEqual(pcap["rst_count"], 1)

    def test_persistent_incidents_and_fetch_duration(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")

        # Simulate HA Failover + Interface Down on HQ-PA-EDGE
        r_ha = client.patch("/api/devices/hq-pa-edge/simulate-incident?kind=ha_failover")
        self.assertEqual(r_ha.status_code, 200)
        r_if = client.patch("/api/devices/hq-pa-edge/simulate-incident?kind=intf_down")
        self.assertEqual(r_if.status_code, 200)

        hr = client.get("/api/health-report").json()
        self.assertIn("fetch_duration_ms", hr)
        self.assertGreaterEqual(hr["fetch_duration_ms"], 0)
        pa_incs = hr["active_incidents"].get("hq-pa-edge", [])
        pa_cats = {i["category"] for i in pa_incs}
        self.assertIn("HA_FAILOVER", pa_cats)
        self.assertIn("INTERFACE_DOWN", pa_cats)
        self.assertIn("STATIC_DOWN", pa_cats)

        # Recover clears HA_FAILOVER & INTERFACE_DOWN
        client.patch("/api/devices/hq-pa-edge/simulate-incident?kind=recover")
        hr_after = client.get("/api/health-report").json()
        pa_cats_after = {i["category"] for i in hr_after["active_incidents"].get("hq-pa-edge", [])}
        self.assertNotIn("HA_FAILOVER", pa_cats_after)
        self.assertNotIn("INTERFACE_DOWN", pa_cats_after)

    def test_fortigate_vm64_physical_and_cfg_interfaces(self) -> None:
        raw_phys = """
== [onboard]
    ==[port1]
        mode: dhcp
        ip: 192.168.162.145 255.255.255.0
        status: up
        speed: 1000Mbps (Duplex: full)
    ==[port2]
        mode: static
        ip: 10.0.0.1 255.255.255.0
        status: up
        speed: 1000Mbps (Duplex: full)
    ==[port3]
        mode: static
        ip: 0.0.0.0 0.0.0.0
        status: down
        speed: n/a
    ==[port4]
        mode: static
        ip: 0.0.0.0 0.0.0.0
        status: down
        speed: n/a
"""
        raw_cfg = """
config system interface
    edit "port1"
        set vdom "root"
        set mode dhcp
        set allowaccess ping https ssh http fgfm
    next
    edit "port2"
        set vdom "root"
        set ip 10.0.0.1 255.255.255.0
        set allowaccess ping
    next
    edit "ssl.root"
        set vdom "root"
        set type tunnel
    next
end
"""
        raw_arp = """
Address           Age(min)   Hardware Addr      Interface
192.168.162.1     0          00:50:56:c0:00:08  port1
10.0.0.10         1          00:0c:29:aa:bb:cc  port2
"""
        raw_rt = """
S*      0.0.0.0/0 [5/0] via 192.168.162.2, port1
C       10.0.0.0/24 is directly connected, port2
C       192.168.162.0/24 is directly connected, port1
"""
        dev = get_adapter(VendorType.FORTINET).parse(
            "firewall",
            {"interfaces_phys": raw_phys, "interfaces_cfg": raw_cfg, "arp": raw_arp, "routes": raw_rt},
            mgmt_ip="192.168.162.145",
        )
        imap = {i.name: i for i in dev.interfaces}
        self.assertGreaterEqual(len(imap), 5)
        self.assertEqual(imap["port1"].ip, "192.168.162.145")
        self.assertEqual(imap["port1"].mask_len, 24)
        self.assertTrue(imap["port1"].oper_up)
        self.assertEqual(imap["port2"].ip, "10.0.0.1")
        self.assertTrue(imap["port2"].oper_up)
        self.assertFalse(imap["port3"].oper_up)
        self.assertFalse(imap["port4"].oper_up)
        self.assertIn("ssl.root", imap)
        self.assertEqual(len(dev.arp_table), 2)
        self.assertEqual(len(dev.routes), 3)

    def test_alert_suppress_and_remark_planned_maintenance(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")

        hr0 = client.get("/api/health-report").json()
        bgp_alert = next(a for a in hr0["alerts"] if a["category"] == "BGP_DOWN")
        initial_total = hr0["summary"]["total_alerts"]

        # Validation: missing INC / reason returns 400
        self.assertEqual(client.post("/api/alerts/suppress", json={"alert_id": bgp_alert["id"], "mode": "suppress"}).status_code, 400)

        # 1. Suppress mode removes alert from active alerts & increments suppressed_count
        s_sup = client.post("/api/alerts/suppress", json={
            "alert_id": bgp_alert["id"], "device_id": bgp_alert["device_id"],
            "hostname": bgp_alert["hostname"], "title": bgp_alert["title"],
            "mode": "suppress", "incident_number": "CHG0012345",
            "reason": "Planned BGP carrier cutover", "duration_minutes": 120,
        })
        self.assertEqual(s_sup.status_code, 200)
        sup_id = s_sup.json()["id"]
        hr_sup = client.get("/api/health-report").json()
        self.assertEqual(hr_sup["summary"]["total_alerts"], initial_total - 1)
        self.assertEqual(hr_sup["summary"]["suppressed_count"], 1)
        self.assertFalse(any(a["id"] == bgp_alert["id"] for a in hr_sup["alerts"]))

        # 2. Remark mode keeps alert active with INC/CHG remark attached
        s_rem = client.post("/api/alerts/suppress", json={
            "alert_id": bgp_alert["id"], "device_id": bgp_alert["device_id"],
            "hostname": bgp_alert["hostname"], "title": bgp_alert["title"],
            "mode": "remark", "incident_number": "INC0099887",
            "reason": "Monitoring DR circuit during maintenance", "duration_minutes": 60,
        })
        self.assertEqual(s_rem.status_code, 200)
        rem_id = s_rem.json()["id"]
        hr_rem = client.get("/api/health-report").json()
        self.assertEqual(hr_rem["summary"]["total_alerts"], initial_total)
        matched = next(a for a in hr_rem["alerts"] if a["id"] == bgp_alert["id"])
        self.assertEqual(matched["suppression"]["incident_number"], "INC0099887")
        inc_entry = next(i for i in hr_rem["active_incidents"][bgp_alert["device_id"]] if i["alert_id"] == bgp_alert["id"])
        self.assertEqual(inc_entry["remark"]["incident_number"], "INC0099887")

        # 3. Restore cancels suppression cleanly
        self.assertEqual(client.delete(f"/api/alerts/suppressions/{rem_id}").status_code, 200)
        client.delete(f"/api/alerts/suppressions/{sup_id}")
        hr_restored = client.get("/api/health-report").json()
        self.assertEqual(hr_restored["summary"]["suppressed_count"], 0)
        restored = next(a for a in hr_restored["alerts"] if a["id"] == bgp_alert["id"])
        self.assertNotIn("suppression", restored)

    def test_auto_discover_unmanaged_neighbors_and_all_vendor_lldp_arp(self) -> None:
        # 1. Sample topology discovers unmanaged routing peers, route next-hops, ARP & MAC hosts without duplicating managed devices
        devs, _ = build_sample_topology()
        edges, _ = build_topology(devs)
        disc_nodes, disc_edges = discover_unmanaged_neighbors(devs, edges)
        managed_hosts = {d.hostname.lower() for d in devs}
        self.assertGreaterEqual(len(disc_nodes), 4)
        self.assertEqual(len(disc_edges), len([e for e in disc_edges if e.details.get("discovered")]))
        disc_ips = {n["ip"] for n in disc_nodes if n["ip"]}
        # Unmanaged peers/gateways present in sample topology
        self.assertTrue(any(ip in disc_ips for ip in ("198.51.100.254", "10.255.99.2", "10.40.10.254", "203.0.113.254")))
        for dn in disc_nodes:
            self.assertNotIn(dn["hostname"].lower(), managed_hosts)
            self.assertTrue(dn["is_discovered"])

        # 2. Single FortiGate discovers route gateway + ARP hosts + LLDP neighbor
        fgt = get_adapter(VendorType.FORTINET).parse(
            "firewall",
            {
                "interfaces_phys": "==[port1]\n ip: 192.168.162.145 255.255.255.0\n status: up\n==[port2]\n ip: 10.0.0.1 255.255.255.0\n status: up\n",
                "routes": "S* 0.0.0.0/0 [5/0] via 192.168.162.2, port1\nC 10.0.0.0/24 is directly connected, port2\n",
                "arp": "192.168.162.1 0 00:50:56:c0:00:08 port1\n10.0.0.50 1 00:0c:29:11:22:33 port2\n",
                "lldp": "port2 00:11:22:33:44:55 Gi1/0/1 CORE-SW-01\n",
            },
            mgmt_ip="192.168.162.145",
        )
        fgt_edges, _ = build_topology([fgt])
        f_disc, f_dedges = discover_unmanaged_neighbors([fgt], fgt_edges)
        f_ips = {n["ip"] for n in f_disc if n["ip"]}
        f_hosts = {n["hostname"] for n in f_disc}
        self.assertIn("192.168.162.2", f_ips)
        self.assertIn("192.168.162.1", f_ips)
        self.assertIn("10.0.0.50", f_ips)
        self.assertIn("CORE-SW-01", f_hosts)
        self.assertGreaterEqual(len(f_dedges), 4)

        # 3. Cisco IOS LLDP detail block, CDP remote_ip deduplication & HP/Aruba LLDP table parsing
        ios = get_adapter(VendorType.CISCO_IOS).parse(
            "R1",
            {
                "lldp": "Local Intf: Gi0/1\nPort id: eth0\nSystem Name: UNMANAGED-FW\n",
                "cdp": "Device ID: R-6.lab.local\nEntry address(es):\n  IP address: 192.168.162.12\nInterface: FastEthernet0/0,  Port ID (outgoing port): FastEthernet0/0\n",
            },
        )
        self.assertEqual(len(ios.neighbors), 2)
        cdp_n = next(n for n in ios.neighbors if n.protocol == "cdp")
        self.assertEqual(cdp_n.remote_device, "R-6.lab.local")
        self.assertEqual(cdp_n.remote_ip, "192.168.162.12")
        lldp_n = next(n for n in ios.neighbors if n.protocol == "lldp")
        self.assertEqual(lldp_n.remote_device, "UNMANAGED-FW")
        aruba = get_adapter(VendorType.HP_ARUBA).parse(
            "SW1",
            {"lldp": "1/1/48  00:11:22:33:44:55  port3  DC-EDGE-FGT\n"},
        )
        self.assertEqual(len(aruba.neighbors), 1)
        self.assertEqual(aruba.neighbors[0].remote_device, "DC-EDGE-FGT")

        # 4. API /api/topology exposes discovered_nodes
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")
        topo = client.get("/api/topology").json()
        self.assertIn("discovered_nodes", topo)
        self.assertGreaterEqual(len(topo["discovered_nodes"]), 4)

    def test_company_dashboard_and_position_preserved_on_repoll(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")
        topo = client.get("/api/topology?lab_id=sample").json()
        # All sample devices are tagged as Demo
        self.assertTrue(all(d.get("company") == "Demo" for d in topo["devices"]))

        # Drag HQ-CORE-RTR to custom position (555, 444)
        self.assertEqual(client.patch("/api/devices/hq-core-rtr/position", json={"x": 555, "y": 444}).status_code, 200)
        # Re-importing/upserting device with no x/y MUST preserve (555, 444)!
        imp = client.post("/api/devices/import-offline", json={
            "hostname": "HQ-CORE-RTR", "vendor": "cisco_ios", "mgmt_ip": "10.255.0.1",
            "company": "Acme Corp", "site": "HQ", "raw_text": "interface Gi0/0\n ip address 10.255.0.1 255.255.255.252\n",
        })
        self.assertEqual(imp.status_code, 200)
        dev = client.get("/api/devices/hq-core-rtr").json()
        self.assertEqual(dev["x"], 555)
        self.assertEqual(dev["y"], 444)
        self.assertEqual(dev["company"], "Acme Corp")

        # Update company via PATCH /api/devices/{id}/company
        r_comp = client.patch("/api/devices/hq-core-rtr/company", json={"company": "Globex Ltd"})
        self.assertEqual(r_comp.status_code, 200)
        self.assertEqual(client.get("/api/devices/hq-core-rtr").json()["company"], "Globex Ltd")

    def test_blank_labs_isolation_and_lifecycle(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")
        labs0 = client.get("/api/labs").json()
        self.assertTrue(any(l["id"] == "sample" and l["is_sample"] for l in labs0))

        # Create a brand-new blank lab
        r_lab = client.post("/api/labs", json={"name": "Acme Prod Lab", "company": "Acme Corp", "description": "Isolated prod workspace"})
        self.assertEqual(r_lab.status_code, 200, r_lab.text)
        lid = r_lab.json()["id"]

        # Blank lab starts with 0 devices & mode == "empty"
        topo_blank = client.get(f"/api/topology?lab_id={lid}").json()
        self.assertEqual(len(topo_blank["devices"]), 0)
        self.assertEqual(topo_blank["mode"], "empty")
        self.assertEqual(len(topo_blank["scenarios"]), 0)

        # Sample lab still has all 9 devices untouched
        topo_sample = client.get("/api/topology?lab_id=sample").json()
        self.assertEqual(len(topo_sample["devices"]), 9)

        # Add a device strictly into the blank lab
        imp = client.post("/api/devices/import-offline", json={
            "hostname": "ACME-EDGE-FW", "vendor": "fortinet", "mgmt_ip": "10.99.0.1",
            "company": "Acme Corp", "lab_id": lid, "site": "HQ",
            "raw_text": "==[port1]\n ip: 10.99.0.1 255.255.255.0\n status: up\n",
        })
        self.assertEqual(imp.status_code, 200)
        self.assertEqual(len(client.get(f"/api/topology?lab_id={lid}").json()["devices"]), 1)
        self.assertEqual(len(client.get("/api/topology?lab_id=sample").json()["devices"]), 9)

        # Delete blank lab cleanly -> removes its device, keeps Sample Lab intact
        self.assertEqual(client.delete(f"/api/labs/{lid}").status_code, 200)
        self.assertFalse(any(l["id"] == lid for l in client.get("/api/labs").json()))
        self.assertEqual(len(client.get("/api/topology?lab_id=sample").json()["devices"]), 9)

    def test_duplicate_router_prevention_by_mgmt_ip(self) -> None:
        client = self._authed_client()
        lid = client.post("/api/labs", json={"name": "Dedup Test Lab", "company": "Test"}).json()["id"]
        try:
            # 1. Saving same router twice with different hostnames but identical mgmt_ip updates in place
            c1 = client.post("/api/credentials", json={
                "hostname": "R1-OLD", "mgmt_ip": "192.0.2.77", "vendor": "cisco_ios",
                "lab_id": lid, "username": "admin", "password": "pw1", "persist_credentials": False,
            }).json()
            c2 = client.post("/api/credentials", json={
                "hostname": "R1-NEW", "mgmt_ip": "192.0.2.77", "vendor": "cisco_ios",
                "lab_id": lid, "username": "admin", "password": "", "persist_credentials": False,
            }).json()
            self.assertEqual(c1["id"], c2["id"])
            self.assertTrue(c2["has_password"])  # Preserved secret when password left blank!
            client.delete(f"/api/credentials/{c1['id']}")

            # 2. Importing same router twice with different hostnames but same mgmt_ip keeps 1 device + position
            client.post("/api/devices/import-offline", json={
                "hostname": "GW-192-0-2-77", "vendor": "cisco_ios", "mgmt_ip": "192.0.2.77",
                "lab_id": lid, "raw_text": "interface Gi0/0\n ip address 192.0.2.77 255.255.255.0\n",
            })
            d1 = client.get(f"/api/topology?lab_id={lid}").json()["devices"][0]
            client.patch(f"/api/devices/{d1['id']}/position", json={"x": 420, "y": 310})
            client.post("/api/devices/import-offline", json={
                "hostname": "CORE-R1", "vendor": "cisco_ios", "mgmt_ip": "192.0.2.77",
                "lab_id": lid, "raw_text": "interface Gi0/0\n ip address 192.0.2.77 255.255.255.0\n",
            })
            devs = client.get(f"/api/topology?lab_id={lid}").json()["devices"]
            self.assertEqual(len(devs), 1)
            self.assertEqual(devs[0]["hostname"], "CORE-R1")
            self.assertEqual(devs[0]["x"], 420)
            self.assertEqual(devs[0]["y"], 310)
        finally:
            client.delete(f"/api/labs/{lid}")

    def test_uplink_downlink_classification(self) -> None:
        fgt = get_adapter(VendorType.FORTINET).parse(
            "FGT-EDGE",
            {
                "interfaces_phys": "==[port1]\n ip: 192.168.162.154 255.255.255.0\n status: up\n==[port2]\n ip: 10.0.0.1 255.255.255.0\n status: up\n==[fortilink]\n ip: 10.255.1.1 255.255.255.0\n status: up\n",
                "routes": "S* 0.0.0.0/0 [5/0] via 192.168.162.2, port1\nC 10.0.0.0/24 is directly connected, port2\nC 192.168.162.0/24 is directly connected, port1\n",
                "arp": "192.168.162.2 0 00:50:56:e8:c4:9d port1\n192.168.162.1 0 00:50:56:c0:00:08 port1\n",
            },
            mgmt_ip="192.168.162.154",
        )
        edges, _ = build_topology([fgt])
        _, disc_edges = discover_unmanaged_neighbors([fgt], edges)
        roles = classify_device_links([fgt], edges + disc_edges)
        f_roles = roles[fgt.id]
        self.assertTrue(any(u["interface"] == "port1" and "192.168.162.2" in u["target"] for u in f_roles["uplinks"]))
        dn_ifs = {d["interface"] for d in f_roles["downlinks"]}
        self.assertIn("port2", dn_ifs)
        self.assertIn("fortilink", dn_ifs)
        # Ensure API exposes link_roles
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")
        topo = client.get("/api/topology?lab_id=sample").json()
        self.assertIn("link_roles", topo)
        self.assertIn("hq-pa-edge", topo["link_roles"])

    def test_hard_refresh_endpoint(self) -> None:
        client = self._authed_client()
        client.post("/api/topology/load-sample?replace=true")
        r = client.post("/api/topology/hard-refresh?lab_id=sample")
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["total_devices"], 9)
        self.assertEqual(body["refreshed_count"] + body["failed_count"] + body["skipped_count"], 9)


if __name__ == "__main__":
    unittest.main(verbosity=2)

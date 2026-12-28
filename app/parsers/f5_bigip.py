from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    ApmAccessProfile,
    ArpEntry,
    AsmWafPolicy,
    DeviceRecord,
    DeviceRole,
    GtmPoolMember,
    GtmWideIp,
    Interface,
    LoadBalancerPool,
    PoolMember,
    RouteEntry,
    VendorType,
    VirtualServer,
)
from app.parsers.base import VendorAdapter, normalize_cidr, slugify_id


class F5BigIpAdapter(VendorAdapter):
    vendor = VendorType.F5_BIGIP
    display_name = "F5 BIG-IP (LTM / GTM / APM / ASM)"
    netmiko_device_type = "f5_tmsh"
    default_role = DeviceRole.LOAD_BALANCER
    default_policy_action = "allow"
    order_of_operations = (
        "GTM/DNS Wide IP Resolution -> LTM Virtual Server (VIP:Port) & iRules -> "
        "APM Access Policy / Auth / ACL -> ASM/AWAF Security Policy -> "
        "Pool Member Selection (health monitor) -> SNAT Automap/Pool -> TMM Route Lookup -> Egress"
    )
    ssh_commands = [
        ("self_ip", "list net self"),
        ("routes", "list net route"),
        ("vlans", "list net vlan"),
        ("pools", "list ltm pool"),
        ("virtuals", "list ltm virtual"),
        ("irules", "list ltm rule"),
        ("gtm_wideip", "list gtm wideip a"),
        ("gtm_pool", "list gtm pool a"),
        ("apm_access", "list apm profile access"),
        ("asm_policy", "show asm policy"),
        ("arp", "show net arp"),
    ]
    api_hint = "F5 iControl REST API (/mgmt/tm/ltm, /gtm, /apm, /asm) or SSH (f5_tmsh)"

    def parse(
        self,
        hostname: str,
        raw_outputs: Dict[str, str],
        mgmt_ip: str = "",
        site: str = "Main",
        role: Optional[DeviceRole] = None,
        source_type: str = "offline_import",
    ) -> DeviceRecord:
        combined = "\n".join(raw_outputs.values())
        interfaces: List[Interface] = []
        routes: List[RouteEntry] = []
        pools: List[LoadBalancerPool] = []
        vips: List[VirtualServer] = []
        gtm_wide_ips: List[GtmWideIp] = []
        apm_profiles: List[ApmAccessProfile] = []
        asm_policies: List[AsmWafPolicy] = []
        arp_table: List[ArpEntry] = []
        modules: List[str] = ["LTM"]

        # Self IPs: net self /Common/ext-self { address 10.10.10.5/24 vlan /Common/external }
        for m in re.finditer(r"net self\s+(?:/Common/)?(\S+)\s*\{(.*?)\n\}", combined, re.S):
            sname, body = m.groups()
            addr_m = re.search(r"address\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", body)
            vlan_m = re.search(r"vlan\s+(?:/Common/)?(\S+)", body)
            if addr_m:
                interfaces.append(
                    Interface(
                        name=vlan_m.group(1) if vlan_m else sname,
                        ip=addr_m.group(1),
                        mask_len=int(addr_m.group(2)),
                        zone=vlan_m.group(1) if vlan_m else None,
                    )
                )

        # Routes: net route /Common/default { gw 10.10.10.1 network default }
        for m in re.finditer(r"net route\s+(?:/Common/)?(\S+)\s*\{(.*?)\n\}", combined, re.S):
            rname, body = m.groups()
            gw_m = re.search(r"gw\s+(\d+\.\d+\.\d+\.\d+)", body)
            net_m = re.search(r"network\s+(\S+)", body)
            if net_m:
                pfx = "0.0.0.0/0" if net_m.group(1) == "default" else (normalize_cidr(net_m.group(1)) or "0.0.0.0/0")
                routes.append(RouteEntry(prefix=pfx, next_hop=gw_m.group(1) if gw_m else None, protocol="static", note=rname))

        # Pools: ltm pool /Common/pool_web { members { 10.50.1.10:443 { ... } } }
        for m in re.finditer(r"ltm pool\s+(?:/Common/)?(\S+)\s*\{(.*?)\n\}", combined, re.S):
            pname, body = m.groups()
            members: List[PoolMember] = []
            for mm in re.finditer(r"(?:/Common/)?(\d+\.\d+\.\d+\.\d+):(\d+)\s*\{([^}]*)\}", body):
                mip, mport, mbody = mm.groups()
                status = "down" if "down" in mbody.lower() or "disabled" in mbody.lower() else "up"
                members.append(PoolMember(name=f"{mip}:{mport}", ip=mip, port=int(mport), status=status))
            pools.append(LoadBalancerPool(name=pname, members=members))

        # Virtual Servers: ltm virtual /Common/vs_web { destination 10.10.10.100:443 ip-protocol tcp pool /Common/pool_web source-address-translation { type automap } }
        for m in re.finditer(r"ltm virtual\s+(?:/Common/)?(\S+)\s*\{(.*?)\n\}", combined, re.S):
            vname, body = m.groups()
            dest_m = re.search(r"destination\s+(?:/Common/)?(\d+\.\d+\.\d+\.\d+):(\d+|any|https|http)", body)
            proto_m = re.search(r"ip-protocol\s+(\S+)", body)
            pool_m = re.search(r"pool\s+(?:/Common/)?(\S+)", body)
            snat_mode = "automap" if "automap" in body.lower() else "none"
            if dest_m and pool_m:
                p_raw = dest_m.group(2).lower()
                port = 443 if p_raw == "https" else (80 if p_raw == "http" else (0 if p_raw == "any" else int(p_raw)))
                irules_m = re.search(r"rules\s*\{([^}]+)\}", body)
                irules = [r.split("/")[-1] for r in irules_m.group(1).split()] if irules_m else []
                asm_m = re.search(r"policy\s+(?:/Common/)?(asm_\S+|awaf_\S+)", body, re.I)
                apm_m = re.search(r"access\s+(?:/Common/)?(ap_\S+|apm_\S+)", body, re.I)
                vips.append(
                    VirtualServer(
                        name=vname,
                        vip=dest_m.group(1),
                        port=port,
                        protocol=proto_m.group(1) if proto_m else "tcp",
                        pool_name=pool_m.group(1),
                        snat_mode=snat_mode,
                        enabled="disabled" not in body.lower(),
                        irules=irules,
                        asm_policy=asm_m.group(1) if asm_m else None,
                        apm_profile=apm_m.group(1) if apm_m else None,
                    )
                )

        # GTM Wide IPs: gtm wideip a /Common/erp.company.com { pools { /Common/gp_erp {} } }
        for m in re.finditer(r"gtm wideip a\s+(?:/Common/)?(\S+)\s*\{(.*?)\n\}", combined, re.S):
            wname, body = m.groups()
            gp_m = re.search(r"pools\s*\{\s*(?:/Common/)?(\S+)", body)
            if gp_m:
                gtm_wide_ips.append(GtmWideIp(name=wname, pool_name=gp_m.group(1)))
                if "GTM" not in modules:
                    modules.append("GTM")

        # APM Access Profiles: apm profile access /Common/ap_corp { ... }
        for m in re.finditer(r"apm profile access\s+(?:/Common/)?(\S+)\s*\{(.*?)\n\}", combined, re.S):
            aname, body = m.groups()
            auth = "SAML" if "saml" in body.lower() else ("AD" if "ad" in body.lower() else "LDAP")
            apm_profiles.append(ApmAccessProfile(name=aname, auth_method=auth, mfa_enabled="mfa" in body.lower()))
            if "APM" not in modules:
                modules.append("APM")

        # ASM / AWAF Policies: asm policy /Common/awaf_prod { ... }
        for m in re.finditer(r"asm policy\s+(?:/Common/)?(\S+)\s*\{(.*?)\n\}", combined, re.S):
            pname, body = m.groups()
            mode = "transparent" if "transparent" in body.lower() else "blocking"
            asm_policies.append(AsmWafPolicy(name=pname, enforcement_mode=mode))
            if "ASM" not in modules:
                modules.append("ASM")

        # F5 ARP ("show net arp"): 10.7.0.1  10.7.0.1  00:1b:17:aa:bb:cc  /Common/external  ...
        for m in re.finditer(r"^\s*\S+\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s+(?:/Common/)?(\S+)", combined, re.M):
            arp_table.append(ArpEntry(ip=m.group(1), mac=m.group(2), interface=m.group(3)))

        return DeviceRecord(
            id=slugify_id(hostname),
            hostname=hostname,
            vendor=self.vendor,
            role=role or self.default_role,
            mgmt_ip=mgmt_ip,
            site=site,
            source_type=source_type,
            interfaces=interfaces,
            routes=routes,
            lb_pools=pools,
            virtual_servers=vips,
            arp_table=arp_table,
            f5_modules=modules,
            gtm_wide_ips=gtm_wide_ips,
            apm_profiles=apm_profiles,
            asm_policies=asm_policies,
            default_policy_action=self.default_policy_action,
            raw_outputs=raw_outputs,
        )

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        src = context.get("src_ip", "<SRC_IP>")
        dst = context.get("dst_ip", "<DST_IP>")
        port = context.get("dst_port", 443)
        if stage == "LOAD_BALANCER":
            return (
                f"Restore healthy pool members or check Virtual Server {dst}:{port}",
                f"tmsh show ltm virtual field-fmt | grep -A 10 {dst}\ntmsh show ltm pool members\ntmsh modify ltm pool <POOL_NAME> members modify {{ all {{ state user-up session user-enabled }} }}",
            )
        if stage == "GTM_DNS":
            return (
                f"Check GTM Wide IP pool & DC health monitors for {dst}",
                f"tmsh show gtm wideip a\ntmsh show gtm pool a members\ntmsh show gtm server",
            )
        if stage == "APM_ACCESS":
            return (
                f"Update APM Access Policy / Network Access ACL to permit {dst}:{port}",
                f"tmsh show apm access-info\n# In BIG-IP GUI -> Access -> Profiles / Policies -> Per-Session Policy:\n# Permit TCP/{port} inside ACL / Resource Assignment for {dst}.",
            )
        if stage == "ASM_WAF":
            return (
                f"Review F5 ASM/AWAF block for {src} -> {dst}:{port}",
                f"# Check Event Logs -> Application -> Requests for Support ID\n# Allowlist IP {src} if legitimate or switch enforcement to Transparent during tuning:\ntmsh modify asm policy <POLICY_NAME> enforcement-mode transparent",
            )
        return super().suggest_remediation(stage, context)

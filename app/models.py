from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class VendorType(str, Enum):
    CISCO_IOS = "cisco_ios"
    CISCO_ASA = "cisco_asa"
    PALO_ALTO = "palo_alto"
    FORTINET = "fortinet"
    CHECKPOINT = "checkpoint"
    F5_BIGIP = "f5_bigip"
    HP_ARUBA = "hp_aruba"
    SILVERPEAK = "silverpeak"
    GENERIC = "generic"


class DeviceRole(str, Enum):
    ROUTER = "router"
    SWITCH = "switch"
    FIREWALL = "firewall"
    SDWAN = "sdwan"
    LOAD_BALANCER = "load_balancer"
    CLOUD = "cloud"
    SERVER = "server"


class Interface(BaseModel):
    name: str
    ip: Optional[str] = None
    mask_len: Optional[int] = None
    secondary_ips: List[str] = Field(default_factory=list)
    vrf: str = "default"
    zone: Optional[str] = None
    vlan: Optional[int] = None
    is_trunk: bool = False
    allowed_vlans: List[int] = Field(default_factory=list)
    admin_up: bool = True
    oper_up: bool = True
    mtu: int = 1500
    speed: Optional[str] = None
    mac: Optional[str] = None
    description: str = ""
    security_level: Optional[int] = None  # Cisco ASA security-level 0-100


class VrfInfo(BaseModel):
    name: str
    rd: Optional[str] = None
    description: str = ""
    leaked_to: List[str] = Field(default_factory=list)  # VRFs allowed to leak routes
    route_targets_import: List[str] = Field(default_factory=list)
    route_targets_export: List[str] = Field(default_factory=list)


class RouteEntry(BaseModel):
    prefix: str  # CIDR e.g. "10.20.0.0/16" or "0.0.0.0/0"
    next_hop: Optional[str] = None
    interface: Optional[str] = None
    vrf: str = "default"
    protocol: str = "static"  # connected, static, ospf, bgp, eigrp, sdwan, local
    admin_distance: int = 1
    metric: int = 0
    tunnel_name: Optional[str] = None
    is_blackhole: bool = False
    next_vrf: Optional[str] = None  # For VRF route leak
    tag: Optional[str] = None
    note: str = ""


class PbrRule(BaseModel):
    seq: int = 10
    name: str = "PBR"
    enabled: bool = True
    vrf: str = "default"
    ingress_interface: Optional[str] = None
    src_cidrs: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    dst_cidrs: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    protocol: str = "any"  # tcp, udp, icmp, any
    src_ports: str = "any"
    dst_ports: str = "any"
    action: str = "forward"  # forward, drop, fallback_rib
    set_next_hop: Optional[str] = None
    set_interface: Optional[str] = None
    set_tunnel: Optional[str] = None
    set_vrf: Optional[str] = None
    overlay_name: Optional[str] = None  # Silver Peak BIO / SD-WAN app policy
    app_hint: Optional[str] = None
    note: str = ""


class NatRule(BaseModel):
    seq: int = 10
    name: str = "NAT"
    enabled: bool = True
    nat_type: str = "snat"  # snat, dnat, static, pat, twice, vip, masquerade
    vrf: str = "default"
    src_zone: Optional[str] = None
    dst_zone: Optional[str] = None
    ingress_interface: Optional[str] = None
    egress_interface: Optional[str] = None
    src_cidrs: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    dst_cidrs: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    protocol: str = "any"
    src_ports: str = "any"
    dst_ports: str = "any"
    translated_src: Optional[str] = None  # IP, CIDR, or "interface"
    translated_dst: Optional[str] = None  # IP or CIDR
    translated_port: Optional[int] = None
    bidirectional: bool = False
    note: str = ""


class PolicyRule(BaseModel):
    seq: int = 10
    name: str = "RULE"
    enabled: bool = True
    vrf: str = "default"
    direction: str = "zone"  # inbound, outbound, zone, global
    src_zone: Optional[str] = None
    dst_zone: Optional[str] = None
    ingress_interface: Optional[str] = None
    egress_interface: Optional[str] = None
    src_cidrs: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    dst_cidrs: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    protocol: str = "any"  # tcp, udp, icmp, any
    src_ports: str = "any"
    dst_ports: str = "any"
    action: str = "allow"  # allow, deny, drop, reject
    app_hint: Optional[str] = None
    log: bool = False
    hit_count: int = 0
    note: str = ""


class PoolMember(BaseModel):
    name: str
    ip: str
    port: int
    status: str = "up"  # up, down, disabled
    priority: int = 0


class LoadBalancerPool(BaseModel):
    name: str
    lb_method: str = "round-robin"
    monitor: str = "tcp"
    members: List[PoolMember] = Field(default_factory=list)


class VirtualServer(BaseModel):
    name: str
    vip: str
    port: int  # 0 means any port
    protocol: str = "tcp"
    pool_name: str
    vrf: str = "default"
    vlan: Optional[int] = None
    snat_mode: str = "automap"  # none, automap, pool
    snat_ip: Optional[str] = None
    enabled: bool = True
    status: str = "available"  # available, offline, degraded
    ssl_offload: bool = False
    asm_policy: Optional[str] = None
    apm_profile: Optional[str] = None
    irules: List[str] = Field(default_factory=list)
    gtm_wide_ip: Optional[str] = None
    note: str = ""


class GtmPoolMember(BaseModel):
    name: str
    ip: str
    dc: str = "HQ-DC"
    virtual_server_name: Optional[str] = None
    status: str = "up"  # up, down, standby
    ratio: int = 1


class GtmWideIp(BaseModel):
    name: str  # FQDN e.g. erp.company.com
    record_type: str = "A"  # A, AAAA, CNAME
    pool_name: str
    lb_method: str = "global-availability"  # global-availability, round-robin, topology, ratio
    ttl: int = 30
    enabled: bool = True
    status: str = "available"
    members: List[GtmPoolMember] = Field(default_factory=list)
    note: str = ""


class ApmAccessProfile(BaseModel):
    name: str
    auth_method: str = "SAML"  # AD, LDAP, SAML, OAuth, Local
    auth_server: str = ""
    mfa_enabled: bool = True
    session_timeout_min: int = 480
    lease_pool: Optional[str] = None
    split_tunnel_cidrs: List[str] = Field(default_factory=list)
    allowed_resources: List[Dict[str, Any]] = Field(default_factory=list)  # [{name, dst_cidr, port, action, group}]
    enabled: bool = True
    note: str = ""


class AsmWafPolicy(BaseModel):
    name: str
    enforcement_mode: str = "blocking"  # blocking, transparent
    signature_sets: List[str] = Field(default_factory=list)
    bot_defense: bool = False
    ip_intelligence: bool = False
    blocked_ips: List[str] = Field(default_factory=list)
    blocked_countries: List[str] = Field(default_factory=list)
    blocked_uri_patterns: List[str] = Field(default_factory=list)
    learning_score: int = 100
    violation_count: int = 0
    enabled: bool = True
    note: str = ""


class VpnTunnel(BaseModel):
    name: str
    overlay_type: str = "ipsec"  # ipsec, gre, sdwan_bio, mpls
    peer_ip: Optional[str] = None
    peer_device_id: Optional[str] = None
    local_interface: Optional[str] = None
    tunnel_ip: Optional[str] = None
    vrf: str = "default"
    local_selectors: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    remote_selectors: List[str] = Field(default_factory=lambda: ["0.0.0.0/0"])
    status: str = "up"  # up, down, degraded
    ike_version: str = "IKEv2"
    encryption: str = "AES-256-GCM"
    mtu: int = 1400
    note: str = ""


class VlanInfo(BaseModel):
    vlan_id: int
    name: str = ""
    status: str = "active"


class ArpEntry(BaseModel):
    ip: str
    mac: str
    interface: Optional[str] = None
    vrf: str = "default"


class MacEntry(BaseModel):
    mac: str
    vlan: int
    interface: str


class NeighborEntry(BaseModel):
    local_interface: str
    remote_device: str
    remote_interface: Optional[str] = None
    remote_ip: Optional[str] = None
    protocol: str = "lldp"  # lldp, cdp, bgp, ospf


class RoutingNeighbor(BaseModel):
    protocol: str  # bgp, ospf, rip, eigrp, static
    peer_ip: str
    peer_hostname: Optional[str] = None
    interface: Optional[str] = None
    vrf: str = "default"
    state: str = "up"  # BGP: Established/Active/Idle; OSPF: FULL/DOWN/INIT; RIP/Static: up/down/expired
    is_up: bool = True
    remote_as: Optional[int] = None  # BGP
    router_id: Optional[str] = None  # OSPF
    area: Optional[str] = None  # OSPF
    prefixes_received: int = 0
    uptime: str = ""
    track_object: Optional[str] = None  # Static route IP SLA / BFD
    note: str = ""


class TrafficPattern(BaseModel):
    interface: str
    rx_mbps: float = 0.0
    tx_mbps: float = 0.0
    capacity_mbps: float = 1000.0
    utilization_pct: float = 0.0
    pps: int = 0
    drops: int = 0
    errors: int = 0
    pattern: str = "normal"  # idle, normal, elevated, spike, saturated
    top_protocols: List[Dict[str, Any]] = Field(default_factory=list)  # [{"name": "HTTPS", "pct": 62}]
    note: str = ""


class DeviceRecord(BaseModel):
    id: str
    hostname: str
    vendor: VendorType = VendorType.GENERIC
    role: DeviceRole = DeviceRole.ROUTER
    model: str = ""
    os_version: str = ""
    mgmt_ip: str = ""
    company: str = "Default"
    lab_id: str = "sample"
    site: str = "Main"
    source_type: str = "sample"  # sample, live_ssh, live_api, offline_import
    last_pulled: str = Field(default_factory=utc_now_iso)
    last_pull_duration_ms: Optional[float] = None
    status: str = "online"  # online, offline, warning, error
    error_message: Optional[str] = None
    # Layout hints (persisted when user drags nodes)
    x: Optional[float] = None
    y: Optional[float] = None
    # Normalized state
    interfaces: List[Interface] = Field(default_factory=list)
    vrfs: List[VrfInfo] = Field(default_factory=list)
    routes: List[RouteEntry] = Field(default_factory=list)
    pbr_rules: List[PbrRule] = Field(default_factory=list)
    nat_rules: List[NatRule] = Field(default_factory=list)
    policies: List[PolicyRule] = Field(default_factory=list)
    lb_pools: List[LoadBalancerPool] = Field(default_factory=list)
    virtual_servers: List[VirtualServer] = Field(default_factory=list)
    f5_modules: List[str] = Field(default_factory=list)  # LTM, GTM, APM, ASM
    gtm_wide_ips: List[GtmWideIp] = Field(default_factory=list)
    apm_profiles: List[ApmAccessProfile] = Field(default_factory=list)
    asm_policies: List[AsmWafPolicy] = Field(default_factory=list)
    vpn_tunnels: List[VpnTunnel] = Field(default_factory=list)
    vlans: List[VlanInfo] = Field(default_factory=list)
    arp_table: List[ArpEntry] = Field(default_factory=list)
    mac_table: List[MacEntry] = Field(default_factory=list)
    neighbors: List[NeighborEntry] = Field(default_factory=list)
    routing_neighbors: List[RoutingNeighbor] = Field(default_factory=list)
    traffic_patterns: List[TrafficPattern] = Field(default_factory=list)
    ha_pair: Optional[Dict[str, Any]] = None  # {group, protocol, role: active|standby, peer_hostname, vip}
    stp_root: bool = False
    port_channels: List[Dict[str, Any]] = Field(default_factory=list)  # [{name, members, status, vlans}]
    hardware_health: Optional[Dict[str, Any]] = None  # {cpu_pct, mem_pct, temp_c, psu_status, fan_status, disk_pct, uptime, eos_warning}
    address_objects: Dict[str, List[str]] = Field(default_factory=dict)
    service_objects: Dict[str, str] = Field(default_factory=dict)
    default_policy_action: str = "deny"  # implicit deny for firewalls, allow for pure L3 routers
    raw_outputs: Dict[str, str] = Field(default_factory=dict)
    notes: str = ""


class CredentialProfileInput(BaseModel):
    hostname: str
    mgmt_ip: str
    vendor: VendorType = VendorType.CISCO_IOS
    role: DeviceRole = DeviceRole.ROUTER
    company: str = "Default"
    lab_id: str = "sample"
    site: str = "Main"
    transport: str = "ssh"  # ssh, rest_api
    port: int = 22
    username: str = ""
    password: str = ""
    enable_secret: str = ""
    api_token: str = ""
    verify_ssl: bool = False
    persist_credentials: bool = True  # False = session-only in memory
    poll_interval_sec: int = Field(default=300, ge=10, le=86400)


class CredentialProfilePublic(BaseModel):
    id: str
    hostname: str
    mgmt_ip: str
    vendor: VendorType
    role: DeviceRole
    company: str = "Default"
    lab_id: str = "sample"
    site: str
    transport: str
    port: int
    username: str
    has_password: bool
    has_enable_secret: bool
    has_api_token: bool
    verify_ssl: bool
    persist_credentials: bool
    poll_interval_sec: int = 300
    last_pulled: Optional[str] = None
    last_pull_duration_ms: Optional[float] = None
    last_status: str = "never"
    last_error: Optional[str] = None


class OfflineImportRequest(BaseModel):
    hostname: str
    vendor: VendorType
    role: Optional[DeviceRole] = None
    mgmt_ip: str = ""
    company: str = "Default"
    lab_id: str = "sample"
    site: str = "Imported"
    raw_text: str


class PositionUpdate(BaseModel):
    x: float
    y: float


class TopologyEdge(BaseModel):
    id: str
    source: str
    target: str
    source_interface: str = ""
    target_interface: str = ""
    edge_type: str = "l3"  # l3, l2_trunk, vpn, sdwan, mgmt
    subnet: Optional[str] = None
    vlans: List[int] = Field(default_factory=list)
    status: str = "up"  # up, down, degraded
    label: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)


class TopologyResponse(BaseModel):
    devices: List[DeviceRecord]
    edges: List[TopologyEdge]
    discovered_nodes: List[Dict[str, Any]] = Field(default_factory=list)
    link_roles: Dict[str, Dict[str, List[Dict[str, Any]]]] = Field(default_factory=dict)
    subnets: List[Dict[str, Any]] = Field(default_factory=list)
    vips: List[Dict[str, Any]] = Field(default_factory=list)
    scenarios: List[Dict[str, Any]] = Field(default_factory=list)
    mode: str = "sample"


class TraceRequest(BaseModel):
    src_ip: str
    dst_ip: str
    protocol: str = "tcp"
    dst_port: int = 443
    src_port: int = 52431
    start_device_id: Optional[str] = None
    vrf: Optional[str] = None
    fqdn: Optional[str] = None
    lab_id: Optional[str] = None
    check_return_path: bool = True
    app_hint: Optional[str] = None


class HopStageCheck(BaseModel):
    stage: str  # L2_INGRESS, VIP_LB, DNAT, INGRESS_POLICY, PBR, ROUTING, VPN_TUNNEL, EGRESS_POLICY, SNAT, L2_ARP
    status: str  # pass, match, translate, redirect, warn, drop, skip
    summary: str
    matched_rule: Optional[str] = None
    detail: Optional[str] = None


class TraceHop(BaseModel):
    hop_index: int
    device_id: str
    hostname: str
    vendor: str
    role: str
    vrf_in: str = "default"
    vrf_out: str = "default"
    ingress_interface: Optional[str] = None
    ingress_zone: Optional[str] = None
    egress_interface: Optional[str] = None
    egress_zone: Optional[str] = None
    next_hop_ip: Optional[str] = None
    next_device_id: Optional[str] = None
    edge_id: Optional[str] = None
    tunnel_name: Optional[str] = None
    packet_in: Dict[str, Any] = Field(default_factory=dict)
    packet_out: Dict[str, Any] = Field(default_factory=dict)
    status: str = "allow"  # allow, translated, redirected, tunneled, lb_resolved, warn, drop, delivered
    checks: List[HopStageCheck] = Field(default_factory=list)
    order_of_ops: str = ""
    warnings: List[str] = Field(default_factory=list)


class BreakAnalysis(BaseModel):
    device_id: str
    hostname: str
    vendor: str
    stage: str  # ROUTING, PBR, NAT, POLICY, VPN_TUNNEL, LOAD_BALANCER, L2_ARP, RETURN_PATH, LOOP, BLACKHOLE, NO_SOURCE
    interface: Optional[str] = None
    zone: Optional[str] = None
    vrf: Optional[str] = None
    matched_rule: Optional[str] = None
    reason: str
    remediation_title: str
    remediation_cli: str


class TraceResult(BaseModel):
    allowed: bool
    verdict: str  # ALLOWED, DROPPED, BLACKHOLED, NO_ROUTE, LOOP_DETECTED, ASYMMETRIC_WARNING, RETURN_BROKEN, DELIVERED
    summary: str
    request: TraceRequest
    hops: List[TraceHop] = Field(default_factory=list)
    return_hops: List[TraceHop] = Field(default_factory=list)
    return_allowed: Optional[bool] = None
    asymmetric: bool = False
    break_point: Optional[BreakAnalysis] = None
    return_break_point: Optional[BreakAnalysis] = None
    active_edge_ids: List[str] = Field(default_factory=list)
    return_edge_ids: List[str] = Field(default_factory=list)
    nat_translations: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    min_mtu: int = 1500
    mtu_warnings: List[str] = Field(default_factory=list)
    ecmp_paths: List[Dict[str, Any]] = Field(default_factory=list)

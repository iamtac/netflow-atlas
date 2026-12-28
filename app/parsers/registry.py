from __future__ import annotations

from typing import Dict, List

from app.models import VendorType
from app.parsers.base import VendorAdapter
from app.parsers.checkpoint import CheckPointAdapter
from app.parsers.cisco_asa import CiscoAsaAdapter
from app.parsers.cisco_ios import CiscoIosAdapter
from app.parsers.f5_bigip import F5BigIpAdapter
from app.parsers.fortinet import FortinetAdapter
from app.parsers.hp_aruba import HpArubaAdapter
from app.parsers.palo_alto import PaloAltoAdapter
from app.parsers.silverpeak import SilverPeakAdapter

_ADAPTERS: Dict[VendorType, VendorAdapter] = {
    VendorType.CISCO_IOS: CiscoIosAdapter(),
    VendorType.CISCO_ASA: CiscoAsaAdapter(),
    VendorType.PALO_ALTO: PaloAltoAdapter(),
    VendorType.FORTINET: FortinetAdapter(),
    VendorType.CHECKPOINT: CheckPointAdapter(),
    VendorType.F5_BIGIP: F5BigIpAdapter(),
    VendorType.HP_ARUBA: HpArubaAdapter(),
    VendorType.SILVERPEAK: SilverPeakAdapter(),
}


def get_adapter(vendor: VendorType | str) -> VendorAdapter:
    if isinstance(vendor, str):
        try:
            vendor = VendorType(vendor)
        except ValueError:
            return _ADAPTERS[VendorType.CISCO_IOS]
    return _ADAPTERS.get(vendor, _ADAPTERS[VendorType.CISCO_IOS])


def list_vendors() -> List[Dict[str, str]]:
    return [
        {
            "id": v.value,
            "name": adapter.display_name,
            "default_role": adapter.default_role.value,
            "order_of_ops": adapter.order_of_operations,
            "api_hint": adapter.api_hint,
            "ssh_commands": [cmd for _, cmd in adapter.ssh_commands],
        }
        for v, adapter in _ADAPTERS.items()
    ]

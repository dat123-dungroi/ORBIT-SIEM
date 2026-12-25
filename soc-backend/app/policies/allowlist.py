import ipaddress
from typing import Tuple, Optional
from app.config import settings

def validate_ip(ip_str: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(ip_str.strip()))
    except ValueError:
        return None

def is_allowlisted(ip_str: str) -> Tuple[bool, str]:
    valid = validate_ip(ip_str)
    if not valid:
        return False, "Invalid IP"
    policy = settings.get_policy()
    allowlist = set(policy.get("allowlist", []))
    if valid in allowlist:
        return True, f"IP {valid} is protected by SOC allowlist"
    return False, ""

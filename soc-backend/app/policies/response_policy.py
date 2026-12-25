from typing import Tuple
from app.config import settings
from app.policies.allowlist import validate_ip, is_allowlisted

def evaluate_auto_block(incident: dict, confidence: int, waf_target: str, current_blocked_count: int) -> Tuple[bool, str]:
    policy = settings.get_policy()
    if not policy.get("auto_block_enabled", False):
        return False, "Auto-block disabled by policy"

    sev = (incident.get("severity") or "").lower()
    if sev != policy.get("auto_block_min_severity", "critical"):
        return False, f"Severity {sev} below auto-block threshold"

    if confidence < policy.get("confidence_threshold", 80):
        return False, f"Confidence {confidence} below threshold"

    ip = validate_ip(incident.get("source_ip", ""))
    if not ip:
        return False, "Invalid source IP"

    blocked_allow, reason = is_allowlisted(ip)
    if blocked_allow:
        return False, reason

    if waf_target not in policy.get("managed_waf_targets", []):
        return False, f"Target {waf_target} is not a managed WAF"

    if incident.get("status") == "CONTAINED" and incident.get("response_status") == "VERIFIED":
        return False, "Incident is already contained and verified"

    if current_blocked_count >= policy.get("max_blocked_ips", 50):
        return False, "Max blocked IPs limit reached"

    return True, "Policy satisfied for automated block"

from typing import FrozenSet

# Strict Read-Only Allowlist for WAF-NOVA (Defense-in-Depth)
ALLOWED_TOOLS: FrozenSet[str] = frozenset({
    "get_soc_overview",
    "list_incidents",
    "get_incident_details",
    "investigate_ip",
    "investigate_website",
    "search_waf_events",
    "get_recent_alerts",
    "get_blocked_ips",
    "get_response_history",
})

FORBIDDEN_TOOL_PATTERNS = (
    "shell", "exec", "bash", "cmd", "sudo", "iptables",
    "kill", "restart", "delete", "unblock", "block_ip",
    "write", "modify", "patch", "reload",
)


def is_tool_allowed(tool_name: str) -> bool:
    if not tool_name or not isinstance(tool_name, str):
        return False
    lower = tool_name.lower()
    if any(p in lower for p in FORBIDDEN_TOOL_PATTERNS):
        return False
    return tool_name in ALLOWED_TOOLS

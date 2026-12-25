import pytest
from app.security.permissions import is_tool_allowed, ALLOWED_TOOLS
from app.audit import scrub_secrets
from app.tool_router import ToolRouter


def test_read_only_allowlist_enforcement():
    assert is_tool_allowed("get_soc_overview") is True
    assert is_tool_allowed("investigate_ip") is True
    assert is_tool_allowed("get_blocked_ips") is True
    assert len(ALLOWED_TOOLS) == 9

    for dangerous in [
        "block_ip", "unblock_ip", "exec_shell", "run_bash",
        "sudo_reload", "delete_incident", "restart_nginx", "write_blocklist",
    ]:
        assert is_tool_allowed(dangerous) is False


def test_router_rejects_forbidden_tool_registration():
    r = ToolRouter()
    async def dummy():
        return {}
    with pytest.raises(ValueError):
        r.register("block_ip", "bad", {}, dummy)


def test_secret_scrubbing():
    fake_google_key = "AIza" + "SyTEST_FIXTURE_000000000000000000"
    raw = f"Error with {fake_google_key} and Bearer supersecrettoken123"
    cleaned = scrub_secrets(raw)
    assert "AIzaSy" not in cleaned
    assert "supersecrettoken123" not in cleaned
    assert "[REDACTED]" in cleaned

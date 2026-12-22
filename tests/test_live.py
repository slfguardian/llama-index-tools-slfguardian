import json

import httpx
import pytest

EXPECTED = {
    "audit_code",
    "check_package",
    "check_prompt",
    "check_command",
    "check_domain",
    "scan_site",
    "check_mcp_server",
    "check_data_leak",
}


@pytest.mark.live
def test_keyless_hosted_mcp_lists_all_eight_tools():
    response = httpx.post(
        "https://mcp.slfguardian.com/mcp",
        headers={
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": "2025-06-18",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        timeout=30.0,
    )
    assert response.status_code == 200
    try:
        data = response.json()
    except ValueError:
        line = next(line for line in response.text.splitlines() if line.startswith("data:"))
        data = json.loads(line[5:].strip())
    assert {tool["name"] for tool in data["result"]["tools"]} == EXPECTED

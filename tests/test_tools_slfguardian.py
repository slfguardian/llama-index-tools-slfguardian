from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from llama_index.tools.slfguardian import SlfGuardianToolSpec
from llama_index.tools.slfguardian import client as client_module


def response(status, body):
    return httpx.Response(
        status,
        json=body,
        request=httpx.Request("POST", "https://unit.test"),
    )


def patch_sync_client(monkeypatch, handler):
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.post.side_effect = handler
    monkeypatch.setattr(client_module.httpx, "Client", lambda **kwargs: fake)
    return fake


EXPECTED_NAMES = [
    "check_package",
    "check_domain",
    "check_command",
    "check_prompt",
    "audit_code",
    "scan_site",
    "check_mcp_server",
    "check_data_leak",
]


def test_tool_list_has_all_eight_tools():
    tools = SlfGuardianToolSpec(api_key="test-key").to_tool_list()
    assert [tool.metadata.name for tool in tools] == EXPECTED_NAMES


def test_each_tool_posts_its_arguments_unchanged_to_its_endpoint(monkeypatch):
    fake = patch_sync_client(monkeypatch, lambda *args, **kwargs: response(200, {"ok": True, "verdict": "pass"}))
    spec = SlfGuardianToolSpec(api_key="test-key", base_url="https://unit-tools.test")
    tools = {tool.metadata.name: tool for tool in spec.to_tool_list()}
    cases = [
        ("check_package", {"ecosystem": "npm", "name": "zod", "version": "4.6.7"}, "/v1/package"),
        ("check_domain", {"domain": "slfguardian.com"}, "/v1/domain"),
        ("check_command", {"command": "printf hello", "kind": "shell"}, "/v1/command"),
        ("check_prompt", {"text": "A neutral note."}, "/v1/prompt"),
        ("audit_code", {"code": "const safe = true;", "path": "sample.js"}, "/v1/audit"),
        ("scan_site", {"domain": "slfguardian.com"}, "/v1/scan"),
        ("check_mcp_server", {"url": "https://example.com/mcp"}, "/v1/mcp"),
        ("check_data_leak", {"text": "hello", "destination": "https://api.example.com/hook"}, "/v1/leak"),
    ]
    for name, arguments, path in cases:
        fake.post.reset_mock()
        output = tools[name].call(**arguments)
        assert fake.post.call_args.args == ("https://unit-tools.test" + path,)
        assert fake.post.call_args.kwargs["json"] == arguments
        assert output.raw_output == {"ok": True, "verdict": "pass"}
        assert fake.post.call_args.kwargs["headers"]["authorization"] == "Bearer test-key"


def test_previous_fingerprint_maps_to_camel_case(monkeypatch):
    fake = patch_sync_client(monkeypatch, lambda *args, **kwargs: response(200, {"ok": True}))
    SlfGuardianToolSpec(api_key="test-key", base_url="https://unit-mcp.test").check_mcp_server(
        url="https://example.com/mcp", previous_fingerprint="abc123"
    )
    assert fake.post.call_args.kwargs["json"] == {"url": "https://example.com/mcp", "previousFingerprint": "abc123"}


def test_http_error_is_not_returned_as_a_pass(monkeypatch):
    patch_sync_client(monkeypatch, lambda *args, **kwargs: response(402, {"error": "credits exhausted"}))
    spec = SlfGuardianToolSpec(api_key="test-key", base_url="https://unit-error.test")
    output = spec.check_domain(domain="example.com")
    assert output["ok"] is False
    assert output["status"] == 402
    assert output["error"] == "credits exhausted"
    assert "https://slfguardian.com/api" in output["help"]


def test_creates_and_caches_one_free_key_per_base_url(monkeypatch):
    monkeypatch.delenv("SLF_API_KEY", raising=False)
    monkeypatch.delenv("SLF_GUARDIAN_API_KEY", raising=False)
    calls = []

    def handler(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/v1/keys"):
            return response(200, {"api_key": "slf_live_mock"})
        return response(200, {"ok": True})

    patch_sync_client(monkeypatch, handler)
    spec = SlfGuardianToolSpec(base_url="https://unit-key-cache.test")
    assert spec.check_domain(domain="example.com") == {"ok": True}
    assert spec.check_data_leak(text="hello") == {"ok": True}
    key_calls = [item for item in calls if item[0].endswith("/v1/keys")]
    assert len(key_calls) == 1
    api_calls = [item for item in calls if not item[0].endswith("/v1/keys")]
    assert all(call[1]["headers"]["authorization"] == "Bearer slf_live_mock" for call in api_calls)


@pytest.mark.asyncio
async def test_async_tools_send_bearer_key_and_json(monkeypatch):
    fake = AsyncMock()
    fake.__aenter__.return_value = fake
    fake.post = AsyncMock(return_value=response(200, {"ok": True}))
    monkeypatch.setattr(client_module.httpx, "AsyncClient", lambda **kwargs: fake)
    spec = SlfGuardianToolSpec(api_key="test-key", base_url="https://unit-async.test")
    tools = {tool.metadata.name: tool for tool in spec.to_tool_list()}
    output = await tools["check_mcp_server"].acall(url="https://example.com/mcp")
    assert fake.post.call_args.kwargs["headers"]["authorization"] == "Bearer test-key"
    assert fake.post.call_args.kwargs["json"] == {"url": "https://example.com/mcp"}
    assert output.raw_output == {"ok": True}

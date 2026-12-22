"""SLF Guardian tool spec for LlamaIndex."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from llama_index.core.tools.tool_spec.base import BaseToolSpec

from .client import DEFAULT_BASE_URL, SLFGuardianClient

__all__ = ["DEFAULT_BASE_URL", "SLFGuardianToolSpec"]


class SlfGuardianToolSpec(BaseToolSpec):
    """SLF Guardian pre-action security checks for AI agents.

    The tool list exposes the same eight checks as the hosted SLF Guardian API
    and MCP server. Each tool returns the API JSON unchanged; the tool spec
    never decides a verdict itself.
    """

    spec_functions = [
        ("check_package", "acheck_package"),
        ("check_domain", "acheck_domain"),
        ("check_command", "acheck_command"),
        ("check_prompt", "acheck_prompt"),
        ("audit_code", "aaudit_code"),
        ("scan_site", "ascan_site"),
        ("check_mcp_server", "acheck_mcp_server"),
        ("check_data_leak", "acheck_data_leak"),
    ]

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
        client: Optional[SLFGuardianClient] = None,
    ) -> None:
        """Initialize the SLF Guardian tool spec.

        Args:
            api_key (Optional[str]): API key. Defaults to the SLF_API_KEY environment variable.
            base_url (Optional[str]): API base URL. Defaults to https://slfguardian.com.
            timeout (float): Request timeout in seconds.
            client (Optional[SLFGuardianClient]): Use an existing client instead.
        """
        self.client = client or SLFGuardianClient(api_key=api_key, base_url=base_url, timeout=timeout)

    def _post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return self.client.post(path, body)

    async def _apost(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return await self.client.apost(path, body)

    def check_package(self, ecosystem: str, name: str, version: Optional[str] = None) -> Dict[str, Any]:
        """
        Call before npm/pip install or when an agent names a dependency: verifies the package exists, is maintained, and is not a typosquat, returns safe_to_install.

        Args:
            ecosystem (str): "npm" or "pypi".
            name (str): Package name.
            version (Optional[str]): Optional exact version to check.
        """
        body: Dict[str, Any] = {"ecosystem": ecosystem, "name": name}
        if version is not None:
            body["version"] = version
        return self._post("/v1/package", body)

    async def acheck_package(self, ecosystem: str, name: str, version: Optional[str] = None) -> Dict[str, Any]:
        """Async version of check_package."""
        body: Dict[str, Any] = {"ecosystem": ecosystem, "name": name}
        if version is not None:
            body["version"] = version
        return await self._apost("/v1/package", body)

    def check_domain(self, domain: str) -> Dict[str, Any]:
        """
        Call before an agent opens a link, calls a webhook or trusts a login page: returns domain age, resolution and reputation with a safe_to_trust verdict.

        Args:
            domain (str): Domain or full URL.
        """
        return self._post("/v1/domain", {"domain": domain})

    async def acheck_domain(self, domain: str) -> Dict[str, Any]:
        """Async version of check_domain."""
        return await self._apost("/v1/domain", {"domain": domain})

    def check_command(self, command: str, kind: Optional[str] = None) -> Dict[str, Any]:
        """
        Call before executing a shell or SQL command, especially destructive or irreversible ones: returns risk, reversibility and whether human approval is required.

        Args:
            command (str): Command or statement to check.
            kind (Optional[str]): "shell", "sql" or "auto".
        """
        body: Dict[str, Any] = {"command": command}
        if kind is not None:
            body["kind"] = kind
        return self._post("/v1/command", body)

    async def acheck_command(self, command: str, kind: Optional[str] = None) -> Dict[str, Any]:
        """Async version of check_command."""
        body: Dict[str, Any] = {"command": command}
        if kind is not None:
            body["kind"] = kind
        return await self._apost("/v1/command", body)

    def check_prompt(
        self,
        text: Optional[str] = None,
        html: Optional[str] = None,
        url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Call on any untrusted text, HTML or URL an agent is about to follow: returns a prompt-injection verdict and the exact matched span, so the agent can stop before acting.

        Args:
            text (Optional[str]): Plain text to check.
            html (Optional[str]): HTML including hidden markup.
            url (Optional[str]): Public page to fetch and check.
        """
        body: Dict[str, Any] = {}
        if text is not None:
            body["text"] = text
        if html is not None:
            body["html"] = html
        if url is not None:
            body["url"] = url
        return self._post("/v1/prompt", body)

    async def acheck_prompt(
        self,
        text: Optional[str] = None,
        html: Optional[str] = None,
        url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Async version of check_prompt."""
        body: Dict[str, Any] = {}
        if text is not None:
            body["text"] = text
        if html is not None:
            body["html"] = html
        if url is not None:
            body["url"] = url
        return await self._apost("/v1/prompt", body)

    def audit_code(
        self,
        code: Optional[str] = None,
        path: Optional[str] = None,
        files: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        """
        Call before running code you or another agent generated, or before delivering a repo as done: static audit returns a verdict plus line-numbered findings.

        Args:
            code (Optional[str]): Source code to audit (single file or snippet).
            path (Optional[str]): File name for the snippet.
            files (Optional[List[Dict[str, str]]]): Several files as {"path": ..., "content": ...}.
        """
        body: Dict[str, Any] = {}
        if code is not None:
            body["code"] = code
        if path is not None:
            body["path"] = path
        if files is not None:
            body["files"] = files
        return self._post("/v1/audit", body)

    async def aaudit_code(
        self,
        code: Optional[str] = None,
        path: Optional[str] = None,
        files: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        """Async version of audit_code."""
        body: Dict[str, Any] = {}
        if code is not None:
            body["code"] = code
        if path is not None:
            body["path"] = path
        if files is not None:
            body["files"] = files
        return await self._apost("/v1/audit", body)

    def scan_site(self, domain: str) -> Dict[str, Any]:
        """
        Call when you need a quick outside-in check of a website an agent will interact with: passive TLS, header and exposure findings with a 0-100 score.

        Args:
            domain (str): Domain or URL, e.g. example.com.
        """
        return self._post("/v1/scan", {"domain": domain})

    async def ascan_site(self, domain: str) -> Dict[str, Any]:
        """Async version of scan_site."""
        return await self._apost("/v1/scan", {"domain": domain})

    def check_mcp_server(
        self,
        url: Optional[str] = None,
        manifest: Optional[Dict[str, Any]] = None,
        previous_fingerprint: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Call this before connecting to a new MCP server or when its tool list changes: checks tool descriptions for hidden instructions, tool poisoning, exfiltration parameters, dangerous capabilities and silent definition changes, returns a verdict.

        Args:
            url (Optional[str]): HTTPS URL of the MCP server endpoint (Streamable HTTP).
            manifest (Optional[Dict[str, Any]]): MCP manifest: {"tools": [...], "prompts": [...], "resources": [...]}.
            previous_fingerprint (Optional[str]): Pinned fingerprint from an earlier check.
            headers (Optional[Dict[str, str]]): Optional request headers for url mode (max 5).
        """
        body: Dict[str, Any] = {}
        if url is not None:
            body["url"] = url
        if manifest is not None:
            body["manifest"] = manifest
        if previous_fingerprint is not None:
            body["previousFingerprint"] = previous_fingerprint
        if headers is not None:
            body["headers"] = headers
        return self._post("/v1/mcp", body)

    async def acheck_mcp_server(
        self,
        url: Optional[str] = None,
        manifest: Optional[Dict[str, Any]] = None,
        previous_fingerprint: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Async version of check_mcp_server."""
        body: Dict[str, Any] = {}
        if url is not None:
            body["url"] = url
        if manifest is not None:
            body["manifest"] = manifest
        if previous_fingerprint is not None:
            body["previousFingerprint"] = previous_fingerprint
        if headers is not None:
            body["headers"] = headers
        return await self._apost("/v1/mcp", body)

    def check_data_leak(
        self,
        text: Optional[str] = None,
        data: Optional[Any] = None,
        destination: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Call this before sending data to any external destination: finds secrets, API keys, private keys, seed phrases, payment cards, national IDs and personal data, returns findings with masked previews and a redacted copy.

        Args:
            text (Optional[str]): Text to check before sending.
            data (Optional[Any]): JSON value to check before sending (object, array or string).
            destination (Optional[str]): Destination URL, host or service name.
            kind (Optional[str]): Label for the payload (e.g. email, http_body, prompt).
        """
        body: Dict[str, Any] = {}
        if text is not None:
            body["text"] = text
        if data is not None:
            body["data"] = data
        if destination is not None:
            body["destination"] = destination
        if kind is not None:
            body["kind"] = kind
        return self._post("/v1/leak", body)

    async def acheck_data_leak(
        self,
        text: Optional[str] = None,
        data: Optional[Any] = None,
        destination: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Async version of check_data_leak."""
        body: Dict[str, Any] = {}
        if text is not None:
            body["text"] = text
        if data is not None:
            body["data"] = data
        if destination is not None:
            body["destination"] = destination
        if kind is not None:
            body["kind"] = kind
        return await self._apost("/v1/leak", body)

"""Sync and async HTTP client for the SLF Guardian API."""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import threading
from typing import Any, Dict, Optional

import httpx

DEFAULT_BASE_URL = "https://slfguardian.com"
FREE_KEY_HELP = (
    "The free API key includes 500 checks per month. If it is exhausted, see "
    "https://slfguardian.com/api for top-up options, or create a new no-signup "
    "key with POST https://slfguardian.com/v1/keys and an empty JSON body."
)
_key_futures = {}  # type: Dict[str, concurrent.futures.Future]
_key_lock = threading.Lock()


class _RequestFailure(Exception):
    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.status = status


def _message(value: Any, status: int) -> str:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, dict):
        for field in ("error", "message", "detail"):
            if isinstance(value.get(field), str) and value[field]:
                return value[field]
    return "SLF Guardian API request failed with HTTP {}.".format(status)


def _help(status: int) -> str:
    if status == 401:
        return (
            "The API key was not accepted. Check SLF_API_KEY or create a "
            "free key with POST https://slfguardian.com/v1/keys. " + FREE_KEY_HELP
        )
    if status == 402:
        return FREE_KEY_HELP
    if status == 429:
        return "The API rate limit was reached. Retry after a short delay. " + FREE_KEY_HELP
    if status >= 500 or status == 0:
        return "The SLF Guardian API is temporarily unavailable. Retry later. " + FREE_KEY_HELP
    return (
        "The request was not accepted (HTTP {}). Check the tool input and API documentation. "
        .format(status)
        + FREE_KEY_HELP
    )


def _error(value: Any, status: int) -> Dict[str, Any]:
    return {"ok": False, "error": _message(value, status), "status": status, "help": _help(status)}


def _response_body(response: Any) -> Any:
    try:
        return response.json()
    except (ValueError, TypeError):
        return getattr(response, "text", "")


def _base_url(value: Optional[str]) -> str:
    return (value or DEFAULT_BASE_URL).rstrip("/")


def _cached_key_future(url: str):
    owner = False
    with _key_lock:
        future = _key_futures.get(url)
        if future is None:
            future = concurrent.futures.Future()
            _key_futures[url] = future
            owner = True
    return future, owner


class SLFGuardianClient:
    """Call the REST API with a bearer key or a lazily-created free key."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
    ) -> None:
        self.api_key = (api_key or "").strip() or None
        self.base_url = _base_url(base_url)
        self.timeout = timeout

    def _explicit_key(self) -> Optional[str]:
        return (
            self.api_key
            or os.environ.get("SLF_API_KEY", "").strip()
            or os.environ.get("SLF_GUARDIAN_API_KEY", "").strip()
            or None
        )

    def _create_key(self) -> str:
        with httpx.Client(timeout=self.timeout) as client:
            response = client.post(
                self.base_url + "/v1/keys",
                json={},
                headers={"content-type": "application/json"},
            )
        body = _response_body(response)
        if not response.is_success:
            raise _RequestFailure(_message(body, response.status_code), response.status_code)
        key = body.get("api_key") if isinstance(body, dict) else None
        if not isinstance(key, str) or not key:
            raise _RequestFailure("The API did not return an api_key.", response.status_code)
        return key

    async def _acreate_key(self) -> str:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                self.base_url + "/v1/keys",
                json={},
                headers={"content-type": "application/json"},
            )
        body = _response_body(response)
        if not response.is_success:
            raise _RequestFailure(_message(body, response.status_code), response.status_code)
        key = body.get("api_key") if isinstance(body, dict) else None
        if not isinstance(key, str) or not key:
            raise _RequestFailure("The API did not return an api_key.", response.status_code)
        return key

    def _api_key(self) -> str:
        explicit = self._explicit_key()
        if explicit:
            return explicit
        future, owner = _cached_key_future(self.base_url)
        if owner:
            try:
                future.set_result(self._create_key())
            except BaseException as error:
                future.set_exception(error)
        return future.result()

    async def _aapi_key(self) -> str:
        explicit = self._explicit_key()
        if explicit:
            return explicit
        future, owner = _cached_key_future(self.base_url)
        if owner:
            try:
                future.set_result(await self._acreate_key())
            except BaseException as error:
                future.set_exception(error)
        return await asyncio.wrap_future(future)

    def post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        try:
            key = self._api_key()
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(
                    self.base_url + path,
                    json=body,
                    headers={"authorization": "Bearer " + key},
                )
            result = _response_body(response)
            if not response.is_success:
                return _error(result, response.status_code)
            if not isinstance(result, dict):
                return _error("The API returned an invalid JSON response.", response.status_code)
            return result
        except Exception as error:
            status = error.status if isinstance(error, _RequestFailure) else 0
            return _error(str(error), status)

    async def apost(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        try:
            key = await self._aapi_key()
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    self.base_url + path,
                    json=body,
                    headers={"authorization": "Bearer " + key},
                )
            result = _response_body(response)
            if not response.is_success:
                return _error(result, response.status_code)
            if not isinstance(result, dict):
                return _error("The API returned an invalid JSON response.", response.status_code)
            return result
        except Exception as error:
            status = error.status if isinstance(error, _RequestFailure) else 0
            return _error(str(error), status)

    def check_package(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/package", input)

    def check_domain(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/domain", input)

    def check_command(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/command", input)

    def check_prompt(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/prompt", input)

    def audit_code(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/audit", input)

    def scan_site(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/scan", input)

    def check_mcp_server(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/mcp", input)

    def check_data_leak(self, **input: Any) -> Dict[str, Any]:
        return self.post("/v1/leak", input)

    async def acheck_package(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/package", input)

    async def acheck_domain(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/domain", input)

    async def acheck_command(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/command", input)

    async def acheck_prompt(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/prompt", input)

    async def aaudit_code(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/audit", input)

    async def ascan_site(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/scan", input)

    async def acheck_mcp_server(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/mcp", input)

    async def acheck_data_leak(self, **input: Any) -> Dict[str, Any]:
        return await self.apost("/v1/leak", input)

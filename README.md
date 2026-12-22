# llama-index-tools-slfguardian

SLF Guardian MCP tools for LlamaIndex agents. Main project: [slf-guardian-mcp](https://github.com/slfguardian/slf-guardian-mcp).

The package exposes the same eight pre-action checks as the hosted SLF Guardian API and MCP server as a LlamaIndex tool spec: `check_package`, `check_command`, `check_prompt`, `check_domain`, `audit_code`, `scan_site`, `check_mcp_server` and `check_data_leak`. Each tool returns the API JSON unchanged (in `ToolOutput.raw_output` when called through LlamaIndex), including an explicit `{ "ok": false, ... }` object on HTTP errors; a failed check is never presented as a pass, and the tool spec never decides a verdict itself.

## Install

Install from PyPI:

```sh
pip install llama-index-tools-slfguardian
```

Or install from GitHub:

```sh
pip install git+https://github.com/slfguardian/llama-index-tools-slfguardian
```

Set `SLF_API_KEY` in the agent process (the older name `SLF_GUARDIAN_API_KEY` is also read), or pass `api_key` to `SlfGuardianToolSpec`. A free key, created without signup, includes 500 checks per month:

```sh
curl -X POST https://slfguardian.com/v1/keys \
  -H 'Content-Type: application/json' \
  -d '{}'
```

If no key is supplied, the package lazily creates one and caches it for the process.

## Use the tool spec

```python
from llama_index.tools.slfguardian import SlfGuardianToolSpec

tool_spec = SlfGuardianToolSpec()
tools = tool_spec.to_tool_list()
agent = ReActAgent.from_tools(tools, llm=llm)
```

Or select one tool directly:

```python
from llama_index.tools.slfguardian import SlfGuardianToolSpec

spec = SlfGuardianToolSpec()
result = spec.check_package(ecosystem="npm", name="zod")
```

## Tools and prices

| Tool | API check | Price per call |
| --- | --- | ---: |
| `check_package` | npm or PyPI package safety | $0.005 |
| `check_domain` | domain trust and DNS | $0.01 |
| `check_command` | shell or SQL command risk | $0.01 |
| `check_prompt` | prompt-injection indicators | $0.01 |
| `audit_code` | static source audit | $0.05 |
| `scan_site` | passive website scan | $0.02 |
| `check_mcp_server` | MCP server tool poisoning and rug-pull check | $0.01 |
| `check_data_leak` | secrets and personal data before sending | $0.01 |

Prices are x402 pay-per-call prices in USDC on Base for successful paid calls. Free API keys include 500 checks per month; monthly card plans via Polar are Starter ($9/month, 2,000 checks — [subscribe](https://buy.polar.sh/polar_cl_HrAM4nYxKI1GIO4cCxioS6yPQVaPfHAQ2UNGB4P5xaC)) and Team ($19/month, 10,000 checks — [subscribe](https://buy.polar.sh/polar_cl_nvGicOsZUjkHvuWJ5ZRe5IHUa8XXsosIMmpL713ZAEc)), or extra checks at 0.01 USD each prepaid. One key can be used with the Security API, MCP server and [Package Guard](https://slfguardian.com/package-guard). Each product has its own monthly quota of checks. See [API plans and limits](https://slfguardian.com/api).

`SlfGuardianToolSpec` uses sync and async methods for all eight endpoints; `to_tool_list()` returns LlamaIndex `FunctionTool` objects that call the API and return its JSON unchanged.

## Links

- Main project (hosted MCP server and docs): https://github.com/slfguardian/slf-guardian-mcp
- API docs: https://slfguardian.com/api
- Benchmark: https://github.com/slfguardian/package-guard-benchmark

MIT licensed.

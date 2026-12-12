# `sdk_check.py`: gateway dialect conformance with the official SDKs

## Purpose

Checks that the Go gateway's Anthropic Messages (`/v1/messages`) and OpenAI Responses (`/v1/responses`) dialects
([features/gateway-api-dialects.md](../features/gateway-api-dialects.md)) are understood by the vendors' own Python
SDKs: their typed models and stream accumulators parse every field and event and fail on anything malformed or out
of order. Development check only; nothing in a product image or installer runs it.

Location: `P2P-AI-Gateways/Go/internal/gateway/testdata/dialects/sdk_check.py`. It is started by the Go test
`TestDialectsWithOfficialSDKs` (`api_dialects_sdk_test.go`), which first starts two in-process test gateways on
`127.0.0.1` (one with a mock node, one whose node returns reasoning).

## Synopsis

```bash
python3 -m venv /tmp/sdkvenv && /tmp/sdkvenv/bin/pip install anthropic openai
cd P2P-AI-Gateways/Go
P2P_DIALECT_SDK_PYTHON=/tmp/sdkvenv/bin/python go test ./internal/gateway/ -run TestDialectsWithOfficialSDKs -v
```

The script takes no flags or arguments. Privileges: an ordinary user; it opens no ports and reaches only the test
gateways.

## Environment variables

| Variable | Read by | Meaning |
|---|---|---|
| `P2P_DIALECT_SDK_PYTHON` | the Go test | Python interpreter that has `anthropic` and `openai`; the test is skipped when it is empty |
| `P2P_DIALECT_BASE`, `P2P_DIALECT_KEY` | the script (set by the test) | base URL and throwaway key of the test gateway with the mock node |
| `P2P_DIALECT_THINK_BASE`, `P2P_DIALECT_THINK_KEY` | the script (set by the test) | the same for the gateway whose node returns reasoning |

The Go test starts the interpreter with `-I` (isolated mode: nothing is imported from the working directory) and a
minimal environment (`PATH`, a temporary `HOME` and the four variables above).

## What it checks (25 checks)

Anthropic SDK: text answer, stop reason and usage, `tool_use`, a `tool_result` round trip, streaming text and its
final message, streaming `tool_use`, a server tool left out (`X-P2P-Tools-Dropped`), `count_tokens`, an image block
refused as `invalid_request_error`, a wrong key as `authentication_error`, a `thinking` block and a streamed one.
OpenAI SDK (Responses): text and `output_text`, usage, a function call and a `function_call_output` round trip,
streaming text and the final response, streaming function calls, raw event order, `previous_response_id` refused,
a built-in tool left out, a reasoning item and a streamed one.

## Output and exit codes

One `ok <check>` line per check, the SDK versions first and `PASS <n> checks` last.

| Exit code | Meaning |
|---|---|
| 0 | every check passed |
| 1 | a check failed (`FAIL <check>: <detail>`) or an SDK raised an unexpected error |
| 2 | `anthropic` or `openai` is not installed (`SKIP sdk not installed`) |

## Examples

```bash
# Basic: run the check with a scratch virtual environment.
P2P_DIALECT_SDK_PYTHON=/tmp/sdkvenv/bin/python go test ./internal/gateway/ -run TestDialectsWithOfficialSDKs -v

# Pin SDK versions to repeat a recorded run exactly.
/tmp/sdkvenv/bin/pip install anthropic==2.20.0 openai==3.68.0

# Record the run in HistoryTest (from the repository root).
P2P_DIALECT_SDK_PYTHON=/tmp/sdkvenv/bin/python python3 scripts/history_test.py run --area gateway-dialects \
  --kind integration --cwd P2P-AI-Gateways/Go --env P2P_DIALECT_SDK_PYTHON -- \
  go test ./internal/gateway/ -run TestDialectsWithOfficialSDKs -count=1 -v
```

## Security notes

The SDKs are test-only and are not added to any lockfile or image. Install them in a scratch virtual environment,
never into a system Python. The keys the test passes are throwaway keys of in-process gateways.

#!/usr/bin/env python3
"""Conformance check of the gateway's Anthropic Messages and OpenAI Responses dialects with the official SDKs.

Purpose: api_dialects.go / api_dialects_out.go claim to speak the Anthropic Messages and OpenAI Responses wire
formats. The strongest check of that claim is the vendors' own client libraries: their typed models and stream
accumulators parse every field and event, and fail on anything out of order. This script drives a running test
gateway (started by TestDialectsWithOfficialSDKs in api_dialects_sdk_test.go against a mock node) through both
SDKs: plain answers, tool use and tool results, streaming (text and tool calls), reasoning, token counting and
error mapping. It is a development check only; product code never runs it and it is not shipped in images.

Inputs (environment, set by the Go test): P2P_DIALECT_BASE and P2P_DIALECT_KEY (gateway with a mock node),
P2P_DIALECT_THINK_BASE and P2P_DIALECT_THINK_KEY (gateway whose node returns reasoning). The keys are throwaway
test keys of an in-process gateway; nothing here reaches the internet (base URLs are 127.0.0.1 httptest servers).

Output: one "ok <check>" line per check and "PASS <n> checks" at the end; exit 0 on success, 1 on the first
failed check (with the check name), 2 when an SDK is not installed.

Dependencies: anthropic and openai (the official Python SDKs), installed by the person running the check into a
scratch virtual environment; versions are printed and recorded with each HistoryTest run.

Security: run with "python3 -I" (isolated mode) so nothing from the working directory is imported. The script
sends only fixed test prompts.
"""
from __future__ import annotations

import json
import os
import sys

try:
    import anthropic
    import openai
except ImportError as exc:  # pragma: no cover - reported, not raised
    print(f"SKIP sdk not installed: {exc}")
    sys.exit(2)

CHECKS = 0


def check(name: str, cond: bool, detail: object = "") -> None:
    """Record one check; exit 1 with its name when it fails."""
    global CHECKS
    if not cond:
        print(f"FAIL {name}: {detail!r}")
        sys.exit(1)
    CHECKS += 1
    print(f"ok {name}")


WEATHER_ANTHROPIC = {"name": "get_weather", "description": "Weather for a city",
                     "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}}}
WEATHER_OPENAI = {"type": "function", "name": "get_weather", "description": "Weather for a city",
                  "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}}


def anthropic_checks(base: str, key: str) -> None:
    """Anthropic Messages through the official anthropic SDK."""
    a = anthropic.Anthropic(base_url=base, api_key=key, max_retries=0)
    m = a.messages.create(model="m", max_tokens=64, messages=[{"role": "user", "content": "hello"}])
    check("anthropic text", m.type == "message" and m.content[0].type == "text" and m.content[0].text == "mock:hello", m)
    check("anthropic stop_reason+usage", m.stop_reason == "end_turn" and m.usage.output_tokens == 5, m)

    m = a.messages.create(model="m", max_tokens=64, tools=[WEATHER_ANTHROPIC],
                          messages=[{"role": "user", "content": "weather?"}])
    tool = m.content[-1]
    check("anthropic tool_use", m.stop_reason == "tool_use" and tool.type == "tool_use" and tool.name == "get_weather"
          and tool.input == {"city": "Paris"} and len(m.content) == 1, m)
    m2 = a.messages.create(model="m", max_tokens=64, tools=[WEATHER_ANTHROPIC], messages=[
        {"role": "user", "content": "weather?"},
        {"role": "assistant", "content": m.content},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tool.id, "content": "sunny"}]},
    ])
    check("anthropic tool_result round trip", m2.content[0].text == "tool said: sunny", m2)

    with a.messages.stream(model="m", max_tokens=64, messages=[{"role": "user", "content": "a b"}]) as s:
        text = "".join(s.text_stream)
        final = s.get_final_message()
    check("anthropic stream text", text.strip() == "mock:a b" and final.content[0].text == text, (text, final))
    check("anthropic stream stop_reason+usage", final.stop_reason == "end_turn" and final.usage.output_tokens == 5, final)

    with a.messages.stream(model="m", max_tokens=64, tools=[WEATHER_ANTHROPIC],
                           messages=[{"role": "user", "content": "weather?"}]) as s:
        final = s.get_final_message()
    tools = [b for b in final.content if b.type == "tool_use"]
    check("anthropic stream tool_use", final.stop_reason == "tool_use" and len(tools) == 1
          and tools[0].input == {"city": "Paris"}, final)

    raw = a.messages.with_raw_response.create(model="m", max_tokens=64, messages=[{"role": "user", "content": "x"}],
                                              tools=[WEATHER_ANTHROPIC, {"type": "web_search_20250305", "name": "web_search"}])
    check("anthropic server tool left out", raw.headers.get("x-p2p-tools-dropped") == "1"
          and raw.parse().stop_reason == "end_turn", dict(raw.headers))

    n = a.messages.count_tokens(model="m", messages=[{"role": "user", "content": "hello there"}])
    check("anthropic count_tokens", n.input_tokens > 0, n)

    try:
        a.messages.create(model="m", max_tokens=8, messages=[{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}]}])
        check("anthropic image refused", False, "accepted")
    except anthropic.BadRequestError as exc:
        check("anthropic image refused", exc.body["error"]["type"] == "invalid_request_error", exc.body)
    try:
        anthropic.Anthropic(base_url=base, api_key="wrong-key-0123456789", max_retries=0).messages.create(
            model="m", max_tokens=8, messages=[{"role": "user", "content": "x"}])
        check("anthropic bad key", False, "accepted")
    except anthropic.AuthenticationError as exc:
        check("anthropic bad key", exc.body["error"]["type"] == "authentication_error", exc.body)


def responses_checks(base: str, key: str) -> None:
    """OpenAI Responses through the official openai SDK."""
    o = openai.OpenAI(base_url=base + "/v1", api_key=key, max_retries=0)
    r = o.responses.create(model="m", input="hello", instructions="Be brief.", store=False)
    check("responses text", r.status == "completed" and r.output_text == "mock:hello", r)
    check("responses usage", r.usage.total_tokens == 15 and r.usage.input_tokens == 10, r.usage)

    r = o.responses.create(model="m", input="weather?", tools=[WEATHER_OPENAI])
    calls = [i for i in r.output if i.type == "function_call"]
    check("responses function_call", len(calls) == 1 and calls[0].name == "get_weather"
          and json.loads(calls[0].arguments) == {"city": "Paris"}, r.output)
    fc = calls[0]
    r2 = o.responses.create(model="m", tools=[WEATHER_OPENAI], input=[
        {"role": "user", "content": "weather?"},
        fc.model_dump(exclude_none=True),
        {"type": "function_call_output", "call_id": fc.call_id, "output": "sunny"},
    ])
    check("responses function_call_output round trip", r2.output_text == "tool said: sunny", r2)

    with o.responses.stream(model="m", input="a b") as s:
        deltas = "".join(ev.delta for ev in s if ev.type == "response.output_text.delta")
        final = s.get_final_response()
    check("responses stream text", deltas.strip() == "mock:a b" and final.output_text == deltas, (deltas, final))
    check("responses stream usage", final.usage.output_tokens == 5 and final.status == "completed", final)

    with o.responses.stream(model="m", input="weather?", tools=[WEATHER_OPENAI]) as s:
        for _ in s:
            pass
        final = s.get_final_response()
    calls = [i for i in final.output if i.type == "function_call"]
    check("responses stream function_call", len(calls) == 1 and json.loads(calls[0].arguments) == {"city": "Paris"},
          final.output)

    events = [ev.type for ev in o.responses.create(model="m", input="a b", stream=True)]
    check("responses raw stream order", events[0] == "response.created" and events[-1] == "response.completed", events)

    try:
        o.responses.create(model="m", input="x", previous_response_id="resp_other")
        check("responses previous_response_id refused", False, "accepted")
    except openai.BadRequestError as exc:
        check("responses previous_response_id refused", "previous_response_id" in str(exc), str(exc))
    raw = o.responses.with_raw_response.create(model="m", input="x", tools=[{"type": "web_search"}, WEATHER_OPENAI])
    check("responses built-in tool left out", raw.headers.get("x-p2p-tools-dropped") == "1"
          and raw.parse().status == "completed", dict(raw.headers))


def reasoning_checks(base: str, key: str) -> None:
    """Reasoning output (a node that thinks) through both SDKs."""
    a = anthropic.Anthropic(base_url=base, api_key=key, max_retries=0)
    m = a.messages.create(model="m", max_tokens=64, thinking={"type": "enabled", "budget_tokens": 1024},
                          messages=[{"role": "user", "content": "hi"}])
    check("anthropic thinking block", m.content[0].type == "thinking" and m.content[0].thinking == "Let me think."
          and m.content[1].text == "Answer.", m)
    with a.messages.stream(model="m", max_tokens=64, thinking={"type": "enabled", "budget_tokens": 1024},
                           messages=[{"role": "user", "content": "hi"}]) as s:
        final = s.get_final_message()
    check("anthropic stream thinking", [b.type for b in final.content] == ["thinking", "text"]
          and final.content[0].thinking == "Let me think.", final)

    o = openai.OpenAI(base_url=base + "/v1", api_key=key, max_retries=0)
    r = o.responses.create(model="m", input="hi", reasoning={"effort": "low"})
    check("responses reasoning item", r.output[0].type == "reasoning" and r.output_text == "Answer.", r)
    with o.responses.stream(model="m", input="hi", reasoning={"effort": "low"}) as s:
        for _ in s:
            pass
        final = s.get_final_response()
    check("responses stream reasoning", [i.type for i in final.output] == ["reasoning", "message"]
          and final.output_text == "Answer.", final)


def main() -> int:
    print(f"anthropic {anthropic.__version__}, openai {openai.__version__}")
    anthropic_checks(os.environ["P2P_DIALECT_BASE"], os.environ["P2P_DIALECT_KEY"])
    responses_checks(os.environ["P2P_DIALECT_BASE"], os.environ["P2P_DIALECT_KEY"])
    reasoning_checks(os.environ["P2P_DIALECT_THINK_BASE"], os.environ["P2P_DIALECT_THINK_KEY"])
    print(f"PASS {CHECKS} checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())

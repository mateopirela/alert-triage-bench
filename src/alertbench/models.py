"""One small interface over three kinds of endpoint.

    anthropic  Claude through the official SDK (ANTHROPIC_API_KEY or `ant auth login`)
    bedrock    Amazon Bedrock Converse API, with your AWS credentials
    openai     any OpenAI-compatible server: vLLM, Ollama, llama.cpp, OpenAI, OpenRouter...

A conversation is a list of
    {"role": "user", "content": text}
    {"role": "assistant", "content": text, "raw": the endpoint's own message, replayed unchanged}
    {"role": "tool", "results": [{"id", "content"}]}
Retries are for rate limits and network errors only; a wrong answer is never retried.
"""

from __future__ import annotations

import json
import os
import random
import time


class Reply(dict):
    """text, calls (id, input), raw, stop, seconds (of the answered request, without waiting for rate limits) and
    token counts: input (not cached), cache_write, cache_read, output."""


class Anthropic:
    def __init__(self, model: str, effort: str | None = "medium", client=None, cache=False):
        import anthropic

        self.sdk, self.model, self.effort, self.cache = anthropic, model, effort, cache
        self.client = client or anthropic.Anthropic(max_retries=0, timeout=600)

    @staticmethod
    def _message(m):
        if m["role"] == "tool":
            return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": r["id"], "content": r["content"]}
                                                for r in m["results"]]}
        return {"role": m["role"], "content": m.get("raw") or m["content"]}

    def chat(self, system: str, messages: list[dict], max_tokens: int, tool: dict | None = None) -> Reply:
        extra = {"output_config": {"effort": self.effort}} if self.effort else {}
        if self.cache:
            extra["cache_control"] = {"type": "ephemeral"}
        if tool:
            extra["tools"] = [{"name": tool["name"], "description": tool["description"], "input_schema": tool["parameters"]}]
        t0 = time.monotonic()
        r = self.client.messages.create(model=self.model, max_tokens=max_tokens, system=system,
                                        messages=[self._message(m) for m in messages], **extra)
        u = r.usage
        return Reply(text="".join(b.text for b in r.content if b.type == "text"), raw=r.content, stop=r.stop_reason,
                     seconds=time.monotonic() - t0,
                     calls=[{"id": b.id, "input": b.input} for b in r.content if b.type == "tool_use"],
                     input=u.input_tokens, cache_write=u.cache_creation_input_tokens or 0,
                     cache_read=u.cache_read_input_tokens or 0, output=u.output_tokens)


class Bedrock:
    def __init__(self, model: str, regions=("us-west-2", "us-east-1")):
        """Calls rotate over the regions, because each one has its own rate limit. The price is the same."""
        import itertools

        import boto3
        from botocore.config import Config

        self.model = model
        cfg = Config(read_timeout=180, connect_timeout=15, retries={"max_attempts": 1})
        self.clients = itertools.cycle([boto3.client("bedrock-runtime", region_name=r, config=cfg) for r in regions])

    @staticmethod
    def _message(m):
        if m["role"] == "tool":
            return {"role": "user", "content": [{"toolResult": {"toolUseId": r["id"], "content": [{"text": r["content"]}]}}
                                                for r in m["results"]]}
        return {"role": m["role"], "content": m.get("raw") or [{"text": m["content"] or "(empty)"}]}

    def chat(self, system: str, messages: list[dict], max_tokens: int, tool: dict | None = None) -> Reply:
        extra = {"toolConfig": {"tools": [{"toolSpec": {"name": tool["name"], "description": tool["description"],
                                                         "inputSchema": {"json": tool["parameters"]}}}]}} if tool else {}
        r = next(self.clients).converse(modelId=self.model, system=[{"text": system}], inferenceConfig={"maxTokens": max_tokens},
                                 messages=[self._message(m) for m in messages], **extra)
        u, blocks = r["usage"], (r["output"].get("message") or {}).get("content") or []
        for b in blocks:  # some models leave the tool name blank or invent one; there is only one tool
            if "toolUse" in b and tool:
                b["toolUse"]["name"] = tool["name"]
                if not isinstance(b["toolUse"].get("input"), dict):
                    b["toolUse"]["input"] = {}
        return Reply(text="".join(b.get("text", "") for b in blocks), raw=blocks, stop=r["stopReason"],
                     seconds=r["metrics"]["latencyMs"] / 1000,
                     calls=[{"id": b["toolUse"]["toolUseId"], "input": b["toolUse"]["input"]} for b in blocks if "toolUse" in b],
                     input=u["inputTokens"], cache_write=0, cache_read=0, output=u["outputTokens"])


class OpenAI:
    def __init__(self, model: str, base_url: str | None = None, key_env: str = "OPENAI_API_KEY"):
        import openai

        self.sdk, self.model = openai, model
        self.client = openai.OpenAI(base_url=base_url, api_key=os.environ.get(key_env, "EMPTY"), max_retries=0, timeout=600)
        self.limit = "max_completion_tokens"  # older servers only know max_tokens

    @staticmethod
    def _messages(m):
        if m["role"] == "tool":
            return [{"role": "tool", "tool_call_id": r["id"], "content": r["content"]} for r in m["results"]]
        return [m["raw"] if m.get("raw") else {"role": m["role"], "content": m["content"]}]

    def chat(self, system: str, messages: list[dict], max_tokens: int, tool: dict | None = None) -> Reply:
        msgs = [{"role": "system", "content": system}] + [x for m in messages for x in self._messages(m)]
        extra = {"tools": [{"type": "function", "function": tool}]} if tool else {}
        t0 = time.monotonic()
        try:
            r = self.client.chat.completions.create(model=self.model, messages=msgs, **{self.limit: max_tokens}, **extra)
        except self.sdk.BadRequestError as e:
            if self.limit not in str(e):
                raise
            self.limit = "max_tokens"
            r = self.client.chat.completions.create(model=self.model, messages=msgs, max_tokens=max_tokens, **extra)
        u, c = r.usage, r.choices[0]
        calls = []
        for t in c.message.tool_calls or []:
            try:
                calls.append({"id": t.id, "input": json.loads(t.function.arguments or "{}")})
            except ValueError:
                calls.append({"id": t.id, "input": {}})
        raw = {"role": "assistant", "content": c.message.content or ""}
        if c.message.tool_calls:
            raw["tool_calls"] = [t.model_dump(include={"id", "type", "function"}) for t in c.message.tool_calls]
        return Reply(text=c.message.content or "", raw=raw, calls=calls, stop=c.finish_reason,
                     seconds=time.monotonic() - t0,
                     input=getattr(u, "prompt_tokens", 0) or 0, cache_write=0, cache_read=0,
                     output=getattr(u, "completion_tokens", 0) or 0)


class Planted:
    """Answers from the label file. The evaluator must give it a perfect score (tests)."""

    def __init__(self, labels: dict[str, str]):
        self.labels, self.model = labels, "planted"

    def answer(self, row):
        return self.labels[row["id"]]


class Coin(Planted):
    """Guesses. The evaluator must give it a score near chance (tests)."""

    def __init__(self, seed=0):
        self.rng, self.model = random.Random(seed), "coin"

    def answer(self, row):
        return self.rng.choice(["attack", "benign"])


def with_backoff(fn, tries: int = 10):
    """Retry rate limits, overload and dropped connections."""
    for i in range(tries):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            name = type(e).__name__ + str(e)[:200]
            fatal = any(k in name for k in ("Authentication", "PermissionDenied", "AccessDenied", "NotFound", "BadRequest",
                                            "ValidationException", "ExpiredToken", "UnrecognizedClient"))
            if fatal or i == tries - 1:
                raise
            time.sleep(min(60, 4 * 2**i) * (0.5 + random.random()))

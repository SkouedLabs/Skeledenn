"""LLM connectors: Ollama (/api/chat) and OpenAI-compatible servers (vLLM, llama.cpp, LocalAI...).

Internal message format: OpenAI-style dicts. Each driver translates tool calls and tool results.
The server URL goes through the SSRF check; TLS is verified (internal CA via BACKEND_LLM_CA_FILE);
the API key, if any, comes from a secret file. Prompts and answers are never logged.
"""

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.outbound import client, validate_outbound_url
from app.services import settings_store

log = logging.getLogger("app.llm")


class LlmUnavailable(AppError):
    def __init__(self, message: str = "The assistant is not available.") -> None:
        super().__init__(503, "assistant_unavailable", message)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: Any


@dataclass
class Reply:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)


class Provider(Protocol):
    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Reply: ...
    def assistant_turn(self, reply: Reply) -> dict[str, Any]: ...
    def tool_result(self, call: ToolCall, content: str) -> dict[str, Any]: ...


class _HttpProvider:
    path = ""

    def __init__(self, s: Settings) -> None:
        self.s = s
        self.url = validate_outbound_url(s.llm_base_url.rstrip("/") + self.path)

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        key = settings_store.secret("llm", "api_key")
        if key:
            headers["Authorization"] = f"Bearer {key}"
        try:
            with client(self.s.llm_ca_file, timeout=self.s.llm_timeout_seconds) as http:
                response = http.post(self.url, json=payload, headers=headers)
        except httpx.HTTPError as e:
            log.warning("llm request failed", extra={"error_type": type(e).__name__})
            raise LlmUnavailable("The language model server cannot be reached.") from e
        if response.status_code != 200:
            log.warning("llm error status", extra={"status": response.status_code})
            raise LlmUnavailable("The language model server returned an error.")
        data = response.json()
        if not isinstance(data, dict):
            raise LlmUnavailable("Unexpected answer from the language model server.")
        return data


class OllamaProvider(_HttpProvider):
    path = "/api/chat"

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Reply:
        payload: dict[str, Any] = {"model": self.s.llm_model, "messages": messages, "stream": False}
        if tools:
            payload["tools"] = tools
        message = self._post(payload).get("message") or {}
        calls = [
            ToolCall(id=str(i), name=c["function"]["name"], arguments=c["function"].get("arguments") or {})
            for i, c in enumerate(message.get("tool_calls") or [])
        ]
        return Reply(str(message.get("content") or ""), calls)

    def assistant_turn(self, reply: Reply) -> dict[str, Any]:
        return {
            "role": "assistant",
            "content": reply.content,
            "tool_calls": [{"function": {"name": c.name, "arguments": c.arguments}} for c in reply.tool_calls],
        }

    def tool_result(self, call: ToolCall, content: str) -> dict[str, Any]:
        return {"role": "tool", "tool_name": call.name, "content": content}


class OpenAIProvider(_HttpProvider):
    path = "/v1/chat/completions"

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Reply:
        payload: dict[str, Any] = {"model": self.s.llm_model, "messages": messages}
        if tools:
            payload["tools"] = tools
        choices = self._post(payload).get("choices") or [{}]
        message = choices[0].get("message") or {}
        calls = []
        for c in message.get("tool_calls") or []:
            try:
                arguments = json.loads(c["function"].get("arguments") or "{}")
            except ValueError:
                arguments = None  # rejected by the tool argument validation
            calls.append(ToolCall(id=c.get("id", ""), name=c["function"]["name"], arguments=arguments))
        return Reply(str(message.get("content") or ""), calls)

    def assistant_turn(self, reply: Reply) -> dict[str, Any]:
        return {
            "role": "assistant",
            "content": reply.content or None,
            "tool_calls": [
                {"id": c.id, "type": "function", "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                for c in reply.tool_calls
            ],
        }

    def tool_result(self, call: ToolCall, content: str) -> dict[str, Any]:
        return {"role": "tool", "tool_call_id": call.id, "content": content}


_override: Provider | None = None


def set_provider(provider: Provider | None) -> None:
    """Tests install a fake provider here."""
    global _override
    _override = provider


def get_provider() -> Provider:
    if _override is not None:
        return _override
    s = get_settings()
    if s.llm_provider == "none" or not s.llm_base_url or not s.llm_model:
        raise LlmUnavailable("No language model is configured (BACKEND_LLM_PROVIDER).")
    return OllamaProvider(s) if s.llm_provider == "ollama" else OpenAIProvider(s)

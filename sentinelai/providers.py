"""Fixed provider destinations; clients cannot supply URLs or upstream headers."""

import httpx

from sentinelai.config import Settings
from sentinelai.schemas import ChatRequest


class ProviderError(Exception):
    pass


class Providers:
    def __init__(self, settings: Settings, client: httpx.AsyncClient):
        self.settings, self.client = settings, client

    async def complete(self, request: ChatRequest, messages: list[dict]) -> str:
        if request.provider == "mock":
            if not self.settings.demo:
                raise ProviderError("Mock provider is disabled")
            return "Demo response: " + messages[-1]["content"]
        headers = {}
        body = {
            "model": request.model,
            "messages": messages,
            "max_tokens": request.max_tokens,
            "stream": False,
        }
        if request.provider == "openai":
            if not self.settings.openai_key:
                raise ProviderError("OpenAI is not configured")
            url = "https://api.openai.com/v1/chat/completions"
            headers["Authorization"] = f"Bearer {self.settings.openai_key}"
        elif request.provider == "anthropic":
            if not self.settings.anthropic_key:
                raise ProviderError("Anthropic is not configured")
            url = "https://api.anthropic.com/v1/messages"
            headers = {"x-api-key": self.settings.anthropic_key, "anthropic-version": "2023-06-01"}
            systems = [m["content"] for m in messages if m["role"] == "system"]
            body["messages"] = [m for m in messages if m["role"] != "system"]
            if systems:
                body["system"] = "\n\n".join(systems)
        else:
            url = self.settings.local_url.rstrip("/") + "/chat/completions"
        try:
            # Cap total response bytes BEFORE parsing, including error responses.
            async with self.client.stream("POST", url, headers=headers, json=body) as response:
                response.raise_for_status()
                payload = bytearray()
                async for chunk in response.aiter_bytes():
                    payload.extend(chunk)
                    if len(payload) > 262144:
                        raise ProviderError("Provider response exceeded size limit")
            import json

            data = json.loads(payload)
            if request.provider == "anthropic":
                text = "\n".join(
                    block["text"] for block in data["content"] if block.get("type") == "text"
                )
            else:
                text = data["choices"][0]["message"]["content"]
            if not isinstance(text, str) or not text.strip():
                raise ProviderError("Provider returned no text")
            return text
        except (httpx.HTTPError, KeyError, ValueError, TypeError, IndexError) as exc:
            # Never relay upstream bodies, URLs or credentials to callers or audit events.
            raise ProviderError("Provider request failed") from exc

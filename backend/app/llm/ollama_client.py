from __future__ import annotations

import asyncio
from typing import Any

import httpx


class OllamaUnavailableError(RuntimeError):
    """Raised when Ollama times out, is unreachable, or returns a non-200 response."""


class OllamaClient:
    """Bounded async HTTP client for local Ollama chat completions."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        timeout_seconds: float = 5.0,
        max_concurrency: int = 2,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))
        self._transport = transport

    async def chat_json(self, *, system_prompt: str, user_prompt: str) -> str:
        """Send a bounded, deterministic (temperature=0) JSON chat request to Ollama."""
        payload: dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "options": {"temperature": 0},
        }

        async with self._semaphore:
            try:
                async with httpx.AsyncClient(
                    timeout=self.timeout_seconds,
                    transport=self._transport,
                ) as client:
                    response = await client.post(
                        f"{self.base_url}/api/chat",
                        json=payload,
                    )
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                raise OllamaUnavailableError(f"Ollama request failed: {exc}") from exc

        if response.status_code != 200:
            raise OllamaUnavailableError(
                f"Ollama returned HTTP {response.status_code}."
            )

        try:
            body = response.json()
            content = body["message"]["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise OllamaUnavailableError("Malformed Ollama API envelope.") from exc

        if not isinstance(content, str):
            raise OllamaUnavailableError("Ollama message content is not a string.")

        return content

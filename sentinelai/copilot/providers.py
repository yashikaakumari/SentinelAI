"""Clients for hosted language models. Plain HTTP is used, so no vendor SDK is needed."""
from typing import Protocol

import httpx

from sentinelai.config import Settings

OPENAI_URL = "https://api.openai.com/v1/chat/completions"


class LLMError(RuntimeError):
    """The model could not give an answer."""


class Provider(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class ChatCompletionsProvider:
    """Works with OpenAI and Azure OpenAI chat completion endpoints."""

    def __init__(
        self,
        name: str,
        url: str,
        headers: dict[str, str],
        model: str = "",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 45.0,
    ):
        self.name = name
        self.url = url
        self.headers = headers
        self.model = model
        self.transport = transport
        self.timeout = timeout

    def complete(self, system: str, user: str) -> str:
        body: dict = {
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ]
        }
        if self.model:
            body["model"] = self.model
        try:
            with httpx.Client(transport=self.transport, timeout=self.timeout) as client:
                response = client.post(self.url, headers=self.headers, json=body)
                response.raise_for_status()
                answer = response.json()["choices"][0]["message"]["content"]
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as error:
            # The message is fixed, so keys and URLs never reach the user.
            raise LLMError(f"The {self.name} request failed") from error
        if not isinstance(answer, str) or not answer.strip():
            raise LLMError(f"The {self.name} model returned an empty answer")
        return answer.strip()


def build_provider(settings: Settings) -> Provider | None:
    """Return the configured provider, or None to use the offline guidance."""
    if settings.llm_provider == "offline":
        return None
    if settings.llm_provider == "openai":
        if not (settings.openai_api_key and settings.openai_model):
            raise ValueError("Set OPENAI_API_KEY and OPENAI_MODEL to use OpenAI")
        return ChatCompletionsProvider(
            "OpenAI",
            OPENAI_URL,
            {"Authorization": f"Bearer {settings.openai_api_key}"},
            model=settings.openai_model,
        )
    if settings.llm_provider == "azure":
        endpoint = settings.azure_endpoint.rstrip("/")
        has_all = settings.azure_api_key and settings.azure_deployment
        if not (endpoint.startswith("https://") and has_all):
            raise ValueError(
                "Set AZURE_OPENAI_ENDPOINT (https), AZURE_OPENAI_API_KEY and "
                "AZURE_OPENAI_DEPLOYMENT to use Azure OpenAI"
            )
        url = (
            f"{endpoint}/openai/deployments/{settings.azure_deployment}/chat/completions"
            f"?api-version={settings.azure_api_version}"
        )
        return ChatCompletionsProvider("Azure OpenAI", url, {"api-key": settings.azure_api_key})
    raise ValueError("SENTINEL_LLM must be offline, openai or azure")

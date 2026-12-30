from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # System prompts must be configured by an application trusted by the gateway operator.
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=16000)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["mock", "openai", "anthropic", "local"] = "mock"
    model: str = Field(default="demo-model", min_length=1, max_length=100)
    messages: list[Message] = Field(min_length=1, max_length=32)
    max_tokens: int = Field(default=256, ge=1, le=4096)
    stream: Literal[False] = False


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=16000)
    direction: Literal["input", "output"] = "input"

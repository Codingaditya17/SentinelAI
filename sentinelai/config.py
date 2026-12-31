from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")
    demo: bool = True
    api_key: str = ""
    database_url: str = "sqlite+aiosqlite:///./sentinel.db"
    policy_path: str = "policies.yaml"
    redis_url: str = ""
    openai_key: str = ""
    anthropic_key: str = ""
    local_url: str = "http://localhost:11434/v1"
    hf_model_path: str = ""
    hf_attack_label: str = "INJECTION"
    otlp_endpoint: str = ""

    @model_validator(mode="after")
    def secure_mode(self):
        if not self.demo and len(self.api_key) < 32:
            raise ValueError("Non-demo mode requires SENTINEL_API_KEY of at least 32 characters")
        return self


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal[1] = 1
    injection_threshold: float = Field(default=0.72, ge=0, le=1)
    injection_action: Literal["block", "allow"] = "block"
    sensitive_input_action: Literal["block", "sanitize", "allow"] = "sanitize"
    sensitive_output_action: Literal["block", "sanitize", "allow"] = "sanitize"
    unsafe_output_action: Literal["block", "allow"] = "block"
    max_prompt_chars: int = Field(default=16000, ge=100, le=100000)
    requests_per_minute: int = Field(default=60, ge=1, le=1000000)
    confidential_terms: list[str] = Field(default_factory=list)
    unsafe_output_patterns: list[str] = Field(default_factory=list)

    @classmethod
    def load(cls, path: str):
        with open(path) as handle:
            return cls.model_validate(yaml.safe_load(handle))

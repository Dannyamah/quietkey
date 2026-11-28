"""Model access: live Claude, record/replay cassettes, or none (offline).

The model only ever receives redacted text and returns schema-validated JSON.
Every call can be recorded to a cassette so a run made against the real model can
be replayed by a judge with no API key (`make demo`).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

DEFAULT_MODEL = os.environ.get("QUIETKEY_MODEL", "claude-opus-5-5")
# USD per million tokens (input, output). Source: Anthropic pricing as of Nov 2026.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
}


class ModelError(Exception):
    pass


class Model(Protocol):
    name: str

    def complete_json(self, system: str, user: str, schema: dict, purpose: str) -> dict: ...


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0

    def cost_usd(self, model: str) -> float:
        pin, pout = PRICES.get(model, (0.0, 0.0))
        return (self.input_tokens * pin + self.output_tokens * pout) / 1_000_000


def _key(system: str, user: str, schema: dict, purpose: str) -> str:
    blob = json.dumps([purpose, system, user, schema], sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:24]


class ClaudeModel:
    """Claude via the official SDK, structured JSON output, server-side refusal fallback."""

    def __init__(self, model: str = DEFAULT_MODEL, effort: str = "low", max_tokens: int = 4096):
        try:
            import anthropic
        except ImportError as e:  # pragma: no cover - depends on extras
            raise ModelError("install the llm extra: uv pip install -e '.[llm]'") from e
        self._anthropic = anthropic
        self.client = anthropic.Anthropic(max_retries=3, timeout=60)
        self.name = model
        self.effort = effort
        self.max_tokens = max_tokens
        self.usage = Usage()

    def complete_json(self, system: str, user: str, schema: dict, purpose: str) -> dict:
        a = self._anthropic
        try:
            resp = self.client.beta.messages.create(
                model=self.name,
                max_tokens=self.max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": self.effort, "format": {"type": "json_schema", "schema": schema}},
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except (a.BadRequestError, a.AuthenticationError, a.PermissionDeniedError, a.NotFoundError) as e:
            raise ModelError(f"{type(e).__name__}: {e}") from e
        except (a.RateLimitError, a.APIStatusError, a.APIConnectionError) as e:
            raise ModelError(f"model unavailable after retries: {type(e).__name__}") from e

        self.usage.calls += 1
        self.usage.input_tokens += resp.usage.input_tokens
        self.usage.output_tokens += resp.usage.output_tokens
        if resp.stop_reason == "refusal":
            raise ModelError("model refused")
        if resp.stop_reason == "max_tokens":
            raise ModelError("model output truncated")
        text = next((b.text for b in resp.content if b.type == "text"), None)
        if text is None:
            raise ModelError("no text block in response")
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            raise ModelError("model returned invalid JSON") from e


@dataclass
class Cassette:
    """Recorded model responses keyed by a hash of the full request."""

    path: Path
    entries: dict[str, Any] = field(default_factory=dict)
    model: str = DEFAULT_MODEL

    @classmethod
    def load(cls, path: Path) -> "Cassette":
        path = Path(path)
        if path.exists():
            d = json.loads(path.read_text())
            return cls(path, d.get("entries", {}), d.get("model", DEFAULT_MODEL))
        return cls(path)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"model": self.model, "entries": self.entries}, indent=2, sort_keys=True))


class RecordingModel:
    def __init__(self, inner: ClaudeModel, cassette: Cassette):
        self.inner, self.cassette = inner, cassette
        self.name = inner.name
        cassette.model = inner.name

    @property
    def usage(self) -> Usage:
        return self.inner.usage

    def complete_json(self, system, user, schema, purpose):
        out = self.inner.complete_json(system, user, schema, purpose)
        self.cassette.entries[_key(system, user, schema, purpose)] = {"purpose": purpose, "output": out}
        self.cassette.save()
        return out


class ReplayModel:
    def __init__(self, cassette: Cassette):
        self.cassette = cassette
        self.name = f"replay:{cassette.model}"
        self.usage = Usage()

    def complete_json(self, system, user, schema, purpose):
        k = _key(system, user, schema, purpose)
        if k not in self.cassette.entries:
            raise ModelError(f"cassette miss for {purpose} ({k}); re-record with --model claude --record")
        self.usage.calls += 1
        return self.cassette.entries[k]["output"]


def build_model(mode: str, cassette_path: Path | None = None, record: bool = False) -> Model | None:
    """mode: offline | claude | replay."""
    if mode == "offline":
        return None
    if mode == "replay":
        if not cassette_path or not Path(cassette_path).exists():
            raise ModelError(f"no cassette at {cassette_path}")
        return ReplayModel(Cassette.load(cassette_path))
    if mode == "claude":
        m = ClaudeModel()
        if record:
            if not cassette_path:
                raise ModelError("--record needs a cassette path")
            return RecordingModel(m, Cassette.load(cassette_path))
        return m
    raise ModelError(f"unknown model mode {mode!r}")

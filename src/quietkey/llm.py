"""Model access: live Claude or DeepSeek, record/replay cassettes, or none (offline).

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
    # DeepSeek peak rates (off-peak is half), so budgets err high. Source: api-docs.deepseek.com, Nov 2026.
    "deepseek-v4-pro": (1.32, 3.96),
}
# USD per million cache-read input tokens, where it is not 10% of the input price.
CACHE_READ_PRICES = {"deepseek-v4-pro": 0.044}

# DeepSeek serves the Anthropic Messages format, so the same SDK talks to it.
DEEPSEEK_BASE_URL = "https://api.deepseek.com/anthropic"
DEEPSEEK_MODEL = os.environ.get("QUIETKEY_DEEPSEEK_MODEL", "deepseek-v4-pro")


def cache_read_price(model: str) -> float:
    return CACHE_READ_PRICES.get(model, PRICES.get(model, (0.0, 0.0))[0] * 0.1)


def deepseek_client(anthropic, timeout: float):
    key = os.environ.get("DEEPSEEK_API_KEY")
    if not key:
        raise ModelError("set DEEPSEEK_API_KEY to use --model deepseek")
    return anthropic.Anthropic(api_key=key, base_url=DEEPSEEK_BASE_URL, max_retries=3, timeout=timeout)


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
    cache_read: int = 0

    def cost_usd(self, model: str) -> float:
        pin, pout = PRICES.get(model, (0.0, 0.0))
        return (self.input_tokens * pin + self.cache_read * cache_read_price(model)
                + self.output_tokens * pout) / 1_000_000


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


class DeepSeekModel:
    """DeepSeek through its Anthropic-compatible endpoint. It does not support structured
    output, so the schema goes in the system prompt and the reply is validated here."""

    def __init__(self, model: str = DEEPSEEK_MODEL, max_tokens: int = 4096):
        try:
            import anthropic
        except ImportError as e:  # pragma: no cover - depends on extras
            raise ModelError("install the llm extra: uv pip install -e '.[llm]'") from e
        self._anthropic = anthropic
        self.client = deepseek_client(anthropic, 60)
        self.name = model
        self.max_tokens = max_tokens
        self.usage = Usage()

    def complete_json(self, system: str, user: str, schema: dict, purpose: str) -> dict:
        a = self._anthropic
        system = (f"{system}\n\nReply with a single JSON object that matches this JSON Schema. "
                  f"No prose, no code fences.\n{json.dumps(schema)}")
        try:
            resp = self.client.messages.create(
                model=self.name, max_tokens=self.max_tokens, system=system,
                messages=[{"role": "user", "content": user}], thinking={"type": "disabled"})
        except (a.BadRequestError, a.AuthenticationError, a.PermissionDeniedError, a.NotFoundError) as e:
            raise ModelError(f"{type(e).__name__}: {e}") from e
        except (a.RateLimitError, a.APIStatusError, a.APIConnectionError) as e:
            raise ModelError(f"model unavailable after retries: {type(e).__name__}") from e
        self.usage.calls += 1
        self.usage.input_tokens += resp.usage.input_tokens
        self.usage.output_tokens += resp.usage.output_tokens
        self.usage.cache_read += getattr(resp.usage, "cache_read_input_tokens", 0) or 0
        if resp.stop_reason == "max_tokens":
            raise ModelError("model output truncated")
        text = "".join(b.text for b in resp.content if b.type == "text").strip()
        return parse_json_reply(text, schema)


def parse_json_reply(text: str, schema: dict) -> dict:
    """Parse a JSON object from a model reply (tolerating a code fence) and check it against
    the subset of JSON Schema quietkey uses. Anything else is a ModelError, so callers fall
    back to the offline path exactly as they do for a Claude failure."""
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
        text = text.rsplit("```", 1)[0]
    try:
        out = json.loads(text)
    except json.JSONDecodeError as e:
        raise ModelError("model returned invalid JSON") from e
    problem = _check(out, schema, "$")
    if problem:
        raise ModelError(f"model JSON does not match schema: {problem}")
    return out


_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}


def _check(v: Any, schema: dict, where: str) -> str | None:
    t = schema.get("type")
    if t and (not isinstance(v, _TYPES[t]) or (t in ("integer", "number") and isinstance(v, bool))):
        return f"{where} is not {t}"
    if "enum" in schema and v not in schema["enum"]:
        return f"{where} not in {schema['enum']}"
    if t == "object":
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in v:
                return f"{where}.{k} missing"
        if schema.get("additionalProperties") is False:
            extra = set(v) - set(props)
            if extra:
                return f"{where} has unexpected {sorted(extra)}"
        for k, sub in props.items():
            if k in v and (p := _check(v[k], sub, f"{where}.{k}")):
                return p
    if t == "array" and "items" in schema:
        for i, item in enumerate(v):
            if p := _check(item, schema["items"], f"{where}[{i}]"):
                return p
    return None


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
    def __init__(self, inner: "ClaudeModel | DeepSeekModel", cassette: Cassette):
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
        self.inexact = False
        if k not in self.cassette.entries:
            # The report's facts include live usage counts, which differ a little between runs.
            # Reuse the one recorded narrative for this purpose and say so; never for analysis.
            same = [e for e in self.cassette.entries.values() if e.get("purpose") == purpose]
            if purpose != "report" or len(same) != 1:
                raise ModelError(f"cassette miss for {purpose} ({k}); re-record with a live model and --record")
            self.inexact = True
            self.usage.calls += 1
            return same[0]["output"]
        self.usage.calls += 1
        return self.cassette.entries[k]["output"]


def build_model(mode: str, cassette_path: Path | None = None, record: bool = False) -> Model | None:
    """mode: offline | claude | deepseek | replay."""
    if mode == "offline":
        return None
    if mode == "replay":
        if not cassette_path or not Path(cassette_path).exists():
            raise ModelError(f"no cassette at {cassette_path}")
        return ReplayModel(Cassette.load(cassette_path))
    if mode in ("claude", "deepseek"):
        m = ClaudeModel() if mode == "claude" else DeepSeekModel()
        if record:
            if not cassette_path:
                raise ModelError("--record needs a cassette path")
            return RecordingModel(m, Cassette.load(cassette_path))
        return m
    raise ModelError(f"unknown model mode {mode!r}")

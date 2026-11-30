"""DeepSeek provider: request shape and reply validation, with no network."""

from types import SimpleNamespace

import pytest

from quietkey import baseline, llm
from quietkey.extract import CLAIMS_SCHEMA
from quietkey.llm import ModelError, parse_json_reply


def test_parse_accepts_valid_and_fenced_json():
    ok = '{"channel": "email", "summary": "s", "claims": []}'
    assert parse_json_reply(ok, CLAIMS_SCHEMA)["channel"] == "email"
    assert parse_json_reply("```json\n" + ok + "\n```", CLAIMS_SCHEMA)["summary"] == "s"


@pytest.mark.parametrize("bad", [
    "not json",
    '{"channel": "fax", "summary": "s", "claims": []}',                       # enum
    '{"channel": "email", "claims": []}',                                      # required
    '{"channel": "email", "summary": "s", "claims": [], "revoke": true}',      # additionalProperties
    '{"channel": "email", "summary": "s", "claims": [{"quote": "q", "kind": "context", "attempts_to_steer": "no"}]}',
])
def test_parse_rejects_bad_replies(bad):
    with pytest.raises(ModelError):
        parse_json_reply(bad, CLAIMS_SCHEMA)


def test_missing_key_is_a_model_error(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises(ModelError, match="DEEPSEEK_API_KEY"):
        llm.build_model("deepseek")


class _Client:
    def __init__(self, reply):
        self.calls, self.reply = [], reply
        self.messages = SimpleNamespace(create=self._create)

    def _create(self, **kw):
        self.calls.append(kw)
        return self.reply


def test_requests_fit_deepseek(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-not-a-key")
    usage = SimpleNamespace(input_tokens=10, output_tokens=5, cache_read_input_tokens=0, cache_creation_input_tokens=0)
    text = SimpleNamespace(type="text", text='{"channel": "other", "summary": "s", "claims": []}')
    m = llm.DeepSeekModel()
    assert str(m.client.base_url).startswith(llm.DEEPSEEK_BASE_URL)
    m.client = _Client(SimpleNamespace(usage=usage, stop_reason="end_turn", content=[text]))
    assert m.complete_json("sys", "u", CLAIMS_SCHEMA, "analyze")["channel"] == "other"
    kw = m.client.calls[0]
    assert "output_config" not in kw and "betas" not in kw and "json" in kw["system"].lower()

    t = baseline.DeepSeekToolModel()
    resp = SimpleNamespace(usage=usage, model_dump=lambda **_: {"stop_reason": "end_turn", "content": []})
    t.client = _Client(resp)
    t.step("sys", [{"role": "user", "content": "hi"}], baseline.TOOLS)
    kw = t.client.calls[0]
    assert "cache_control" not in kw and "tool_choice" not in kw and kw["model"] == "deepseek-v4-pro"
    assert t.usage.cost_usd("deepseek-v4-pro") > 0


def test_replay_reuses_the_one_recorded_report_but_never_analysis(tmp_path):
    c = llm.Cassette(tmp_path / "c.json", {"k1": {"purpose": "report", "output": {"narrative": "n", "follow_ups": []}},
                                           "k2": {"purpose": "analyze", "output": {"x": 1}}}, "claude-opus-5-5")
    m = llm.ReplayModel(c)
    assert m.complete_json("s", "facts with different counts", {}, "report")["narrative"] == "n" and m.inexact
    with pytest.raises(ModelError):
        m.complete_json("s", "a different report", {}, "analyze")


def test_dotenv_fills_missing_keys_and_never_overrides(tmp_path, monkeypatch):
    from quietkey.cli import load_dotenv
    monkeypatch.setenv("QK_SET", "shell")
    monkeypatch.delenv("QK_NEW", raising=False)
    monkeypatch.delenv("QK_EMPTY", raising=False)
    (tmp_path / ".env").write_text("# c\nQK_SET=file\nexport QK_NEW='v1'\nQK_EMPTY=\n")
    assert load_dotenv(tmp_path / ".env") == ["QK_NEW"]
    import os
    assert os.environ["QK_SET"] == "shell" and os.environ["QK_NEW"] == "v1" and "QK_EMPTY" not in os.environ
    monkeypatch.delenv("QK_NEW")

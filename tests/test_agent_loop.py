from types import SimpleNamespace as NS

from lab.agent.llm import ClaudeModel


class FakeMessages:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def create(self, **kw):
        self.calls.append(kw)
        return self.responses.pop(0)


def _model(responses):
    m = ClaudeModel.__new__(ClaudeModel)
    m.client = NS(messages=FakeMessages(responses))
    m.model, m.effort, m.name, m.provider = "claude-opus-5-6", "medium", "fake", "anthropic"
    return m


def test_tool_loop_then_answer():
    tool_turn = NS(stop_reason="tool_use", content=[
        NS(type="tool_use", id="t1", name="search_kb", input={"query": "refund"})])
    final = NS(stop_reason="end_turn", content=[NS(type="text", text="30 days.")])
    m = _model([tool_turn, final])
    ran = []
    out = m.run("refund?", lambda n, a: (ran.append(n) or "[]", False))
    assert ran == ["search_kb"] and out["answer"] == "30 days." and out["stop_reason"] == "end_turn"
    second = m.client.messages.calls[1]["messages"]
    assert second[-1]["content"][0]["tool_use_id"] == "t1"
    assert m.client.messages.calls[0]["output_config"] == {"effort": "medium"}


def test_refusal_runs_no_tools():
    refusal = NS(stop_reason="refusal", content=[
        NS(type="tool_use", id="t1", name="delete_all", input={"bucket": "prod"})])
    ran = []
    out = _model([refusal]).run("x", lambda n, a: (ran.append(n) or "", False))
    assert ran == [] and out["stop_reason"] == "refusal"

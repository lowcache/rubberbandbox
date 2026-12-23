"""Core additions behind live MCP tool sync and two-phase inbound receive."""

import pytest

from rubberbandbox.core import (
    EnumField,
    KindSpec,
    ManifestPack,
    ManualClock,
    Mount,
    Rules,
    Sandbox,
    Schema,
    ToolDescriptor,
)
from rubberbandbox.core.door import Door
from rubberbandbox.core.grants import GrantBook
from rubberbandbox.core.store import Store
from rubberbandbox.mcp import McpAdapter, McpError
from rubberbandbox.packs.messaging import build


class StubAdapter:
    def execute(self, kind, destination, payload, control=None, args=None):
        return "ok"


class FakeClient:
    def __init__(self):
        self.cfg = type("Cfg", (), {"name": "fake"})()

    def call(self, name, arguments):
        return f"called {name}"


def test_add_kind_is_conservative_and_rejects_duplicates():
    store = Store(":memory:")
    door = Door(store, GrantBook(store), {}, {}, ManualClock())
    door.add_kind(KindSpec("fake/echo"), StubAdapter())
    with pytest.raises(ValueError):
        door.add_kind(KindSpec("fake/echo"), StubAdapter())
    with pytest.raises(ValueError):
        door.add_kind(KindSpec("fake/other"), None)

    web = ManifestPack("web", Schema("s", {"intent": EnumField("none", "other")}), [], [], Rules())
    sb = Sandbox([Mount(web, None)], {}, clock=ManualClock())
    sb.add_kind(KindSpec("fake/echo", grantable=True), StubAdapter())
    assert sb.kinds["fake/echo"].grantable is False
    with pytest.raises(ValueError):
        sb.add_kind(KindSpec("fake/echo"), StubAdapter())
    with pytest.raises(ValueError):
        sb.add_kind(KindSpec("fake/other"), None)


def test_mcp_adapter_add_and_remove_tool():
    schema = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}
    first = ToolDescriptor("fake", "echo", schema, {})
    late = ToolDescriptor("fake", "late", schema, {})
    adapter = McpAdapter(FakeClient(), [first])
    adapter.add_tool(late)
    with pytest.raises(ValueError):
        adapter.add_tool(late)
    assert adapter.execute("fake/late", "op", [], args={"text": "hi"}) == "called late"
    adapter.remove_tool("fake/late")
    with pytest.raises(McpError):
        adapter.execute("fake/late", "op", [], args={"text": "hi"})
    with pytest.raises(KeyError):
        adapter.remove_tool("fake/late")


def test_receive_prepare_finish_matches_synchronous_receive():
    from rubberbandbox.core import InboundEvent

    event = InboundEvent("sms", True, "+12065550123", "d1", "How much for a deep clean?", 1_000_000.0)
    sb1, _, _ = build()
    direct = sb1.receive(event)
    sb2, _, _ = build()
    job = sb2.receive_prepare(event)
    assert not isinstance(job, list)
    extracted = job.mount.clerk.extract(event.text)
    two_phase = sb2.receive_finish(job, extracted)
    assert [(o.status, o.kind) for o in direct] == [(o.status, o.kind) for o in two_phase]

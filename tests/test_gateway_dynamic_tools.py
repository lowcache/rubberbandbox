"""Dynamic tools: servers gain and drop tools after mount, and the gateway follows without
a restart. New tools mount conservatively and stay unlisted until the owner approves a
manifest (pre-declared in config, or ad hoc via `owner manifest`); dropped tools are
tombstoned and invalidated; visible-catalog changes are pushed as list_changed."""

import io
import json
import sys
from types import SimpleNamespace

import pytest

from rubberbandbox import mcp
from rubberbandbox.core import (
    EnumField,
    KindSpec,
    ManifestPack,
    ManifestRegistry,
    ManualClock,
    Mount,
    Rules,
    Sandbox,
    Schema,
    ToolDescriptor,
    ToolManifest,
    conservative,
    generated_schema,
    prefix_cluster,
)
from rubberbandbox.core.door import Door
from rubberbandbox.core.grants import GrantBook
from rubberbandbox.core.manifest import compile_kind
from rubberbandbox.core.store import Store
from rubberbandbox.gateway import Gateway, drain_owner, handle, owner_main, serve
from rubberbandbox.mcp import McpAdapter, McpError

READ = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
TEXT_SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}


def desc(name, schema=TEXT_SCHEMA, annotations=READ):
    return ToolDescriptor("fake", name, schema, annotations)


class StubAdapter:
    def execute(self, kind, destination, payload, control=None, args=None):
        return "ok"


class FakeClient:
    """Duck-typed McpClient: a tool list the test can swap, plus the tools_changed flag."""

    def __init__(self, tools):
        self.cfg = SimpleNamespace(name="fake")
        self.tools_changed = False
        self._tools = list(tools)
        self.calls = []

    def list_tools(self):
        self.tools_changed = False
        return list(self._tools)

    def set_tools(self, tools):
        self._tools = list(tools)
        self.tools_changed = True

    def call(self, name, arguments):
        self.calls.append((name, dict(arguments)))
        return f"called {name}"

    def close(self):
        pass


def make_gateway(tmp_path, initial, declared=None):
    """A Gateway wired by hand around a FakeClient (no subprocess, no box)."""
    declared = declared or {}
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    client = FakeClient(initial)
    adapter = McpAdapter(client, initial)
    pack = ManifestPack(
        "fake", generated_schema("fake", ()),
        [conservative(d.kind, list(d.input_schema.get("properties", {}))) for d in initial],
        (), Rules(), prefix_cluster("mcp"))
    sb = Sandbox([Mount(pack, None)], {d.kind: adapter for d in initial},
                 clock=ManualClock(), db=str(state / "gateway.db"))
    gw = object.__new__(Gateway)
    gw.state, gw.db_path = str(state), str(state / "gateway.db")
    gw.clients = {"fake": client}
    gw.server_packs = {"fake": pack}
    gw.server_adapters = {"fake": adapter}
    gw.config_manifests = dict(declared)
    gw.tombstones = {}
    gw.descriptors = {d.kind: d for d in initial}
    gw.inbound_sources, gw.inbound_pack, gw.inbound_schema = [], None, None
    gw.sb = sb
    gw.registry = ManifestRegistry(sb, {"fake": "stdio:fake"}, {})
    for d in initial:
        if d.kind in declared:
            gw.registry.approve(declared[d.kind], d)
        gw.registry.observe(d)
    gw._rebuild_by_wire()
    return gw, client, adapter


def wire_names(gw):
    return {t["name"] for t in gw.tools_list()}


def audit_events(gw):
    return [event for _, event, _ in gw.sb.store.audit_log()]


def test_add_kind_mounts_conservatively_and_rejects_duplicates():
    clock = ManualClock()
    store = Store(":memory:")
    door = Door(store, GrantBook(store), {}, {}, clock)
    door.add_kind(KindSpec("fake/echo"), StubAdapter())
    with pytest.raises(ValueError):
        door.add_kind(KindSpec("fake/echo"), StubAdapter())
    with pytest.raises(ValueError):
        door.add_kind(KindSpec("fake/other"), None)

    web = ManifestPack("web", Schema("s", {"intent": EnumField("none", "other")}), [], [], Rules())
    sb = Sandbox([Mount(web, None)], {}, clock=ManualClock())
    sb.add_kind(KindSpec("fake/echo", grantable=True), StubAdapter())
    assert sb.kinds["fake/echo"].grantable is False  # conservative mount
    with pytest.raises(ValueError):
        sb.add_kind(KindSpec("fake/echo"), StubAdapter())
    with pytest.raises(ValueError):
        sb.add_kind(KindSpec("fake/other"), None)

    client = FakeClient([desc("echo")])
    adapter = McpAdapter(client, [desc("echo")])
    adapter.add_tool(desc("late"))
    with pytest.raises(ValueError):
        adapter.add_tool(desc("late"))
    assert adapter.execute("fake/late", "op", [], args={"text": "hi"}) == "called late"
    adapter.remove_tool("fake/late")
    with pytest.raises(McpError):
        adapter.execute("fake/late", "op", [], args={"text": "hi"})
    with pytest.raises(KeyError):
        adapter.remove_tool("fake/late")


def test_predeclared_manifest_auto_mounts_a_new_tool(tmp_path):
    declared = ToolManifest("fake/new_tool", "read-private", {"text": "payload"})
    gw, client, _ = make_gateway(tmp_path, [desc("echo")], {"fake/new_tool": declared})
    assert "fake__new_tool" not in gw.by_wire

    client.set_tools([desc("echo"), desc("new_tool")])
    gw.sync_tools()

    assert gw.by_wire["fake__new_tool"] == "fake/new_tool"
    assert "fake__new_tool" in wire_names(gw)
    assert gw.registry.approved("fake/new_tool").manifest == declared
    assert gw.sb.kinds["fake/new_tool"].grantable is True


def test_undeclared_tool_stays_conservative_until_owner_manifest(tmp_path):
    gw, client, _ = make_gateway(tmp_path, [desc("echo")])
    client.set_tools([desc("echo"), desc("late")])
    gw.sync_tools()

    # mounted, but conservative, unlisted, and announced to the owner
    assert "fake/late" in gw.sb.kinds and gw.sb.kinds["fake/late"].grantable is False
    assert "fake__late" not in gw.by_wire and "fake__late" not in wire_names(gw)
    assert "tool.new" in audit_events(gw)
    topics = [r[0] for r in gw.sb.store.db.execute("SELECT topic FROM notices").fetchall()]
    assert "tool.new" in topics

    # the owner approves an ad-hoc manifest from the CLI; the lived process drains it
    assert owner_main(gw.state, ["manifest", "fake/late", "read-private", "text=payload"]) == 0
    drain_owner(gw.sb, gw)

    assert gw.by_wire["fake__late"] == "fake/late"
    assert "fake__late" in wire_names(gw)
    assert gw.registry.approved("fake/late").manifest.effect == "read-private"
    row = gw.sb.store.db.execute(
        "SELECT status, result FROM owner_queue WHERE action='manifest'").fetchone()
    assert row == ("done", "approved fake/late")


def test_a_dropped_tool_is_tombstoned_and_invalidated(tmp_path):
    declared = ToolManifest("fake/echo", "read-private", {"text": "payload"})
    gw, client, adapter = make_gateway(tmp_path, [desc("echo")], {"fake/echo": declared})
    assert "fake__echo" in gw.by_wire
    gw.sb.owner_mint(["fake/echo"], ["mcp:fake"], 3600)

    client.set_tools([])
    gw.sync_tools()

    assert "fake/echo" not in gw.descriptors and "fake/echo" in gw.tombstones
    assert "fake__echo" not in gw.by_wire and "fake__echo" not in wire_names(gw)
    with pytest.raises(McpError):
        adapter.execute("fake/echo", "op", [], args={"text": "hi"})
    assert "tool.removed" in audit_events(gw)
    assert gw.sb.store.db.execute("SELECT ended FROM grants").fetchone()[0] == 1


def test_protocol_advertises_and_emits_list_changed(tmp_path, monkeypatch):
    declared = ToolManifest("fake/new_tool", "read-private", {"text": "payload"})
    gw, client, _ = make_gateway(tmp_path, [desc("echo")], {"fake/new_tool": declared})

    resp = handle(gw, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": mcp.PROTOCOL}})
    assert resp["result"]["capabilities"]["tools"]["listChanged"] is True

    client.set_tools([desc("echo"), desc("new_tool")])
    stdin = io.StringIO(json.dumps(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    assert serve(gw) == 0

    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert any(line.get("method") == "notifications/tools/list_changed" for line in lines)
    listed = next(line for line in lines if line.get("id") == 2)
    assert "fake__new_tool" in {t["name"] for t in listed["result"]["tools"]}

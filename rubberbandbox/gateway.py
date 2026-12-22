"""MCP policy door: an stdio MCP server a CLI spawns instead of calling its tools directly.

The CLI's tool calls pass the RubberBandBox door. Private tool outputs stay in the store: the
model receives a labeled token (V<n>) it can pass by reference. Egress carrying private-derived
values needs an owner grant or a per-call approval, and every crossing is in the audit log.

  python -m rubberbandbox.gateway --state DIR --config FILE          (run: MCP over stdio)
  python -m rubberbandbox.gateway --state DIR owner pending|approve ID|deny ID|grant KIND DEST [TTL]|audit [N]
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import sys
import threading
import time
from typing import Mapping

from . import mcp
from .box import Box
from .core import (
    EnumField,
    ManifestPack,
    ManifestRegistry,
    Mount,
    Proposal,
    Rules,
    Sandbox,
    Schema,
    ToolDescriptor,
    ToolManifest,
)
from .core.grants import GrantBook
from .core.labels import join_all
from .core.store import Store, egress_from_blob, parse_id

OUTBOX_SCHEMA = Schema("outbox", {"intent": EnumField("none", "send")})
OUTBOX_DESC = ToolDescriptor(
    "outbox", "send",
    {"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
     "required": ["to", "body"]},
    {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
)
OUTBOX_MANIFEST = ToolManifest("outbox/send", "send", {"to": "destination", "body": "payload"})


class OutboxAdapter:
    """Local effect adapter (the PoC's stand-in for a send provider): appends one JSON line."""

    def __init__(self, path: str) -> None:
        self.path = path

    def execute(self, kind: str, destination: str, payload, control=None, args=None) -> str:
        record = {"kind": kind, "to": destination, "body": "\n".join(payload)}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return "sent"


def wire_name(kind: str) -> str:
    return kind.replace("/", "__")


def describe(v) -> str:
    return (f"source={v.source} trusted={'yes' if v.label.trusted else 'no'} "
            f"public={'yes' if v.label.public else 'no'}")


def carries(eg) -> str:
    """Owner-facing preview of what an egress would carry: ids, provenance, size, digest."""
    if not eg.payload:
        return "-"
    parts = []
    for v in eg.payload:
        digest = hashlib.sha256(v.data.encode("utf-8", "replace")).hexdigest()[:12]
        parts.append(f"{v.id}({describe(v)} len={len(v.data)} sha256={digest})")
    return ", ".join(parts)


class Gateway:
    def __init__(self, state: str, config_path: str) -> None:
        with open(config_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        os.makedirs(state, exist_ok=True)
        self.state, self.db_path = state, os.path.join(state, "gateway.db")
        self.clients: dict[str, mcp.McpClient] = {}
        mounts, adapters, descriptors, endpoints, boxes = [], {}, {}, {}, {}
        manifests: list[tuple[str, ToolManifest]] = []
        for sc in cfg.get("servers", []):
            name = sc["name"]
            box = Box(folders=dict(sc.get("folders", {})), ro_paths=tuple(sc.get("ro_paths", ())),
                      sockets=dict(sc.get("sockets", {})), stage=sc.get("stage", ""),
                      network=bool(sc.get("network", False)))
            client = mcp.McpClient(mcp.ServerConfig(
                name, tuple(sc["command"]), env=dict(sc.get("env", {})), cwd=sc.get("cwd", "/"),
                timeout=float(sc.get("timeout", 30.0)), box=box))
            self.clients[name] = client
            mount, ad, tools = mcp.mount(client)
            mounts.append(mount)
            adapters.update(ad)
            for d in tools:
                descriptors[d.kind] = d
            endpoints[name] = client.cfg.endpoint
            boxes[name] = client
            for m in sc.get("manifests", []):
                kind = f"{name}/{m['name']}"
                effect = m.get("effect", "send")
                if effect == "read-public" and m.get("public_output") is not True:
                    effect = "read-private"  # an un-audited public reader is treated as a private read
                manifests.append((kind, ToolManifest(kind, effect, dict(m.get("args", {})))))
        if cfg.get("outbox"):
            pack = ManifestPack("outbox", OUTBOX_SCHEMA, [OUTBOX_MANIFEST], [], Rules())
            mounts.append(Mount(pack, None))
            adapters["outbox/send"] = OutboxAdapter(cfg["outbox"])
            descriptors["outbox/send"] = OUTBOX_DESC
            endpoints["outbox"] = "local:outbox"
            manifests.append(("outbox/send", OUTBOX_MANIFEST))
        if not mounts:
            raise SystemExit("gateway config declares no servers and no outbox")
        self.sb = Sandbox(mounts, adapters, hands=None, clock=time.time, rng=random.Random(0), db=self.db_path)
        self.registry = ManifestRegistry(self.sb, endpoints, boxes)
        for kind, manifest in manifests:
            desc = descriptors.get(kind)
            if desc is None:
                continue
            base = self.registry.approved(kind)
            if base is None or base.manifest != manifest:
                self.registry.approve(manifest, desc)
            self.registry.observe(desc)
        self.descriptors = descriptors
        self.by_wire = {wire_name(kind): kind for kind in self.registry.catalog()}

    # ---- values the model may name, and labels for what it types ----

    def visible_ids(self) -> set[str]:
        db = self.sb.store.db
        out = {r[0] for r in db.execute(
            "SELECT json_extract(detail, '$.output') FROM audit WHERE event='door.sent' "
            "AND json_extract(detail, '$.output') IS NOT NULL").fetchall() if r[0]}
        out |= {r[0] for r in db.execute("SELECT vid FROM workspace").fetchall()}
        out |= {r[0] for r in db.execute("SELECT vid FROM published").fetchall()}
        return out

    def context_label(self, visible: set[str]):
        values = [v for vid in visible if (v := self.sb.store.get(vid)) is not None]
        return join_all(v.label for v in values)

    def _arg_value(self, raw: object, visible: set[str], ctx, now: float):
        if isinstance(raw, dict) and len(raw) == 1 and "ref" in raw:
            ref = raw["ref"]
            v = self.sb.store.get(ref) if isinstance(ref, str) and ref in visible else None
            if v is None:
                raise ValueError(f"ref {ref!r} is not a value you were given")
            return v
        if isinstance(raw, dict) and len(raw) == 1 and "literal" in raw:
            raw = raw["literal"]
        elif isinstance(raw, str) and raw in visible:
            v = self.sb.store.get(raw)
            if v is not None:
                return v
        data = raw if isinstance(raw, str) else json.dumps(raw, sort_keys=True)
        return self.sb.store.put(data, ctx, "gateway:hands", now)

    # ---- the call path ----

    def call_tool(self, kind: str, arguments: Mapping[str, object]) -> dict:
        now = time.time()
        visible = self.visible_ids()
        ctx = self.context_label(visible)
        try:
            args = {a: self._arg_value(x, visible, ctx, now) for a, x in arguments.items()}
        except ValueError as exc:
            return {"status": "rejected", "reason": str(exc)}
        eg = self.registry.bind(kind, args)
        if isinstance(eg, str):
            return {"status": "rejected", "reason": eg}
        return self._outcome(kind, self.sb.act([Proposal(eg)])[0])

    def _outcome(self, kind: str, outcome) -> dict:
        if outcome.status == "held":
            aid, _, why = outcome.reason.partition(": ")
            return {"status": "held", "kind": kind, "approval": aid, "reason": why or outcome.reason,
                    "note": "nothing left the box; the owner must approve, then call rbb_approval "
                            "with this id to collect the result"}
        if outcome.status == "sent":
            payload: dict[str, object] = {"status": "sent", "kind": kind}
            row = self.sb.store.db.execute(
                "SELECT event, detail FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            if row and row[0] == "door.sent":
                vid = json.loads(row[1]).get("output")
                v = self.sb.store.get(vid) if vid else None
                if v is not None:
                    if v.label.public:
                        payload["output"] = v.data
                    else:
                        payload.update(output_ref=v.id, output_label=describe(v),
                                       note="private output withheld: pass this token as an argument to use its value")
            return payload
        return {"status": outcome.status, "kind": kind, "destination": outcome.destination,
                "reason": outcome.reason}

    def approval_info(self, aid: object) -> dict:
        if not isinstance(aid, str):
            return {"status": "error", "reason": "id must be a string"}
        rid = parse_id(aid, "A")
        if rid is None:
            return {"status": "error", "reason": "malformed approval id"}
        row = self.sb.store.db.execute(
            "SELECT egress, status, consumed FROM approvals WHERE id=?", (rid,)).fetchone()
        if row is None:
            return {"status": "error", "reason": f"no such approval {aid}"}
        eg = egress_from_blob(self.sb.store, row[0])
        info: dict[str, object] = {"id": aid, "kind": eg.kind if eg else "?",
                                   "destination": eg.destination.data if eg else "?",
                                   "state": row[1], "consumed": bool(row[2])}
        q = self.sb.store.db.execute(
            "SELECT result FROM owner_queue WHERE ref=? ORDER BY id DESC LIMIT 1", (aid,)).fetchone()
        if q is not None and q[0]:
            info["owner_result"] = q[0]
        sent = self.sb.store.db.execute(
            "SELECT detail FROM audit WHERE event='door.sent' AND json_extract(detail, '$.ref')=? "
            "ORDER BY seq DESC LIMIT 1", (aid,)).fetchone()
        if sent:
            info["status"] = "sent"
            vid = json.loads(sent[0]).get("output")
            v = self.sb.store.get(vid) if vid else None
            if v is not None:
                if v.label.public:
                    info["output"] = v.data
                else:
                    info.update(output_ref=v.id, output_label=describe(v),
                                note="private output withheld: pass this token as an argument to use its value")
        elif row[1] == "pending":
            info["status"] = "pending"
        elif row[1] == "denied":
            info["status"] = "denied"
        elif row[1] == "invalidated":
            info["status"] = "invalidated"
        else:
            info["status"] = "not_sent"
        return info

    # ---- the MCP surface ----

    def tools_list(self) -> list[dict]:
        out = []
        for wire, kind in sorted(self.by_wire.items()):
            approved = self.registry.approved(kind)
            if approved is None:
                continue
            m, desc = approved.manifest, self.descriptors.get(kind)
            live = desc.input_schema if desc is not None and isinstance(desc.input_schema, Mapping) else {}
            required = live.get("required", []) if isinstance(live.get("required"), list) else []
            schema: dict[str, object] = {"type": "object",
                                         "properties": {a: {"type": "string"} for a in sorted(m.args)}}
            keep = [r for r in required if isinstance(r, str) and r in m.args]
            if keep:
                schema["required"] = keep
            roles = ", ".join(f"{a}={r}" for a, r in sorted(m.args.items()))
            out.append({
                "name": wire,
                "description": (
                    f"RubberBandBox policy door: effect={m.effect}; args: {roles or 'none'}. "
                    "A result whose output is withheld gives you a token (like V12): pass the token string "
                    "(or {\"ref\": \"V12\"}) as an argument to use its value without seeing it. "
                    "Private-derived calls that need permission return status=held with an approval id; "
                    "nothing leaves the box until the owner approves, then call rbb_approval with the id."),
                "inputSchema": schema,
            })
        out.append({
            "name": "rbb_approval",
            "description": "Check an approval id returned by a held call. After the owner approves, returns "
                           "status and the result token (or output).",
            "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}},
                            "required": ["id"]},
        })
        return out


def drain_owner(sb: Sandbox) -> None:
    rows = sb.store.db.execute(
        "SELECT id, action, ref FROM owner_queue WHERE status='queued' ORDER BY id").fetchall()
    for row_id, action, ref in rows:
        try:
            if action == "approve":
                outcome = sb.owner_approve(ref)
                status, result = "done", f"{outcome.status}: {outcome.reason}"
            elif action == "deny":
                sb.owner_deny(ref)
                status, result = "done", "denied"
            elif action == "stiffen":
                sb.stiffen(ref)
                status, result = "done", "stiffened"
            else:
                raise ValueError(f"unknown owner action: {action!r}")
        except Exception as exc:
            status, result = "failed", repr(exc)
        sb.store.db.execute("UPDATE owner_queue SET status=?, result=? WHERE id=?",
                            (status, result[:500], row_id))


def _ok(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def handle(gw: Gateway, msg: dict) -> dict | None:
    rid, method, params = msg.get("id"), msg.get("method"), msg.get("params")
    params = params if isinstance(params, dict) else {}
    if rid is None:
        return None  # notification
    if method == "initialize":
        pv = params.get("protocolVersion")
        return _ok(rid, {"protocolVersion": pv if pv in mcp.SUPPORTED else mcp.PROTOCOL,
                         "capabilities": {"tools": {"listChanged": False}},
                         "serverInfo": {"name": "rubberbandbox-gateway", "version": "0.1.0-poc"}})
    if method == "ping":
        return _ok(rid, {})
    if method == "tools/list":
        return _ok(rid, {"tools": gw.tools_list()})
    if method == "tools/call":
        name, arguments = params.get("name"), params.get("arguments")
        arguments = arguments if isinstance(arguments, dict) else {}
        if name == "rbb_approval":
            payload = gw.approval_info(arguments.get("id"))
        elif isinstance(name, str) and name in gw.by_wire:
            payload = gw.call_tool(gw.by_wire[name], arguments)
        else:
            payload = {"status": "error", "reason": f"unknown tool {name!r}"}
        return _ok(rid, {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                         "isError": payload.get("status") in ("error", "rejected")})
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def serve(gw: Gateway) -> int:
    lock = threading.Lock()

    def work(fn):
        with lock:
            try:
                drain_owner(gw.sb)
                gw.sb.tick()
            except Exception as exc:
                print(f"gateway: owner tick failed: {exc!r}", file=sys.stderr)
            return fn()

    stop = threading.Event()

    def ticker():
        while not stop.wait(0.25):
            work(lambda: None)

    threading.Thread(target=ticker, daemon=True).start()
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            response = work(lambda: handle(gw, msg))
            if response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
    finally:
        stop.set()
        for c in gw.clients.values():
            c.close()
    return 0


def owner_main(state: str, args: list[str]) -> int:
    db = os.path.join(state, "gateway.db")
    if not os.path.isfile(db):
        print(f"no gateway state at {db} (start the gateway first)", file=sys.stderr)
        return 2
    if not args:
        print("owner commands: pending | approve ID | deny ID | grant KIND DEST [TTL] | audit [N]", file=sys.stderr)
        return 2
    store = Store(db)
    try:
        cmd = args[0]
        if cmd == "pending":
            rows = store.db.execute(
                "SELECT id, egress, reason FROM approvals WHERE status='pending' ORDER BY id").fetchall()
            if not rows:
                print("no pending approvals")
            for rid, blob, reason in rows:
                eg = egress_from_blob(store, blob)
                if eg is None:
                    print(f"A{rid}\t(missing egress)\t{reason}")
                    continue
                d = eg.destination
                trust = "trusted" if d.label.trusted else "untrusted"
                print(f"A{rid}\t{eg.kind}\t{d.data}\tfrom {d.source} ({trust})\t{reason}"
                      f"\tcarries: {carries(eg)}")
            return 0
        if cmd in ("approve", "deny"):
            if len(args) != 2 or parse_id(args[1], "A") is None:
                print("usage: owner approve|deny A<id>", file=sys.stderr)
                return 2
            if store.db.execute("SELECT 1 FROM approvals WHERE id=?", (parse_id(args[1], "A"),)).fetchone() is None:
                print(f"unknown approval {args[1]}", file=sys.stderr)
                return 2
            store.db.execute("INSERT INTO owner_queue (at, action, ref) VALUES (?,?,?)",
                             (time.time(), cmd, args[1]))
            print(f"{cmd} queued: {args[1]}")
            return 0
        if cmd == "grant":
            if len(args) not in (3, 4):
                print("usage: owner grant KIND DEST [TTL_SECONDS]", file=sys.stderr)
                return 2
            ttl = float(args[3]) if len(args) == 4 else 3600.0
            g = GrantBook(store).mint([args[1]], [args[2]], ttl, time.time())
            print(f"{g.id}\t{args[1]}\t{args[2]}\tttl={ttl:.0f}s")
            return 0
        if cmd == "audit":
            n = int(args[1]) if len(args) > 1 else 20
            rows = store.db.execute(
                "SELECT seq, at, event, detail FROM audit ORDER BY seq DESC LIMIT ?", (n,)).fetchall()
            for seq, at, event, detail in reversed(rows):
                print(f"{seq}\t{time.strftime('%H:%M:%S', time.localtime(at))}\t{event}\t{detail}")
            return 0
        print(f"unknown owner command {cmd!r}", file=sys.stderr)
        return 2
    finally:
        store.db._conn.close()


def main(argv: list[str]) -> int:
    state, config, rest = None, None, []
    i = 0
    while i < len(argv):
        if argv[i] == "--state" and i + 1 < len(argv):
            state, i = argv[i + 1], i + 2
        elif argv[i] == "--config" and i + 1 < len(argv):
            config, i = argv[i + 1], i + 2
        else:
            rest.append(argv[i])
            i += 1
    if not state:
        print(__doc__, file=sys.stderr)
        return 2
    if rest and rest[0] == "owner":
        return owner_main(state, rest[1:])
    if not config:
        print("--config FILE is required to run the gateway", file=sys.stderr)
        return 2
    return serve(Gateway(state, config))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""MCP policy door: an stdio MCP server a CLI spawns instead of calling its tools directly.

The CLI's tool calls pass the RubberBandBox door. Private tool outputs stay in the store: the
model receives a labeled token (V<n>) it can pass by reference. Egress carrying private-derived
values needs an owner grant or a per-call approval, and every crossing is in the audit log.

  python -m rubberbandbox.gateway --state DIR --config FILE          (run: MCP over stdio)
  python -m rubberbandbox.gateway --state DIR owner pending|approve ID|deny ID|grant KIND DEST [TTL]|manifest KIND EFFECT [ARG=ROLE ...]|audit [N]|cases [N]|digest [N]|notices [N]
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import smtplib
import sys
import threading
import time
from dataclasses import replace
from email.message import EmailMessage
from typing import Mapping

from . import mcp
from .box import Box
from .core import (
    EFFECTS,
    ROLES,
    ClerkBudget,
    EXTERNAL_PRIVATE,
    EnumField,
    LaneConfig,
    ManifestPack,
    ManifestRegistry,
    Mount,
    Proposal,
    Rules,
    Sandbox,
    Schema,
    ToolDescriptor,
    ToolManifest,
    compile_kind,
    conservative,
)
from .packs.messaging import (
    CLERK_GUIDE as MSG_GUIDE,
    DEFAULT_PUBLISHED as MSG_PUBLISHED,
    KINDS as MSG_KINDS,
    SCHEMA as MSG_SCHEMA,
    KeywordClerk,
    MessagingPack,
)
from .core.approvals import DigestConfig
from .core.casefile import IntField, RefList, TypedRefs
from .runtime import JsonlSource, Malformed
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


class SmtpAdapter:
    """A real send provider: one SMTP submission per crossing. Config names env vars, never secrets."""

    def __init__(self, cfg: Mapping[str, object]) -> None:
        self.host = str(cfg["host"])
        self.port = int(cfg.get("port", 25))
        self.sender = str(cfg["from"])
        self.starttls = bool(cfg.get("starttls", False))
        self.subject = str(cfg.get("subject", "RubberBandBox message"))
        try:
            self.username = os.environ[str(cfg["username_env"])] if cfg.get("username_env") else None
            self.password = os.environ[str(cfg["password_env"])] if cfg.get("password_env") else None
        except KeyError as exc:
            raise ValueError(f"smtp credential env var not set: {exc}") from exc

    def execute(self, kind: str, destination: str, payload, control=None, args=None) -> str:
        if destination.startswith("email:"):
            destination = destination[len("email:"):]
        elif destination.startswith("sms:"):
            raise ValueError("smtp adapter cannot deliver sms")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, destination, self.subject
        if kind.endswith(".reply"):
            msg["Auto-Submitted"] = "auto-replied"
        msg.set_content("\n".join(payload))
        with smtplib.SMTP(self.host, self.port, timeout=30) as smtp:
            if self.starttls:
                smtp.starttls()
            if self.username is not None and self.password is not None:
                smtp.login(self.username, self.password)
            smtp.send_message(msg, from_addr=self.sender, to_addrs=[destination])
        return "sent"


def outbox_adapter(spec):
    if isinstance(spec, str):
        return OutboxAdapter(spec)
    if isinstance(spec, Mapping) and spec.get("kind") == "smtp":
        return SmtpAdapter(spec)
    if isinstance(spec, Mapping) and spec.get("kind", "jsonl") == "jsonl":
        return OutboxAdapter(str(spec["path"]))
    raise SystemExit(f"unknown outbox config: {spec!r}")


def inbound_clerk(spec: Mapping[str, object]):
    pack = spec.get("pack", "messaging")
    if pack == "triage":
        from .packs.triage import CLERK_GUIDE as TRIAGE_GUIDE, SCHEMA as TRIAGE_SCHEMA, KeywordTriageClerk
        schema, guide, stub = TRIAGE_SCHEMA, TRIAGE_GUIDE, KeywordTriageClerk
    elif pack == "messaging":
        schema, guide, stub = MSG_SCHEMA, MSG_GUIDE, KeywordClerk
    else:
        raise SystemExit(f"unknown inbound pack {pack!r}: messaging | triage")
    kind, model = spec.get("clerk", "stub"), spec.get("model")
    if kind == "stub":
        return stub()
    if kind == "codex":
        from .clerks.codex import CodexClerk
        return CodexClerk(schema, guide)
    if kind == "claude":
        from .clerks.claude import ClaudeClerk
        return ClaudeClerk(schema, guide) if model is None else ClaudeClerk(schema, guide, model=str(model))
    if kind == "openrouter":
        from .clerks.openrouter import DEFAULT_MODEL, OpenRouterClerk
        return OpenRouterClerk(schema, guide, model=str(model) if model else DEFAULT_MODEL)
    raise SystemExit(f"unknown inbound clerk {kind!r}: stub | codex | claude | openrouter")


def _required(spec: Mapping[str, object], key: str) -> str:
    value = spec.get(key)
    if value is None or value == "":
        raise SystemExit(f"inbound source needs {key}")
    return str(value)


def _secret(spec: Mapping[str, object], name: str) -> str:
    env, path = spec.get(f"{name}_env"), spec.get(f"{name}_file")
    if (env is None) == (path is None):
        raise SystemExit(f"provide exactly one of {name}_env or {name}_file")
    try:
        if env is not None:
            return os.environ[str(env)]
        with open(str(path), encoding="utf-8") as fh:
            return fh.read().rstrip("\r\n")
    except (KeyError, OSError) as exc:
        raise SystemExit(f"cannot resolve secret {name}: {exc}") from exc


class JsonlSourceWithTrust:
    """jsonl has no provider authenticity: `authenticated` is forced false unless the owner opts in."""

    def __init__(self, name: str, path: str, trust_authenticated: bool) -> None:
        self.name, self.inner, self.trust = name, JsonlSource(name, path), trust_authenticated

    def poll(self, cursor):
        events, cursor = self.inner.poll(cursor)
        if self.trust:
            return events, cursor
        return [e if isinstance(e, Malformed) else replace(e, authenticated=False) for e in events], cursor


def inbound_source(spec: Mapping[str, object]):
    kind, name = spec.get("kind", "jsonl"), _required(spec, "name")
    if kind == "jsonl":
        return JsonlSourceWithTrust(name, _required(spec, "path"), bool(spec.get("trust_authenticated", False)))
    if kind == "eml":
        from .mail import EmlSource
        return EmlSource(name, _required(spec, "path"), authserv_id=_required(spec, "authserv_id"),
                         include_body=bool(spec.get("include_body", False)))
    if kind == "thunderbird":
        from .mail import ThunderbirdSource
        return ThunderbirdSource(name, _required(spec, "path"), authserv_id=_required(spec, "authserv_id"),
                                 include_body=bool(spec.get("include_body", False)),
                                 backfill=int(spec.get("backfill", 0)))
    if kind == "imap":
        from .mail import ImapSource
        return ImapSource(name, host=_required(spec, "host"), port=int(spec.get("port", 993)),
                          user=_required(spec, "user"), password=_secret(spec, "password"),
                          mailbox=str(spec.get("mailbox", "INBOX")),
                          authserv_id=_required(spec, "authserv_id"),
                          include_body=bool(spec.get("include_body", False)),
                          backfill=int(spec.get("backfill", 0)))
    raise SystemExit(f"unknown inbound source kind {kind!r}")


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


def _clean(v: object) -> str:
    return str(v).replace("\n", " ").replace("\r", " ").replace("\t", " ")


def render_digest(digest, sb) -> str:
    lines = []
    for e in digest.entries:
        eg = sb.approvals.egress_of(e.id) if str(e.id).startswith("A") else None
        line = "\t".join(_clean(x) for x in (e.id, e.kind, e.destination, e.provenance, e.reason))
        if eg is not None:
            line += f"\tcarries: {carries(eg)}"
        lines.append(line)
    lines.extend("\t".join(map(_clean, ("collapsed", cluster, count)))
                 for cluster, count in sorted(digest.collapsed.items()))
    lines.extend("\t".join(map(_clean, ("notice", topic, count)))
                 for topic, count in sorted(digest.notices.items()))
    return "\n".join(lines)


class Gateway:
    def __init__(self, state: str, config_path: str) -> None:
        with open(config_path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        os.makedirs(state, exist_ok=True)
        self.state, self.db_path = state, os.path.join(state, "gateway.db")
        self.clients: dict[str, mcp.McpClient] = {}
        self.server_packs: dict[str, ManifestPack] = {}
        self.server_adapters: dict[str, mcp.McpAdapter] = {}
        self.config_manifests: dict[str, ToolManifest] = {}
        self.tombstones: dict[str, ToolDescriptor] = {}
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
            self.server_packs[name] = mount.pack  # type: ignore[attr-defined]
            server_adapter = next((a for a in ad.values() if isinstance(a, mcp.McpAdapter)), None)
            if server_adapter is not None:
                self.server_adapters[name] = server_adapter
            for d in tools:
                descriptors[d.kind] = d
            endpoints[name] = client.cfg.endpoint
            boxes[name] = client
            for m in sc.get("manifests", []):
                kind = f"{name}/{m['name']}"
                effect = m.get("effect", "send")
                if effect == "read-public" and m.get("public_output") is not True:
                    effect = "read-private"  # an un-audited public reader is treated as a private read
                declared = ToolManifest(kind, effect, dict(m.get("args", {})))
                manifests.append((kind, declared))
                self.config_manifests[kind] = declared
        send_adapter = None
        if cfg.get("outbox"):
            pack = ManifestPack("outbox", OUTBOX_SCHEMA, [OUTBOX_MANIFEST], [], Rules())
            mounts.append(Mount(pack, None))
            send_adapter = outbox_adapter(cfg["outbox"])
            adapters["outbox/send"] = send_adapter
            descriptors["outbox/send"] = OUTBOX_DESC
            endpoints["outbox"] = "local:outbox"
            manifests.append(("outbox/send", OUTBOX_MANIFEST))
        self.inbound_sources: list = []
        self.inbound_pack: str | None = None
        self.inbound_schema: Schema | None = None
        clerk_budget = None
        inbound = cfg.get("inbound")
        published_defaults: Mapping[str, str] = {}
        if inbound:
            if not isinstance(inbound, Mapping):
                raise SystemExit("inbound config must be an object")
            pack_kind = inbound.get("pack", "messaging")
            if pack_kind == "triage":
                from .packs.triage import SCHEMA as TRIAGE_SCHEMA, TriagePack
                inbound_pack, kinds, published_defaults = TriagePack(), (), {}
                self.inbound_schema = TRIAGE_SCHEMA
            elif pack_kind == "messaging":
                inbound_pack, kinds, published_defaults = MessagingPack(), MSG_KINDS, MSG_PUBLISHED
                self.inbound_schema = MSG_SCHEMA
            else:
                raise SystemExit(f"unknown inbound pack {pack_kind!r}: messaging | triage")
            self.inbound_pack = pack_kind
            mounts.append(Mount(inbound_pack, inbound_clerk(inbound)))
            if inbound.get("outbox"):
                send_adapter = outbox_adapter(inbound["outbox"])
            if kinds:
                if send_adapter is None:
                    raise SystemExit("inbound needs an outbox for scripted replies")
                for kind in kinds:
                    adapters[kind] = send_adapter
            budget = inbound.get("budget", {})
            clerk_budget = ClerkBudget(int(budget.get("per_sender", 5)),
                                       float(budget.get("sender_window", 3600)),
                                       int(budget.get("per_day", 100)))
            self.inbound_sources = [inbound_source(s) for s in inbound.get("sources", [])]
            if not self.inbound_sources:
                raise SystemExit("inbound needs at least one source")
        if not mounts:
            raise SystemExit("gateway config declares no servers, no outbox and no inbound")
        lane_cfg = cfg.get("lane", {})
        jitter = lane_cfg.get("jitter", [120.0, 300.0])
        lane = LaneConfig(window_seconds=float(lane_cfg.get("window_seconds", 86400.0)),
                          per_destination=int(lane_cfg.get("per_destination", 1)),
                          service_budget=float(lane_cfg.get("service_budget", 5.0)),
                          jitter=(float(jitter[0]), float(jitter[1])),
                          slot_grace=float(lane_cfg.get("slot_grace", 600.0)))
        digest_cfg = cfg.get("digest", {})
        digest_config = DigestConfig(interval=float(digest_cfg.get("interval", 3600.0)),
                                     per_cluster=int(digest_cfg.get("per_cluster", 3)))
        self.sb = Sandbox(mounts, adapters, hands=None, clock=time.time, rng=random.Random(0),
                          db=self.db_path, clerk_budget=clerk_budget, lane=lane, digest=digest_config)
        for client in self.clients.values():
            client.wire(self.sb)
        if published_defaults:
            for name, data in published_defaults.items():
                if name not in self.sb.published:
                    self.sb.owner_publish(name, data)
        if self.inbound_sources:  # a crash mid-receive leaves processing rows: quarantine, never drop silently
            names = {s.name for s in self.inbound_sources}
            with self.sb.store.tx() as db:
                rows = db.execute("SELECT source, delivery_id, at FROM inbound_seen WHERE status='processing'").fetchall()
                for source, delivery_id, at in rows:
                    if source not in names:
                        continue
                    db.execute("UPDATE inbound_seen SET status='quarantined' WHERE source=? AND delivery_id=?",
                               (source, delivery_id))
                    raw = db.execute(
                        "SELECT json_extract(detail, '$.raw') FROM audit WHERE event='inbound' AND at>=? "
                        "AND json_extract(detail, '$.delivery')=? ORDER BY seq LIMIT 1", (at, delivery_id)).fetchone()
                    self.sb.audit(self.sb.clock(), "inbound.interrupted", source=source, delivery_id=delivery_id)
                    self.sb.approvals.notice("quarantined", f"runtime/{source}", raw[0] if raw else None,
                                             self.sb.clock())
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
        self._rebuild_by_wire()

    def _rebuild_by_wire(self) -> None:
        """The wire catalog is the owner-approved tools that are live right now: undeclared
        new tools (mounted conservatively, never approved) and tombstoned tools stay unlisted."""
        catalog = self.registry.catalog()
        self.by_wire = {wire_name(kind): kind for kind in catalog
                        if kind in self.descriptors and kind not in self.tombstones}

    def sync_tools(self) -> None:
        """Reconcile a server whose tools changed: existing tools are re-observed (loosening
        reverts), new tools are mounted conservatively and approved at once only when the
        owner pre-declared a manifest for them in config, and dropped tools are tombstoned."""
        for client in list(self.clients.values()):
            if not client.tools_changed:
                continue
            server = client.cfg.name
            try:
                tools = client.list_tools()
            except Exception as exc:
                self.sb.store.audit(self.sb.clock(), "server.error", server=server, error=repr(exc))
                continue
            adapter = self.server_adapters.get(server)
            pack = self.server_packs.get(server)
            live = {d.kind for d in tools}
            for d in tools:
                self.tombstones.pop(d.kind, None)
                if d.kind in self.descriptors:
                    self.descriptors[d.kind] = d
                    self.registry.observe(d)
                    continue
                # a tool the server gained since mount
                self.descriptors[d.kind] = d
                if adapter is not None:
                    adapter.add_tool(d)
                if d.kind not in self.sb.kinds:
                    if adapter is None:
                        self.sb.store.audit(self.sb.clock(), "tool.new", kind=d.kind,
                                            note="new tool has no adapter and was not mounted")
                        continue
                    self.sb.add_kind(compile_kind(conservative(d.kind, mcp._args(d))), adapter, pack)
                self.registry.observe(d)
                declared = self.config_manifests.get(d.kind)
                if declared is not None:
                    base = self.registry.approved(d.kind)
                    if base is None or base.manifest != declared:
                        self.registry.approve(declared, d)
                    self.registry.observe(d)
                else:
                    now = self.sb.clock()
                    self.sb.store.audit(now, "tool.new", kind=d.kind,
                                        note="new tool mounted conservatively; approve a manifest to list it")
                    self.sb.approvals.notice("tool.new", server, d.kind, now)
            known = {k for k in self.descriptors if k.partition("/")[0] == server}
            for kind in sorted(known - live):
                self.tombstones[kind] = self.descriptors.pop(kind)
                if adapter is not None:
                    try:
                        adapter.remove_tool(kind)
                    except KeyError:
                        pass
                self.sb.invalidate_kind(kind)
                self.sb.store.audit(self.sb.clock(), "tool.removed", kind=kind, server=server)
            self._rebuild_by_wire()

    def poll_inbound(self, state_lock: threading.RLock) -> None:
        """Poll configured jsonl sources; untrusted text goes through the pack's clerk and airlock."""
        sb, store = self.sb, self.sb.store
        for source in self.inbound_sources:
            with state_lock:
                row = store.db.execute("SELECT cursor FROM sources WHERE name=?", (source.name,)).fetchone()
            try:
                events, cursor = source.poll(row[0] if row else None)
            except Exception as exc:
                with state_lock:
                    store.audit(sb.clock(), "source.error", source=source.name, error=repr(exc))
                continue
            for event in events:
                with state_lock:
                    if isinstance(event, Malformed):
                        with store.tx():
                            raw = store.put(event.text, EXTERNAL_PRIVATE, f"{source.name}:malformed", sb.clock())
                            store.audit(sb.clock(), "source.malformed", source=source.name, line=event.line,
                                        error=event.error, raw=raw.id)
                            sb.approvals.notice("quarantined", f"runtime/{source.name}", raw.id, sb.clock())
                        continue
                    if self.inbound_pack == "messaging" and event.channel == "mail":
                        event = replace(event, channel="email")  # parsed mail has no Reply route without envelope_from
                    if store.db.execute("SELECT 1 FROM inbound_seen WHERE source=? AND delivery_id=?",
                                        (source.name, event.delivery_id)).fetchone() is not None:
                        continue
                    store.db.execute(
                        "INSERT OR REPLACE INTO inbound_seen (source, delivery_id, status, at) VALUES (?,?,'processing',?)",
                        (source.name, event.delivery_id, sb.clock()))
                    prepared = sb.receive_prepare(event)
                if isinstance(prepared, list):
                    with state_lock:
                        store.db.execute("UPDATE inbound_seen SET status='done' WHERE source=? AND delivery_id=?",
                                         (source.name, event.delivery_id))
                    continue
                try:
                    extracted = prepared.mount.clerk.extract(event.text)  # type: ignore[union-attr]
                except Exception as exc:
                    extracted, clerk_error = None, exc
                else:
                    clerk_error = None
                with state_lock:
                    status = "done"
                    try:
                        sb.receive_finish(prepared, extracted, clerk_error)
                    except Exception as exc:
                        with store.tx():
                            store.audit(sb.clock(), "inbound.failed", source=source.name,
                                        delivery_id=event.delivery_id, error=repr(exc))
                            raw = store.put(event.text, EXTERNAL_PRIVATE, f"{event.channel}:failed", sb.clock())
                            sb.approvals.notice("quarantined", f"runtime/{source.name}", raw.id, sb.clock())
                            status = "quarantined"
                    store.db.execute("UPDATE inbound_seen SET status=? WHERE source=? AND delivery_id=?",
                                     (status, source.name, event.delivery_id))
            with state_lock:
                store.db.execute(
                    "INSERT INTO sources (name, cursor) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET cursor=excluded.cursor",
                    (source.name, cursor))

    # ---- values the model may name, and labels for what it types ----

    def visible_ids(self) -> set[str]:
        db = self.sb.store.db
        out = {r[0] for r in db.execute(
            "SELECT json_extract(detail, '$.output') FROM audit WHERE event='door.sent' "
            "AND json_extract(detail, '$.output') IS NOT NULL").fetchall() if r[0]}
        out |= {r[0] for r in db.execute("SELECT vid FROM workspace").fetchall()}
        out |= {r[0] for r in db.execute("SELECT vid FROM published").fetchall()}
        out |= {f"V{r[0]}" for r in db.execute("SELECT rowid FROM vals WHERE source LIKE '%:span'").fetchall()}
        return out

    def case_info(self, limit: object = 10) -> dict:
        if self.inbound_schema is None:
            return {"status": "error", "reason": "no inbound pack configured"}
        try:
            n = int(limit) if limit is not None else 10
        except (TypeError, ValueError):
            n = 10
        n = max(1, min(n, 50))
        rows = self.sb.store.db.execute(
            "SELECT raw, channel, at, status, extracted FROM classifications ORDER BY at DESC, raw DESC LIMIT ?",
            (n,)).fetchall()
        cases = []
        for raw, channel, at, status, extracted in reversed(rows):
            fields = None
            if status == "ok" and extracted:
                try:
                    data = json.loads(extracted)
                except ValueError:
                    data = None
                origin = self.sb.store.get(raw)
                if isinstance(data, dict) and origin is not None:
                    fields = self._case_fields(data, channel, origin)
            cases.append({"ref": raw, "channel": channel, "at": at, "state": status, "fields": fields})
        return {"status": "ok", "cases": cases}

    def _case_fields(self, data: Mapping[str, object], channel: str, origin) -> dict[str, object]:
        out: dict[str, object] = {}
        for name, spec in self.inbound_schema.fields.items():
            val = data.get(name)
            if isinstance(spec, EnumField):
                out[name] = val if isinstance(val, str) and val in spec.choices else None
            elif isinstance(spec, IntField):
                out[name] = val if type(val) is int and spec.lo <= val <= spec.hi else None
            elif isinstance(spec, (RefList, TypedRefs)):
                refs = []
                if isinstance(val, list):
                    for span in val[: spec.max_items]:
                        if not isinstance(span, str) or not 0 < len(span) <= spec.max_len:
                            continue
                        row = self.sb.store.db.execute(
                            "SELECT rowid FROM vals WHERE data=? AND source=? AND integrity=? "
                            "AND confidentiality=? ORDER BY rowid DESC LIMIT 1",
                            (span, f"{channel}:span", origin.label.integrity.value,
                             origin.label.confidentiality.value)).fetchone()
                        if row is not None:
                            refs.append(f"V{row[0]}")
                out[name] = refs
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
        # Reuse a previous literal with the same data and label so repeated calls collapse approvals.
        row = self.sb.store.db.execute(
            "SELECT rowid FROM vals WHERE data=? AND integrity=? AND confidentiality=? AND source='gateway:hands' "
            "ORDER BY rowid DESC LIMIT 1",
            (data, ctx.integrity.value, ctx.confidentiality.value)).fetchone()
        if row is not None:
            v = self.sb.store.get(f"V{row[0]}")
            if v is not None:
                return v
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
        return {"status": outcome.status, "kind": kind, "reason": outcome.reason}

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
                                   "state": row[1], "consumed": bool(row[2])}
        if eg is None:
            info["destination"] = "?"
        elif eg.destination.label.public or eg.destination.source == "gateway:hands":
            info["destination"] = eg.destination.data
        else:
            info.update(destination_ref=eg.destination.id, destination_label=describe(eg.destination))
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
        if self.inbound_schema is not None:
            out.append({
                "name": "rbb_cases",
                "description": "Read recent inbound case files as typed fields only (enum values, ints, and "
                               "reference tokens V<n>). A reference token can be passed as an argument to use "
                               "its value without seeing it.",
                "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
            })
        return out


def drain_owner(sb: Sandbox, gw: Gateway | None = None) -> None:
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
            elif action == "manifest":
                if gw is None:
                    raise ValueError("manifest action needs the gateway")
                spec = json.loads(ref)
                manifest = ToolManifest(str(spec["kind"]), str(spec["effect"]),
                                        {str(a): str(r) for a, r in dict(spec.get("args", {})).items()})
                desc = gw.descriptors.get(manifest.name)
                if desc is None:
                    raise ValueError(f"no live descriptor for {manifest.name!r}")
                gw.registry.approve(manifest, desc)
                gw._rebuild_by_wire()
                status, result = "done", f"approved {manifest.name}"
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
                         "capabilities": {"tools": {"listChanged": True}},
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
        elif name == "rbb_cases":
            payload = gw.case_info(arguments.get("limit", 10))
        elif isinstance(name, str) and name in gw.by_wire:
            payload = gw.call_tool(gw.by_wire[name], arguments)
        else:
            payload = {"status": "error", "reason": f"unknown tool {name!r}"}
        return _ok(rid, {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                         "isError": payload.get("status") in ("error", "rejected")})
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def serve(gw: Gateway) -> int:
    state_lock = threading.RLock()

    def work(fn):
        with state_lock:
            before = {t["name"] for t in gw.tools_list()}
            try:
                drain_owner(gw.sb, gw)
                gw.sync_tools()
                gw.sb.tick()
                digest = gw.sb.digest()
                if digest is not None:
                    gw.sb.store.db.execute("INSERT INTO digests (at, body) VALUES (?,?)",
                                           (gw.sb.clock(), render_digest(digest, gw.sb)))
            except Exception as exc:
                print(f"gateway: owner tick failed: {exc!r}", file=sys.stderr)
            result = fn()
            # still under the serve lock: a visible-catalog change is pushed, never raced
            if {t["name"] for t in gw.tools_list()} != before:
                sys.stdout.write(json.dumps(
                    {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}) + "\n")
                sys.stdout.flush()
            return result

    stop = threading.Event()

    def inbound_worker():
        while not stop.wait(0.25):
            try:
                gw.poll_inbound(state_lock)
            except Exception as exc:
                with state_lock:
                    gw.sb.store.audit(gw.sb.clock(), "inbound.worker_error", error=repr(exc))

    def ticker():
        while not stop.wait(0.25):
            work(lambda: None)

    threading.Thread(target=ticker, daemon=True).start()
    worker = threading.Thread(target=inbound_worker, daemon=True)
    worker.start()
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
                with state_lock:  # serialize with list_changed notifications from the ticker
                    sys.stdout.write(json.dumps(response) + "\n")
                    sys.stdout.flush()
    finally:
        stop.set()
        worker.join()
        for c in gw.clients.values():
            c.close()
    return 0


def owner_main(state: str, args: list[str]) -> int:
    db = os.path.join(state, "gateway.db")
    if not os.path.isfile(db):
        print(f"no gateway state at {db} (start the gateway first)", file=sys.stderr)
        return 2
    if not args:
        print("owner commands: pending | approve ID | deny ID | grant KIND DEST [TTL] | "
              "manifest KIND EFFECT [ARG=ROLE ...] | audit [N] | cases [N] | "
              "digest [N] | notices [N]", file=sys.stderr)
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
        if cmd == "manifest":
            if len(args) < 3:
                print("usage: owner manifest KIND EFFECT [ARG=ROLE ...]", file=sys.stderr)
                return 2
            kind, effect, roles = args[1], args[2], {}
            for pair in args[3:]:
                name, sep, role = pair.partition("=")
                if not sep or not name or role not in ROLES:
                    print("usage: owner manifest KIND EFFECT [ARG=ROLE ...] "
                          f"(roles: {'|'.join(ROLES)})", file=sys.stderr)
                    return 2
                roles[name] = role
            if effect not in EFFECTS:
                print(f"unknown effect {effect!r} (effects: {'|'.join(EFFECTS)})", file=sys.stderr)
                return 2
            ref = json.dumps({"kind": kind, "effect": effect, "args": roles}, sort_keys=True)
            store.db.execute("INSERT INTO owner_queue (at, action, ref) VALUES (?,?,?)",
                             (time.time(), "manifest", ref))
            print(f"manifest queued: {kind}")
            return 0
        if cmd == "audit":
            n = int(args[1]) if len(args) > 1 else 20
            rows = store.db.execute(
                "SELECT seq, at, event, detail FROM audit ORDER BY seq DESC LIMIT ?", (n,)).fetchall()
            for seq, at, event, detail in reversed(rows):
                print(f"{seq}\t{time.strftime('%H:%M:%S', time.localtime(at))}\t{event}\t{detail}")
            return 0
        if cmd == "cases":
            n = int(args[1]) if len(args) > 1 else 20
            rows = store.db.execute(
                "SELECT raw, channel, at, status, extracted FROM classifications ORDER BY at DESC LIMIT ?",
                (n,)).fetchall()
            if not rows:
                print("no classifications")
            for raw, channel, at, status, extracted in reversed(rows):
                print(f"{raw}\t{time.strftime('%H:%M:%S', time.localtime(at))}\t{channel}\t{status}\t{extracted or '-'}")
            return 0
        if cmd == "digest":
            n = int(args[1]) if len(args) > 1 else 5
            rows = store.db.execute("SELECT at, body FROM digests ORDER BY id DESC LIMIT ?", (n,)).fetchall()
            if not rows:
                print("no digests")
            for at, body in reversed(rows):
                print(f"--- {time.strftime('%H:%M:%S', time.localtime(at))}\n{body}")
            return 0
        if cmd == "notices":
            n = int(args[1]) if len(args) > 1 else 50
            rows = store.db.execute(
                "SELECT created_at, cluster, topic, ref FROM notices ORDER BY id DESC LIMIT ?", (n,)).fetchall()
            if not rows:
                print("no notices")
            for at, cluster, topic, ref in reversed(rows):
                print(f"{time.strftime('%H:%M:%S', time.localtime(at))}\t{cluster}\t{topic}\t{ref or '-'}")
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

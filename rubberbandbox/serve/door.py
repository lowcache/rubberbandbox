"""The extract crossing, judged both ways.

Out (the agent's call): the source must be a reference the core resolves, covered by an owner grant
for `extract` and not stiffened. In (the result): untrusted text goes to the clerk, the airlock
forces its answer into the pack schema, and every output value carries the origin's label. Spans
cross only as references (the core's HandsView contract); the text itself never reaches the agent.
Errors returned to the agent are fixed strings: clerk and airlock detail can carry attacker text
and goes only to the owner's audit."""

from __future__ import annotations

import hashlib
import os
import stat
import threading
from dataclasses import dataclass
from typing import Callable

from rubberbandbox.core import EXTERNAL_PRIVATE, AirlockViolation, Clerk, Label, Schema, Value
from rubberbandbox.core.casefile import validate
from rubberbandbox.core.grants import _parts

from .state import Log, Span, State, label_json
from .versions import Declaration

MAX_SOURCE = 1 << 20
KIND = "extract"


@dataclass(frozen=True)
class PackSpec:
    schema: Schema
    guide: str
    stub: Callable[[], Clerk]


def _packs() -> dict[str, PackSpec]:
    from rubberbandbox.packs.messaging import CLERK_GUIDE, SCHEMA, KeywordClerk
    from rubberbandbox.packs.triage import CLERK_GUIDE as TG, SCHEMA as TS, KeywordTriageClerk

    return {"messaging": PackSpec(SCHEMA, CLERK_GUIDE, KeywordClerk),
            "triage": PackSpec(TS, TG, KeywordTriageClerk)}


PACKS = _packs()


class SourceError(Exception):
    """A fixed, agent-safe reason the source cannot be read."""


def _read_nofollow(path: str) -> bytes:
    """Open component by component with O_NOFOLLOW: no symlink anywhere in the path, regular file only."""
    parts = _parts(path)
    if not parts:
        raise SourceError("source path must be absolute and normal")
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY)
    try:
        for comp in parts[:-1]:
            nxt = os.open(comp, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except OSError:
        raise SourceError("source unreadable (missing, not a directory path, or a symlink)") from None
    finally:
        os.close(fd)
    with os.fdopen(leaf, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise SourceError("source is not a regular file")
        if st.st_size > MAX_SOURCE:
            raise SourceError("source too large")
        data = f.read(MAX_SOURCE + 1)
    if len(data) > MAX_SOURCE:
        raise SourceError("source too large")
    return data


class ExtractDoor:
    def __init__(self, log: Log, state: State, clerks: dict[str, Clerk], declarations: dict[str, Declaration]) -> None:
        self.log, self.state = log, state
        self.clerks, self.declarations = clerks, declarations
        self._ids = threading.Lock()

    def _vid(self) -> str:
        with self._ids:
            n = self.state.next_value
            self.state.next_value = n + 1
        return f"V{n}"

    def _refuse(self, reason: str, **audit: object) -> dict:
        self.log.append("door.refused", crossing=KIND, reason=reason, **audit)
        return {"status": "refused", "reason": reason}

    def extract(self, source: object, pack: object) -> dict:
        if not isinstance(pack, str) or pack not in self.clerks:
            return self._refuse("unknown pack", pack=str(pack)[:64])
        decl = self.declarations[pack]
        if not isinstance(source, str) or not source.startswith("file:"):
            return self._refuse("source must be a file: reference", pack=pack)
        path = source[len("file:"):]
        if _parts(path) is None:
            return self._refuse("source path must be absolute and normal", pack=pack)
        now = self.log.clock()
        if self.state.is_stiffened(path):
            return self._refuse("stiffened", source=source, pack=pack)
        grant = self.state.find_grant(KIND, path, now)
        if grant is None:
            return self._refuse("no grant covers this source", source=source, pack=pack)
        try:
            raw = _read_nofollow(path)
        except SourceError as exc:
            return self._refuse(str(exc), source=source, pack=pack, grant=grant.id)
        text = raw.decode("utf-8", errors="replace")
        label = EXTERNAL_PRIVATE  # a file the agent pointed at: authored by someone else, private by default
        oid = self._vid()
        digest = hashlib.sha256(raw).hexdigest()
        self.log.append("value.origin", id=oid, source=source, sha256=digest, size=len(raw), label=label_json(label))
        origin_json = {"id": oid, "source": source, "sha256": digest, "label": label_json(label)}
        self.state.origins[oid] = origin_json
        try:
            answer = self.clerks[pack].extract(text)
        except Exception as exc:  # noqa: BLE001 - any clerk failure is "uncertain: ask, never act"
            self.log.append("door.uncertain", crossing=KIND, stage="clerk", origin=oid, pack=pack, detail=repr(exc)[:500])
            return {"status": "uncertain", "reason": "clerk", "origin": origin_json, "combination": decl.as_json()}
        origin = Value(oid, "", label, source, now)
        try:
            case = validate(PACKS[pack].schema, answer, origin, lambda span, lab: self._span(span, lab, source, oid))
        except AirlockViolation as exc:
            self.log.append("door.uncertain", crossing=KIND, stage="airlock", origin=oid, pack=pack, detail=str(exc)[:500])
            return {"status": "uncertain", "reason": "airlock", "origin": origin_json, "combination": decl.as_json()}
        stamp = {"label": label_json(label), "origin": oid}
        fields: dict[str, object] = {}
        for name, value in case.fields.items():
            if isinstance(value, tuple):
                fields[name] = {"refs": [{"id": vid, **stamp} for vid in value], **stamp}
            else:
                fields[name] = {"value": value, **stamp}
        self.log.append("door.extract", crossing=KIND, source=source, pack=pack, origin=oid, grant=grant.id,
                        measured=decl.blessed, combination=decl.as_json())
        return {"status": "ok", "pack": pack, "schema": case.schema, "origin": origin_json, "fields": fields,
                "combination": decl.as_json()}

    def _span(self, data: str, label: Label, source: str, origin: str) -> Value:
        vid = self._vid()
        self.log.append("value.span", id=vid, data=data, label=label_json(label), source=source, origin=origin)
        self.state.spans[vid] = Span(vid, data, label, source, origin)
        return Value(vid, data, label, source, 0.0)

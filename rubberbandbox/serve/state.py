"""Core state: an encrypted, append-only, hash-chained event log, folded into memory.

The database is the durable backing store, read at startup; every judgment is made from the
in-memory fold. Appends get their sequence number and chain hash in memory, then a single writer
thread persists them with group commits, so a crossing never waits on disk. Admin changes call
flush() before acknowledging. Opened only by the core process (sole opener, see core.py)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import queue
import stat
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable

from rubberbandbox.core import Grant, Label
from rubberbandbox.core.grants import _parts, covers
from rubberbandbox.core.labels import Confidentiality, Integrity

GENESIS = "0" * 64
SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY, at REAL NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL,
  prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS events_append_only_u BEFORE UPDATE ON events
  BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_append_only_d BEFORE DELETE ON events
  BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
"""


class StateError(RuntimeError):
    """The state cannot be trusted or persisted: the core fails closed."""


def chain_hash(prev: str, seq: int, at: float, kind: str, body: str) -> str:
    return hashlib.sha256(f"{prev}\n{seq}\n{at!r}\n{kind}\n{body}".encode()).hexdigest()


@dataclass(frozen=True)
class Event:
    seq: int
    at: float
    kind: str
    body: str  # canonical JSON
    prev: str
    hash: str

    @property
    def data(self) -> dict:
        return json.loads(self.body)


def verify_chain(events: Iterable[Event]) -> tuple[int, str]:
    """Return the head (seq, hash) or raise StateError at the first broken link."""
    seq, head = 0, GENESIS
    for e in events:
        if e.seq != seq + 1 or e.prev != head or e.hash != chain_hash(e.prev, e.seq, e.at, e.kind, e.body):
            raise StateError(f"audit chain broken at seq {e.seq}")
        seq, head = e.seq, e.hash
    return seq, head


# ---- key handling: the key never lives beside the database ----

def init_key(path: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(os.urandom(32).hex() + "\n")


def load_key(source: str, state_dir: str) -> bytes:
    """`file:<path>`: 0600/0400, owned by us, outside state_dir (the declared fallback).
    `credential:<name>`: read from $CREDENTIALS_DIRECTORY, where systemd placed it after unsealing a
    LoadCredentialEncrypted= credential (TPM2-sealed where the host has one) for the core's unit."""
    kind, _, ref = source.partition(":")
    if kind == "credential":
        cdir = os.environ.get("CREDENTIALS_DIRECTORY")
        if not cdir or not ref or "/" in ref:
            raise StateError("credential key source needs a name and systemd's CREDENTIALS_DIRECTORY")
        path = os.path.join(cdir, ref)
    elif kind == "file" and ref.startswith("/"):
        path = ref
    else:
        raise StateError("key source must be file:/abs/path or credential:<name>")
    real, sdir = os.path.realpath(path), os.path.realpath(state_dir)
    if real == sdir or real.startswith(sdir + os.sep):
        raise StateError("the key must not live inside the state directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise StateError("key file must be owned by the core user and mode 0600 or 0400")
        text = f.read().strip()
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise StateError("key is not hex") from None
    if len(key) != 32:
        raise StateError("key must be 32 bytes")
    return key


def secure_dir(path: str) -> None:
    """Create or check a 0700 directory owned by us; anything looser is refused, not repaired."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise StateError(f"{path} must be a 0700 directory owned by the core user")


# ---- the log ----

class Log:
    def __init__(self, path: str, key: bytes, *, batch: int = 512, clock: Callable[[], float] = time.time,
                 connect: Callable | None = None) -> None:
        if connect is None:
            import sqlcipher3

            connect = sqlcipher3.connect
        secure_dir(os.path.dirname(path) or ".")
        if not os.path.exists(path):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        self.path, self.clock, self.batch = path, clock, batch
        self._connect, self._key = connect, key
        self._conn = self._open()
        self._conn.executescript(_SCHEMA)
        row = self._conn.execute("SELECT v FROM meta WHERE k='schema'").fetchone()
        if row is None:
            self._conn.execute("INSERT INTO meta (k, v) VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
        elif row[0] != str(SCHEMA_VERSION):
            raise StateError(f"unknown state schema {row[0]}")
        self.loaded = self._read_all(self._conn)
        self.seq, self.head = verify_chain(self.loaded)
        self.committed = self.seq
        self._lock = threading.Lock()
        self._done = threading.Condition()
        self._queue: queue.Queue[Event | None] = queue.Queue()
        self.failed: BaseException | None = None
        self.paused = threading.Event()  # tests: hold the writer to prove crossings don't wait on disk
        self._writer = threading.Thread(target=self._drain, name="rbb-state-writer", daemon=True)
        self._writer.start()

    def _open(self, readonly: bool = False):
        conn = self._connect(self.path, check_same_thread=False, isolation_level=None)
        conn.execute(f"PRAGMA key = \"x'{self._key.hex()}'\"")
        try:
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except Exception as exc:
            conn.close()
            raise StateError("cannot open state: wrong key or not a state database") from exc
        if not readonly:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
        else:
            conn.execute("PRAGMA query_only=ON")
        return conn

    @staticmethod
    def _read_all(conn) -> list[Event]:
        return [Event(*r) for r in conn.execute("SELECT seq, at, kind, body, prev, hash FROM events ORDER BY seq")]

    def append(self, kind: str, at: float | None = None, **body: object) -> Event:
        """Chain the event in memory and queue it; returns without touching disk."""
        if self.failed is not None:
            raise StateError("state writer failed; refusing to judge without a durable record") from self.failed
        text = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
        with self._lock:
            at = self.clock() if at is None else at
            seq = self.seq + 1
            event = Event(seq, at, kind, text, self.head, chain_hash(self.head, seq, at, kind, text))
            self.seq, self.head = seq, event.hash
            self._queue.put(event)
        return event

    def _drain(self) -> None:
        while True:
            item = self._queue.get()
            items = [item]
            while len(items) < self.batch:
                try:
                    items.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            stop = None in items
            events = [e for e in items if e is not None]
            while self.paused.is_set():
                time.sleep(0.005)
            if events and self.failed is None:
                try:
                    self._conn.execute("BEGIN")
                    self._conn.executemany("INSERT INTO events (seq, at, kind, body, prev, hash) VALUES (?,?,?,?,?,?)",
                                           [(e.seq, e.at, e.kind, e.body, e.prev, e.hash) for e in events])
                    self._conn.execute("COMMIT")
                except BaseException as exc:  # noqa: BLE001 - any write failure poisons the log
                    self.failed = exc
            with self._done:
                if events and self.failed is None:
                    self.committed = events[-1].seq
                self._done.notify_all()
            if stop:
                return

    def flush(self, timeout: float = 10.0) -> None:
        target = self.seq
        with self._done:
            if not self._done.wait_for(lambda: self.committed >= target or self.failed is not None, timeout):
                raise StateError("state flush timed out")
        if self.failed is not None:
            raise StateError("state writer failed") from self.failed

    def read_events(self) -> list[Event]:
        """A fresh read of what is on disk, through a separate read-only connection (WAL)."""
        conn = self._open(readonly=True)
        try:
            return self._read_all(conn)
        finally:
            conn.close()

    def verify(self, anchors: Iterable[tuple[int, str]] = ()) -> tuple[int, str]:
        """Re-verify the on-disk chain, and that every anchored (seq, hash) is still in it."""
        events = self.read_events()
        head = verify_chain(events)
        by_seq = {e.seq: e.hash for e in events}
        for seq, h in anchors:
            if by_seq.get(seq) != h:
                raise StateError(f"anchor mismatch at seq {seq}: history was rewritten")
        return head

    def close(self) -> None:
        if self._writer.is_alive():
            self._queue.put(None)
            self._writer.join(timeout=10)
        self._conn.close()


# ---- the in-memory fold ----

def label_json(label: Label) -> dict:
    return {"integrity": label.integrity.value, "confidentiality": label.confidentiality.value}


def label_from(d: dict) -> Label:
    return Label(Integrity(d["integrity"]), Confidentiality(d["confidentiality"]))


@dataclass(frozen=True)
class Span:
    """A labeled value the core holds; the agent sees only its id and label."""

    id: str
    data: str
    label: Label
    source: str
    origin: str


@dataclass
class State:
    """Policy and labels, rebuilt from the log at startup and kept current by apply()."""

    spans: dict[str, Span] = field(default_factory=dict)
    origins: dict[str, dict] = field(default_factory=dict)
    grants: dict[str, Grant] = field(default_factory=dict)
    ended: set[str] = field(default_factory=set)
    stiffened: set[str] = field(default_factory=set)
    next_value: int = 1
    next_grant: int = 1

    def apply(self, e: Event) -> None:
        d = e.data
        if e.kind == "value.span":
            self.spans[d["id"]] = Span(d["id"], d["data"], label_from(d["label"]), d["source"], d["origin"])
            self.next_value = max(self.next_value, int(d["id"][1:]) + 1)
        elif e.kind == "value.origin":
            self.origins[d["id"]] = d
            self.next_value = max(self.next_value, int(d["id"][1:]) + 1)
        elif e.kind == "grant.mint":
            self.grants[d["id"]] = Grant(d["id"], frozenset(d["kinds"]), frozenset(d["dests"]), d["expires_at"])
            self.next_grant = max(self.next_grant, int(d["id"][1:]) + 1)
        elif e.kind == "grant.end":
            self.ended.add(d["id"])
        elif e.kind == "stiffen":
            self.stiffened.add(d["cluster"])
        elif e.kind == "relax":
            self.stiffened.discard(d["cluster"])
        # every other kind (door.*, core.*) is audit only

    def find_grant(self, kind: str, path: str, now: float) -> Grant | None:
        for gid, g in list(self.grants.items()):  # snapshot: the owner may mint concurrently
            if gid not in self.ended and g.expires_at > now and kind in g.kinds and g.covers(path):
                return g
        return None

    def is_stiffened(self, path: str) -> bool:
        return any(covers(c, path) for c in list(self.stiffened))

    def active_grants(self, now: float) -> list[Grant]:
        return [g for gid, g in list(self.grants.items()) if gid not in self.ended and g.expires_at > now]


def replay(events: Iterable[Event]) -> State:
    state = State()
    for e in events:
        state.apply(e)
    return state


class Policy:
    """Owner-side changes: each is an appended, audited event, flushed before it is acknowledged."""

    def __init__(self, log: Log, state: State) -> None:
        self.log, self.state = log, state
        self._lock = threading.Lock()

    def _record(self, kind: str, **body: object) -> Event:
        e = self.log.append(kind, **body)
        self.state.apply(e)
        self.log.flush()
        return e

    def mint(self, kinds: list[str], dests: list[str], ttl: float) -> Grant:
        if not kinds or not dests or any(not isinstance(x, str) for x in (*kinds, *dests)):
            raise ValueError("grants need owner-typed kinds and destinations")
        if any(_parts(d) is None for d in dests):
            raise ValueError("grant destinations must be absolute, normal paths")
        if not (math.isfinite(ttl) and ttl > 0):  # inf would mint a grant that never expires
            raise ValueError("ttl must be positive and finite")
        with self._lock:
            gid = f"G{self.state.next_grant}"
            self._record("grant.mint", id=gid, kinds=sorted(kinds), dests=sorted(dests),
                         expires_at=self.log.clock() + ttl, ttl=ttl)
        return self.state.grants[gid]

    def end(self, gid: str) -> None:
        if gid not in self.state.grants:
            raise KeyError(gid)
        self._record("grant.end", id=gid)

    def stiffen(self, cluster: str) -> None:
        if _parts(cluster) is None:
            raise ValueError("clusters are absolute, normal paths")
        self._record("stiffen", cluster=cluster)

    def relax(self, cluster: str) -> None:
        self._record("relax", cluster=cluster)

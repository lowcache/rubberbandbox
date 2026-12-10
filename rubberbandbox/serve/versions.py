"""Independent versions for door engine, schema packs and clerk; pairing means measured-together.

The manifest binds each declared version to a fingerprint of the artifact (stamped by the factory
build) and lists only the combinations a harness has actually run. At startup the core computes
live fingerprints: a fingerprint that does not match its declared version, or a combination not in
the measured table, is unblessed. Unblessed refuses unless the owner allows it, and then every
result says so. Policy (grants, stiffening) is state in the database and is never versioned here.

python -m rubberbandbox.serve.versions stamp MANIFEST [--clerk-gguf ID=PATH]...
python -m rubberbandbox.serve.versions show MANIFEST --pack P --clerk ID"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from rubberbandbox.core import EnumField, IntField, RefList, Schema, TypedRefs

ROOT = Path(__file__).resolve().parent.parent
DOOR_FILES = ("core/*.py", "serve/door.py")  # the code that judges crossings


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def door_fingerprint(root: Path = ROOT) -> str:
    h = hashlib.sha256()
    for pattern in DOOR_FILES:
        for p in sorted(root.glob(pattern)):
            h.update(p.relative_to(root).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return "sha256:" + h.hexdigest()


def _field(f: object) -> list:
    if isinstance(f, EnumField):
        return ["enum", sorted(f.choices)]
    if isinstance(f, IntField):
        return ["int", f.lo, f.hi]
    if isinstance(f, TypedRefs):
        return ["typed_refs", f.kind, f.max_items, f.max_len]
    if isinstance(f, RefList):
        return ["refs", f.max_items, f.max_len]
    raise TypeError(f"unknown field {f!r}")


def pack_fingerprint(schema: Schema, guide: str) -> str:
    """Schema plus the clerk guide: either change moves the clerk's measurements."""
    canon = {"name": schema.name, "fields": {k: _field(v) for k, v in sorted(schema.fields.items())}, "guide": guide}
    return _sha(json.dumps(canon, sort_keys=True).encode())


def clerk_fingerprint(identity: str, weights: str | None = None) -> str:
    """External clerks are known only by identity (a remote model can drift unseen: a ceiling).
    The bundled clerk is its weights file."""
    if weights is None:
        return _sha(identity.encode())
    h = hashlib.sha256()
    with open(weights, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


MISMATCH_REASONS = frozenset({
    "door engine does not match its declared version",
    "door engine unstamped",
    "schema pack does not match its declared version",
    "schema pack not in manifest",
    "clerk does not match its declared version",
    "clerk not in manifest",
})
"""Integrity failures: a fingerprint that does not match its declared version. Unlike a merely
unmeasured combination, a mismatch never runs under `allow_unmeasured`; it needs `allow_mismatched`."""


@dataclass(frozen=True)
class Declaration:
    """What the core says about one (door, pack, clerk) combination, in every result."""

    blessed: bool
    reason: str  # "measured" or why not
    door: str
    pack: str
    clerk: str
    clerk_stage: str | None = None  # the manifest's maturity label for this clerk, e.g. "beta"

    @property
    def mismatch(self) -> bool:
        """Whether this declaration is an integrity failure (a fingerprint mismatch)."""
        return self.reason in MISMATCH_REASONS

    def as_json(self) -> dict:
        out = {"measured": self.blessed, "reason": self.reason, "door": self.door, "pack": self.pack,
               "clerk": self.clerk}
        if self.clerk_stage is not None:
            out["clerk_stage"] = self.clerk_stage
        return out


class UnblessedError(RuntimeError):
    """An unblessed combination and the owner did not allow unmeasured runs."""


class StampError(ValueError):
    """What is being shipped differs from what a measured entry recorded under the same version."""


def load(path: str | Path) -> dict:
    m = json.loads(Path(path).read_text())
    if m.get("format") != 1:
        raise ValueError("unknown manifest format")
    return m


def check(manifest: dict, *, door_fp: str, pack: str, pack_fp: str, clerk_id: str, clerk_fp: str,
          server: dict | None = None) -> Declaration:
    door = manifest.get("door", {})
    pentry = manifest.get("packs", {}).get(pack)
    centry = manifest.get("clerks", {}).get(clerk_id)
    dv = door.get("version", "?")
    pv = f"{pack}@{pentry['version']}" if pentry else f"{pack}@?"
    cv = f"{clerk_id}@{centry['version']}" if centry else f"{clerk_id}@?"

    def decl(reason: str) -> Declaration:
        return Declaration(reason == "measured", reason, dv, pv, cv, centry.get("stage") if centry else None)

    if door.get("fingerprint") != door_fp:
        return decl("door engine does not match its declared version" if door.get("fingerprint") else "door engine unstamped")
    if pentry is None or pentry.get("fingerprint") != pack_fp:
        return decl("schema pack does not match its declared version" if pentry else "schema pack not in manifest")
    if centry is None or centry.get("fingerprint") != clerk_fp:
        return decl("clerk does not match its declared version" if centry else "clerk not in manifest")
    want_ref = server.get("ref") if isinstance(server, dict) else None
    triple_seen = False
    for m in manifest.get("measured", []):
        if (m.get("door"), m.get("pack"), m.get("clerk")) == (dv, pv, cv):
            triple_seen = True
            if want_ref is not None and m.get("server") != want_ref:
                continue  # the live pin names its build: only that entry counts
            ref = m.get("server")
            if not ref:
                if centry is not None and centry.get("bundled"):
                    return decl("bundled clerk measured without a server")
                return decl("measured")
            want = manifest.get("servers", {}).get(ref)
            if server is None:
                return decl("bundled clerk server not verified")
            if (want is None or server.get("build") != want.get("build")
                    or server.get("commit") != want.get("commit")):
                return decl("server build does not match the measured build")
            if list(server.get("args") or []) != list(want.get("args") or []):
                return decl("server arguments do not match the measured arguments")
            return decl("measured")
    if want_ref is not None and triple_seen:
        return decl("server build does not match the measured build")
    return decl("combination not measured")


def stamp(manifest: dict, packs: dict[str, tuple[Schema, str]], gguf: dict[str, str] | None = None) -> dict:
    """The factory step: bind declared versions to the fingerprints of what is being shipped."""
    out = json.loads(json.dumps(manifest))
    out["door"]["fingerprint"] = door_fingerprint()
    for name, entry in out.get("packs", {}).items():
        schema, guide = packs[name]
        entry["fingerprint"] = pack_fingerprint(schema, guide)
    for cid, entry in out.get("clerks", {}).items():
        path = (gguf or {}).get(cid)
        if entry.get("bundled") and path is None:
            continue  # weights not supplied to this build: left unstamped, so it cannot be blessed
        entry["fingerprint"] = clerk_fingerprint(cid, path)
    _refuse_changed_under_measured(out)
    return out


def _refuse_changed_under_measured(stamped: dict) -> None:
    """A measurement belongs to the fingerprints it recorded, not to a version string: changed code or
    weights must take a new version, which no measured entry names until a harness runs it."""
    for m in stamped.get("measured", []):
        at = m.get("fingerprints_at_measurement")
        if not at:  # fail closed: without them nothing ties the entry to what was measured
            raise StampError(f"measured entry {m.get('door')} / {m.get('pack')} / {m.get('clerk')} records no "
                             "fingerprints_at_measurement")
        door = stamped.get("door", {})
        live = [(f"door {door.get('version')}", m.get("door") == door.get("version"), door.get("fingerprint"), at.get("door"))]
        name, _, ver = str(m.get("pack")).partition("@")
        pentry = stamped.get("packs", {}).get(name, {})
        live.append((f"pack {m.get('pack')}", pentry.get("version") == ver, pentry.get("fingerprint"), at.get("pack")))
        cid, _, cver = str(m.get("clerk")).rpartition("@")
        centry = stamped.get("clerks", {}).get(cid, {})
        if centry.get("fingerprint") is not None:  # an unstamped bundled clerk cannot be blessed anyway
            live.append((f"clerk {m.get('clerk')}", centry.get("version") == cver, centry.get("fingerprint"), at.get("clerk")))
        for what, same_version, fp, measured_fp in live:
            if same_version and fp != measured_fp:
                raise StampError(f"{what} was measured as {measured_fp} but what ships is {fp}: "
                                 "bump its version (a measurement does not carry over to changed code or weights)")


def main(argv: list[str]) -> int:
    from .door import PACKS

    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    if len(argv) >= 2 and argv[0] == "stamp":
        gguf = dict(a.split("=", 1) for a in argv[2:] if "=" in a)
        packs = {n: (p.schema, p.guide) for n, p in PACKS.items()}
        try:
            stamped = stamp(load(argv[1]), packs, gguf)
        except StampError as exc:
            print(f"stamp refused: {exc}", file=sys.stderr)
            return 1
        Path(argv[1]).write_text(json.dumps(stamped, indent=2) + "\n")
        return 0
    if len(argv) == 6 and argv[0] == "show" and argv[2] == "--pack" and argv[4] == "--clerk":
        p = PACKS[argv[3]]
        d = check(load(argv[1]), door_fp=door_fingerprint(), pack=argv[3],
                  pack_fp=pack_fingerprint(p.schema, p.guide), clerk_id=argv[5], clerk_fp=clerk_fingerprint(argv[5]))
        print(json.dumps(d.as_json(), indent=2))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


def stamp_tree(root: str | Path) -> None:
    """Stamp root/rubberbandbox/serve/manifest.json in place using code and packs under root."""
    root_dir = Path(root).resolve()
    manifest = root_dir / "rubberbandbox" / "serve" / "manifest.json"
    code = "\n".join([
        "import pathlib, sys",
        "root = pathlib.Path(sys.argv[1])",
        "sys.path.insert(0, str(root))",
        "import rubberbandbox",
        "f = getattr(rubberbandbox, '__file__', None)",
        "got = pathlib.Path(f).resolve().parent if f else None",
        "want = root / 'rubberbandbox'",
        "if got != want:",
        "    raise SystemExit(f'imported {got}, expected {want}')",
        "from rubberbandbox.serve.versions import main",
        "raise SystemExit(main(['stamp', sys.argv[2]]))",
    ])
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code, str(root_dir), str(manifest)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"stamp_tree failed ({proc.returncode})")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

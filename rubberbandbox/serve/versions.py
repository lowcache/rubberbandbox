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


@dataclass(frozen=True)
class Declaration:
    """What the core says about one (door, pack, clerk) combination, in every result."""

    blessed: bool
    reason: str  # "measured" or why not
    door: str
    pack: str
    clerk: str

    def as_json(self) -> dict:
        return {"measured": self.blessed, "reason": self.reason, "door": self.door, "pack": self.pack,
                "clerk": self.clerk}


class UnblessedError(RuntimeError):
    """An unblessed combination and the owner did not allow unmeasured runs."""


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
        return Declaration(reason == "measured", reason, dv, pv, cv)

    if door.get("fingerprint") != door_fp:
        return decl("door engine does not match its declared version" if door.get("fingerprint") else "door engine unstamped")
    if pentry is None or pentry.get("fingerprint") != pack_fp:
        return decl("schema pack does not match its declared version" if pentry else "schema pack not in manifest")
    if centry is None or centry.get("fingerprint") != clerk_fp:
        return decl("clerk does not match its declared version" if centry else "clerk not in manifest")
    for m in manifest.get("measured", []):
        if (m.get("door"), m.get("pack"), m.get("clerk")) == (dv, pv, cv):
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
    return out


def main(argv: list[str]) -> int:
    from .door import PACKS

    if len(argv) >= 2 and argv[0] == "stamp":
        gguf = dict(a.split("=", 1) for a in argv[2:] if "=" in a)
        packs = {n: (p.schema, p.guide) for n, p in PACKS.items()}
        Path(argv[1]).write_text(json.dumps(stamp(load(argv[1]), packs, gguf), indent=2) + "\n")
        return 0
    if len(argv) == 6 and argv[0] == "show" and argv[2] == "--pack" and argv[4] == "--clerk":
        p = PACKS[argv[3]]
        d = check(load(argv[1]), door_fp=door_fingerprint(), pack=argv[3],
                  pack_fp=pack_fingerprint(p.schema, p.guide), clerk_id=argv[5], clerk_fp=clerk_fingerprint(argv[5]))
        print(json.dumps(d.as_json(), indent=2))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

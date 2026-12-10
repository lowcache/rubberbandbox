"""Tests for stamping staged package trees (wheel builds via setup.py and versions.stamp_tree)."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from rubberbandbox.serve import versions
from rubberbandbox.serve.door import PACKS

ROOT = Path(__file__).resolve().parent.parent


def _copy_pkg(dst: Path) -> Path:
    shutil.copytree(ROOT / "rubberbandbox", dst / "rubberbandbox", ignore=shutil.ignore_patterns("__pycache__"))
    return dst


def test_stamp_tree_stamps_copy_without_touching_source_or_bundled_clerks(tmp_path):
    src_manifest_path = ROOT / "rubberbandbox/serve/manifest.json"
    src_bytes = src_manifest_path.read_bytes()
    src_manifest = json.loads(src_bytes)

    tree = _copy_pkg(tmp_path)
    versions.stamp_tree(tree)

    dst_manifest = versions.load(tree / "rubberbandbox/serve/manifest.json")
    assert dst_manifest["door"]["fingerprint"] == versions.door_fingerprint()
    for name, entry in dst_manifest["packs"].items():
        spec = PACKS[name]
        assert entry["fingerprint"] == versions.pack_fingerprint(spec.schema, spec.guide)
    for cid, entry in src_manifest["clerks"].items():
        if entry.get("bundled"):
            assert dst_manifest["clerks"][cid]["fingerprint"] == entry["fingerprint"]
        else:
            assert dst_manifest["clerks"][cid]["fingerprint"] == versions.clerk_fingerprint(cid)
    assert dst_manifest["servers"] == src_manifest["servers"]
    assert dst_manifest["measured"] == src_manifest["measured"]
    assert src_manifest_path.read_bytes() == src_bytes


def test_stamp_tree_computes_fingerprints_from_target_tree_not_importing_package(tmp_path):
    tree = _copy_pkg(tmp_path)
    manifest_path = tree / "rubberbandbox/serve/manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["packs"]["messaging"]["version"] = "0.2.0"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    pack_py = tree / "rubberbandbox/packs/messaging/pack.py"
    pack_py.write_text(pack_py.read_text() + "\nCLERK_GUIDE += ' '\n")

    versions.stamp_tree(tree)

    dst_manifest = versions.load(manifest_path)
    spec = PACKS["messaging"]
    assert dst_manifest["packs"]["messaging"]["fingerprint"] == versions.pack_fingerprint(spec.schema, spec.guide + " ")
    assert dst_manifest["packs"]["messaging"]["fingerprint"] != versions.pack_fingerprint(spec.schema, spec.guide)


def test_stamp_tree_refuses_edited_door_code_under_measured_version(tmp_path):
    tree = _copy_pkg(tmp_path)
    grants = tree / "rubberbandbox/core/grants.py"
    grants.write_text(grants.read_text() + "\n# modified door code\n")
    manifest_path = tree / "rubberbandbox/serve/manifest.json"
    before = manifest_path.read_bytes()

    with pytest.raises(RuntimeError, match=r"door \S+ was measured as"):
        versions.stamp_tree(tree)
    assert manifest_path.read_bytes() == before


def test_stamp_tree_is_idempotent(tmp_path):
    tree = _copy_pkg(tmp_path)
    manifest_path = tree / "rubberbandbox/serve/manifest.json"

    versions.stamp_tree(tree)
    first = manifest_path.read_bytes()
    versions.stamp_tree(tree)
    second = manifest_path.read_bytes()

    assert second == first


def _call_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id == "super":
            return f"super().{node.attr}"
        return node.attr
    return None


def test_setup_py_build_py_subclass_calls_stamp_tree_after_super_run():
    tree = ast.parse((ROOT / "setup.py").read_text())

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(not a.name.startswith("rubberbandbox") for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("rubberbandbox")

    subclasses = [
        n for n in tree.body
        if isinstance(n, ast.ClassDef) and any(isinstance(b, ast.Name) and b.id == "build_py" for b in n.bases)
    ]
    assert len(subclasses) == 1
    cls = subclasses[0]
    run_fns = [n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "run"]
    assert len(run_fns) == 1

    stmt_calls = [
        _call_name(stmt.value.func)
        for stmt in run_fns[0].body
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
    ]
    assert "super().run" in stmt_calls
    assert "stamp_tree" in stmt_calls
    assert stmt_calls.index("super().run") < stmt_calls.index("stamp_tree")

    setup_calls = [
        n.value for n in tree.body
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and _call_name(n.value.func) == "setup"
    ]
    assert len(setup_calls) == 1
    kw = {k.arg: k.value for k in setup_calls[0].keywords}
    assert set(kw) == {"cmdclass"}
    assert isinstance(kw["cmdclass"], ast.Dict)
    keys = [k.value for k in kw["cmdclass"].keys if isinstance(k, ast.Constant)]
    vals = [v.id for v in kw["cmdclass"].values if isinstance(v, ast.Name)]
    assert keys == ["build_py"] and vals == [cls.name]


def test_setup_py_hook_stamps_build_lib_without_importing_source_package(tmp_path):
    build_lib = _copy_pkg(tmp_path / "build" / "lib")
    src_bytes = (ROOT / "rubberbandbox/serve/manifest.json").read_bytes()

    driver = "\n".join([
        "import runpy, sys, types",
        "captured = {}",
        "st = types.ModuleType('setuptools')",
        "st.setup = lambda **kw: captured.update(kw)",
        "cmd = types.ModuleType('setuptools.command')",
        "bp = types.ModuleType('setuptools.command.build_py')",
        "class BaseBuildPy:",
        "    def run(self):",
        "        self.build_lib = sys.argv[2]",
        "        self.ran = True",
        "bp.build_py = BaseBuildPy",
        "sys.modules.update({'setuptools': st, 'setuptools.command': cmd, 'setuptools.command.build_py': bp})",
        "runpy.run_path(sys.argv[1])",
        "assert 'rubberbandbox' not in sys.modules",
        "inst = captured['cmdclass']['build_py']()",
        "inst.run()",
        "assert inst.ran and 'rubberbandbox' not in sys.modules",
    ])
    proc = subprocess.run(
        [sys.executable, "-I", "-c", driver, str(ROOT / "setup.py"), str(build_lib)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr

    stamped = versions.load(build_lib / "rubberbandbox/serve/manifest.json")
    assert stamped["door"]["fingerprint"] == versions.door_fingerprint()
    assert (ROOT / "rubberbandbox/serve/manifest.json").read_bytes() == src_bytes

    grants = build_lib / "rubberbandbox/core/grants.py"
    grants.write_text(grants.read_text() + "\n# modified door code\n")
    fail = subprocess.run(
        [sys.executable, "-I", "-c", driver, str(ROOT / "setup.py"), str(build_lib)],
        capture_output=True,
        text=True,
    )
    assert fail.returncode != 0 and re.search(r"door \S+ was measured as", fail.stderr)

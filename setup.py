"""Setuptools build hook that stamps the staged manifest from the built package tree."""

from __future__ import annotations

import os
import subprocess
import sys

from setuptools import setup
from setuptools.command.build_py import build_py


def stamp_tree(build_lib: str) -> None:
    """Run rubberbandbox.serve.versions.stamp_tree from build_lib in an isolated subprocess."""
    root = os.path.abspath(build_lib)
    code = "\n".join([
        "import pathlib, sys",
        "root = pathlib.Path(sys.argv[1]).resolve()",
        "sys.path.insert(0, str(root))",
        "import rubberbandbox",
        "f = getattr(rubberbandbox, '__file__', None)",
        "got = pathlib.Path(f).resolve().parent if f else None",
        "want = root / 'rubberbandbox'",
        "if got != want:",
        "    raise SystemExit(f'imported {got}, expected {want}')",
        "from rubberbandbox.serve.versions import stamp_tree",
        "stamp_tree(root)",
    ])
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code, root],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"stamp failed ({proc.returncode})")


class StampedBuildPy(build_py):
    def run(self) -> None:
        super().run()
        stamp_tree(self.build_lib)


setup(cmdclass={"build_py": StampedBuildPy})

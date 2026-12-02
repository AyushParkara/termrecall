# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
from setuptools.command.build_py import build_py as _build_py


class build_py(_build_py):
    def run(self) -> None:
        super().run()
        source = Path(__file__).parent / "native" / "termrecall-nonblock.c"
        output = Path(self.build_lib) / "termrecall" / "libexec" / "termrecall-nonblock"
        output.parent.mkdir(parents=True, exist_ok=True)
        compiler = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run(
            [*compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(output)],
            check=True,
        )
        output.chmod(0o755)
        module = source.with_name("termrecall-vte-layout.c")
        subprocess.run(
            [*compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             str(module), "-o", str(output.with_name("termrecall-vte-layout.so")), "-ldl"],
            check=True,
        )


class BinaryDistribution(Distribution):
    def has_ext_modules(self) -> bool:
        # Install the package containing the executable into platlib.
        return True


class bdist_wheel(_bdist_wheel):
    def get_tag(self) -> tuple[str, str, str]:
        # The helper is a standalone executable with no Python ABI dependency.
        _, _, platform = super().get_tag()
        return "py3", "none", platform


setup(distclass=BinaryDistribution, cmdclass={"build_py": build_py, "bdist_wheel": bdist_wheel})

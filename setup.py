# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import os
import platform as sys_platform
import shlex
import subprocess
import sys
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
from setuptools.command.build_py import build_py as _build_py


class build_py(_build_py):
    def run(self) -> None:
        super().run()
        native_dir = Path(__file__).parent / "native"
        source = native_dir / "termrecall-nonblock.c"
        output = Path(self.build_lib) / "termrecall" / "libexec" / "termrecall-nonblock"
        output.parent.mkdir(parents=True, exist_ok=True)
        compiler = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run(
            [*compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(output)],
            check=True,
        )
        output.chmod(0o755)
        if sys.platform == "linux":
            module = native_dir / "termrecall-vte-layout.c"
            subprocess.run(
                [*compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                 str(module), "-o", str(output.with_name("termrecall-vte-layout.so")), "-ldl"],
                check=True,
            )
        elif sys.platform == "darwin":
            darwin_source = native_dir / "termrecall-darwin-process.c"
            darwin_output = output.with_name("termrecall-darwin-process")
            darwin_cc = (
                shlex.split(os.environ["DARWIN_CC"])
                if os.environ.get("DARWIN_CC")
                else ["xcrun", "--sdk", "macosx", "clang"]
            )
            subprocess.run(
                [*darwin_cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 str(darwin_source), "-lproc", "-o", str(darwin_output)],
                check=True,
            )
            darwin_output.chmod(0o755)


class BinaryDistribution(Distribution):
    def has_ext_modules(self) -> bool:
        # Install the package containing the executable into platlib.
        return True


class bdist_wheel(_bdist_wheel):
    def get_tag(self) -> tuple[str, str, str]:
        # The helpers are standalone executables with no Python ABI dependency.
        _, _, plat = super().get_tag()
        if sys.platform == "darwin" and plat.endswith("_universal2"):
            arch = sys_platform.machine()
            if arch == "arm64":
                # Apple silicon requires macOS 11.0+.
                plat = "macosx_11_0_arm64"
            elif arch == "x86_64":
                prefix = plat[: -len("universal2")]
                plat = f"{prefix}x86_64"
        return "py3", "none", plat


setup(distclass=BinaryDistribution, cmdclass={"build_py": build_py, "bdist_wheel": bdist_wheel})

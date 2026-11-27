# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import fcntl
import os
import subprocess
import sysconfig
import tarfile
import zipfile
from pathlib import Path


def test_sdist_builds_installable_wheel_with_native_helper_and_assets(
    tmp_path: Path,
) -> None:
    root = Path(__file__).parents[2]
    build_env = {
        key: value for key, value in os.environ.items()
        if key not in {"PYTHONWARNINGS", "PYTHONPATH", "PYTHONHOME"}
    }
    distributions = tmp_path / "distributions"
    distributions.mkdir()
    subprocess.run(
        ["uv", "build", "--sdist", "--out-dir", str(distributions), str(root)],
        check=True,
        timeout=60,
        env=build_env,
    )
    sdist = next(distributions.glob("*.tar.gz"))
    with tarfile.open(sdist, "r:gz") as archive:
        names = set(archive.getnames())
        prefix = next(iter(names)).split("/", 1)[0]
        assert f"{prefix}/native/termrecall-nonblock.c" in names
        assert f"{prefix}/src/termrecall/data/bash/resume.bash" in names
        # root bootstrap and cleanup helper must be shipped in the sdist
        assert f"{prefix}/install.sh" in names
        assert f"{prefix}/installer_probe.py" in names
        assert f"{prefix}/cleanup_private_tree.py" in names
        assert f"{prefix}/docs/INSTALL.md" in names
        assert f"{prefix}/docs/acceptance/linux-mint-22.3.md" in names
        test_sources = {f"{prefix}/{path.relative_to(root)}" for path in (root / "tests").rglob("*.py")}
        assert test_sources <= names
        private_names = {"internal-dev", ".aws", ".codex", ".env", "auth.json", "credentials.json"}
        assert not [name for name in names if private_names.intersection(Path(name).parts)]
        assert not [name for name in names if Path(name).suffix in {".pem", ".key", ".zip"}]

    extracted = tmp_path / "extracted"
    with tarfile.open(sdist, "r:gz") as archive:
        archive.extractall(extracted, filter="data")
    source_root = extracted / prefix
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    subprocess.run(
        ["uv", "build", "--wheel", "--out-dir", str(wheelhouse), str(source_root)],
        check=True,
        timeout=60,
        env=build_env,
    )
    venv = tmp_path / "venv"
    wheel = next(wheelhouse.glob("*.whl"))
    platform = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    expected_tag = f"py3-none-{platform}"
    assert wheel.name.endswith(f"-{expected_tag}.whl")
    with zipfile.ZipFile(wheel) as archive:
        assert "termrecall/libexec/termrecall-nonblock" in archive.namelist()
        wheel_metadata = next(name for name in archive.namelist() if name.endswith(".dist-info/WHEEL"))
        fields = archive.read(wheel_metadata).decode().splitlines()
    assert "Root-Is-Purelib: false" in fields
    assert f"Tag: {expected_tag}" in fields
    subprocess.run(["python3.12", "-m", "venv", str(venv)], check=True, timeout=30, env=build_env)
    subprocess.run(
        [str(venv / "bin/pip"), "install", str(wheel), "--no-index", "--no-deps"],
        check=True,
        timeout=30,
        env=build_env,
    )

    for arguments in (("--help",), ("status", "--help"), ("doctor", "--help")):
        completed = subprocess.run(
            [str(venv / "bin/termrecall"), *arguments],
            check=True,
            timeout=1,
            capture_output=True,
            text=True,
            env=build_env,
        )
        assert "usage: termrecall" in completed.stdout
    subprocess.run([str(venv / "bin/termrecall-bridge"), "--help"], check=True, timeout=1, capture_output=True, env=build_env)
    result = subprocess.run([str(venv / "bin/termrecall-nonblock"), "bad"], check=False, timeout=1, capture_output=True, env=build_env)
    assert result.returncode == 64
    site_packages = next((venv / "lib").glob("python3.12/site-packages"))
    package = site_packages / "termrecall"
    resource = package / "libexec/termrecall-nonblock"
    assert os.access(resource, os.X_OK)
    assert (package / "data/bash/termrecall.bash").is_file()
    assert (package / "data/bash/resume.bash").is_file()
    extension = subprocess.check_output(
        [str(venv / "bin/termrecall"), "pi-extension-path"], text=True, timeout=1, env=build_env,
    ).strip()
    assert Path(extension) == package / "data/pi/termrecall.js"
    assert Path(extension).is_file()
    assert (package / "data/xdg/termrecall.desktop").is_file()
    distribution = next(site_packages.glob("termrecall-*.dist-info"))
    assert (distribution / "licenses/LICENSE").is_file()
    assert (distribution / "licenses/THIRD_PARTY.md").is_file()

    read_fd, write_fd = os.pipe()
    try:
        subprocess.run([str(venv / "bin/termrecall-nonblock")], stdin=write_fd, check=True, timeout=1, env=build_env)
        assert fcntl.fcntl(write_fd, fcntl.F_GETFL) & os.O_NONBLOCK
    finally:
        os.close(read_fd)
        os.close(write_fd)

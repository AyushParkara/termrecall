import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from uuid import UUID

from termrecall.installer_contract import LifecyclePaths, resolve_lifecycle_paths

__all__ = ["LifecyclePaths", "XDGPaths", "read_boot_id", "resolve_lifecycle_paths_from_env", "resolve_paths"]

_LINUX_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")


@dataclass(frozen=True, slots=True)
class XDGPaths:
    runtime_dir: Path
    state_dir: Path
    config_dir: Path


def resolve_paths(env: Mapping[str, str], uid: int, home: Path) -> XDGPaths:
    runtime_root = env.get("XDG_RUNTIME_DIR")
    state_root = Path(env.get("XDG_STATE_HOME", home / ".local/state"))
    config_root = Path(env.get("XDG_CONFIG_HOME", home / ".config"))
    if runtime_root:
        runtime_dir = Path(runtime_root) / "termrecall"
    elif sys.platform == "darwin":
        tmpdir = env.get("TMPDIR")
        if tmpdir and os.path.isabs(tmpdir):
            runtime_dir = Path(tmpdir) / "termrecall"
        else:
            runtime_dir = state_root / "termrecall" / "run"
    else:
        raise ValueError("XDG_RUNTIME_DIR is required for the per-user socket")
    return XDGPaths(
        runtime_dir,
        state_root / "termrecall",
        config_root / "termrecall",
    )


def resolve_lifecycle_paths_from_env(env: Mapping[str, str]) -> LifecyclePaths:
    """Resolve installer lifecycle paths without an ``XDG_RUNTIME_DIR``.

    The installed lifecycle commands (``setup``, ``autostart``, ``uninstall``)
    and the hidden bootstrap are independent of the per-user service runtime.
    They resolve only the manifest/config/state/bin roots from ``HOME`` and the
    XDG data/config/state overrides, never the runtime socket directory.
    """
    home = Path(env["HOME"]) if env.get("HOME") else Path.home()
    return resolve_lifecycle_paths(env, home)


def read_boot_id(path: Path | None = None) -> str:
    if path is None:
        if sys.platform == "darwin":
            from termrecall.darwin_inventory_transport import _read_boot_id, resolve_darwin_helper_path

            try:
                return _read_boot_id(resolve_darwin_helper_path())
            except RuntimeError as exc:
                raise OSError(str(exc)) from exc
        if sys.platform != "linux":
            raise NotImplementedError("boot ID lookup is supported on Linux and macOS")
        path = _LINUX_BOOT_ID_PATH
    value = path.read_text(encoding="ascii").strip()
    try:
        return str(UUID(value))
    except ValueError as exc:
        raise ValueError("invalid boot ID") from exc


def create_private_directory_at(parent_fd: int, name: str) -> int:
    """Create and open a private directory with exact mode 0700 under any umask."""
    os.mkdir(name, mode=0o700, dir_fd=parent_fd)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    o_path = getattr(os, "O_PATH", None)
    if sys.platform == "linux" and o_path is not None:
        fd = os.open(name, o_path | flags, dir_fd=parent_fd)
        try:
            if os.fstat(fd).st_uid != os.getuid():
                raise PermissionError("new directory has unexpected owner")
            # O_PATH can open the directory even if umask removed owner access.
            os.chmod(f"/proc/self/fd/{fd}", 0o700)
            return os.open(".", os.O_RDONLY | flags, dir_fd=fd)
        finally:
            os.close(fd)
    fd = os.open(name, os.O_RDONLY | flags, dir_fd=parent_fd)
    try:
        if os.fstat(fd).st_uid != os.getuid():
            raise PermissionError("new directory has unexpected owner")
        os.fchmod(fd, 0o700)
        return fd
    except BaseException:
        os.close(fd)
        raise

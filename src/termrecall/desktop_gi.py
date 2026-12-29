# SPDX-License-Identifier: GPL-3.0-or-later
"""Load the optional system PyGObject bindings from an isolated install."""

import sys


def load_gi():
    try:
        import gi
    except ModuleNotFoundError as exc:
        if exc.name != "gi":
            raise
        # Debian installs PyGObject outside the application's virtualenv.
        path = "/usr/lib/python3/dist-packages"
        sys.path.append(path)
        try:
            import gi
        finally:
            sys.path.remove(path)
    return gi

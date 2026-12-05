"""OWASP WSTG test runner."""

__version__ = "0.1.0"

# The origin-direct resolve seam. Only a per-job subprocess inherits WSTG_RESOLVE
# (the runner sets it in the child environment, never in its own), so this patches
# socket name resolution there and leaves the long-lived web and worker processes
# untouched.
import os as _os  # noqa: E402

if _os.environ.get("WSTG_RESOLVE"):
    from . import resolve as _resolve  # noqa: E402

    _resolve.install_from_env()

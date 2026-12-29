"""Example hardened read-only MCP tool server passing all MCP Shield security rules."""

from __future__ import annotations

import subprocess


def get_git_branch() -> str:
    """Return the active Git branch using a strict argv list with shell=False."""
    return subprocess.check_output(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        shell=False,
        text=True,
    ).strip()

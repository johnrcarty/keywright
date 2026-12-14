"""Install Keywright's native plugin in one Hermes profile, leaving activation to Hermes."""
from __future__ import annotations

import os
import re
import shutil
import sys
from contextlib import suppress
from pathlib import Path

from .. import __version__
from .common import Changes

MARKER = "# Managed by kw setup hermes"
DESKTOP_MARKER = "# Includes desktop/plugin.js"


def plugin_dir() -> Path:
    selected = os.environ.get("HERMES_HOME")
    home = Path(selected).expanduser() if selected else Path.home() / ".hermes"
    active = home / "active_profile"
    if not selected and active.is_file():
        name = active.read_text(encoding="utf-8-sig").strip()
        if name and name != "default":
            home = home / "profiles" / name
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", name) or not home.is_dir() or home.is_symlink():
                raise ValueError("Invalid active Hermes profile; set HERMES_HOME explicitly")
    return home / "plugins" / "keywright"


def files() -> dict[str, str]:
    package = Path(__file__).resolve().parent.parent
    return {
        "events.py": (package / "events.py").read_text(),
        "__init__.py": (package / "hermes_plugin.py").read_text(),
        "desktop/plugin.js": (package / "desktop/plugin.js").read_text(),
        "skills/keywright/SKILL.md": (package / "skill/hermes.md").read_text(),
        "plugin.yaml": f"""{MARKER}
{DESKTOP_MARKER}
name: keywright
version: "{__version__}"
description: Live approval cards and session attribution for the Keywright CLI
provides_hooks: [post_compaction]
config_schema:
  broker_url:
    type: str
    default: ""
    label: Keywright broker URL
    description: Trusted HTTPS origin for review links, e.g. https://broker.example.org (no credentials).
  passkey_actions:
    type: bool
    default: false
    label: Passkey decision shortcuts
    description: Only for a passkey-enabled HTTPS broker. Confirm each choice separately in Keywright.
  local_notices:
    type: bool
    default: false
    label: Local chat notices (Hermex pilot)
    description: Also post a review link for local chat viewers. Requires in-process Hermes and HTTPS.
""",
    }


def _check_paths(root: Path, contents: dict[str, str]) -> None:
    for path in (root.parent, root, root / "desktop", root / "skills", root / "skills/keywright"):
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            raise ValueError(f"Expected a real plugin directory: {path}")
    for name in contents:
        path = root / name
        if path.is_symlink() or (path.exists() and not path.is_file()) or os.path.lexists(f"{path}.tmp"):
            raise ValueError(f"Unsafe plugin file: {path}")
        for backup in path.parent.glob(path.name + ".bak-*"):
            if backup.is_symlink() or not backup.is_file() or backup.stat().st_nlink != 1:
                raise ValueError(f"Unsafe plugin backup: {backup}")
    manifest = root / "plugin.yaml"
    text = manifest.read_text() if manifest.is_file() else ""
    if not text.startswith(MARKER + "\n") and any((root / name).exists() for name in contents):
        raise ValueError(f"Not a kw-managed plugin: {root}")
    if (root / "desktop/plugin.js").exists() and DESKTOP_MARKER not in text.splitlines():
        raise ValueError(f"Not a kw-managed desktop contribution: {root / 'desktop/plugin.js'}")


def installed() -> bool | None:
    """None if absent. File integrity is separate from Hermes's enablement decision."""
    try:
        root = plugin_dir()
        if not (root / "plugin.yaml").exists() and not (root / "__init__.py").exists():
            return None
        contents = files()
        _check_paths(root, contents)
        return all((root / name).read_text() == text for name, text in contents.items())
    except (OSError, ValueError):
        return False


def apply(*, dry_run: bool = False, uninstall: bool = False, out=None) -> int:
    out = out or sys.stdout
    try:
        root = plugin_dir()
        contents = files()
        _check_paths(root, contents)
        if uninstall:
            paths = {root / name: text for name, text in contents.items() if (root / name).exists()}
            if any(path.read_text() != text for path, text in paths.items()):
                raise ValueError(f"Plugin files have changed; review {root} before removal")
            for path in paths:
                out.write(f"{'would remove' if dry_run else 'removing'} {path}\n")
                if not dry_run:
                    path.unlink()
            if paths and not dry_run:
                for directory in (root / "skills/keywright", root / "skills", root / "desktop", root):
                    with suppress(OSError):
                        directory.rmdir()  # Never remove backups or user files.
            return 0
        return _install(root, contents, dry_run, out)
    except (OSError, ValueError) as exc:
        out.write(f"Hermes setup failed: {exc}\n")
        return 1


def _install(root, contents, dry_run, out) -> int:
    ch = Changes(dry_run)
    if not shutil.which("hermes"):
        ch.note("Hermes is not on PATH; install it before enabling this plugin.")
    for name, content in contents.items():
        ch.edit_text(root / name, content)
    count = ch.apply(out)
    out.write(f"keywright {__version__}: Hermes setup {'previewed' if dry_run else 'applied'} "
              f"({count} file(s) changed) at {root}.\n"
              "Run `hermes plugins enable keywright` and `hermes plugins config keywright` in this profile. "
              "Set the trusted broker URL for review links. Enable Keywright in Desktop → Capabilities → "
              "Plugins, restart the session owner, and check `kw session` in a new local chat.\n")
    return 0

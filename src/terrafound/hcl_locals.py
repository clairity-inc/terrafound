"""What each `locals` value refers to.

`terraform show -json` leaves locals out of the configuration, so a resource that uses
`local.user_data` looks unrelated to the `tls_private_key` the local embeds. This reads the
`locals` blocks from the module sources and returns the references in each value. It is a small
scanner, not an HCL parser: it only needs block boundaries and the reference-like tokens inside.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

_REF = re.compile(
    r"(?<![\w.])(?:module\.[A-Za-z_][\w-]*|data\.[a-z0-9_]+\.[A-Za-z_][\w-]*|local\.[A-Za-z_][\w-]*"
    r"|var\.[A-Za-z_][\w-]*|[a-z][a-z0-9]*_[a-z0-9_]+\.[A-Za-z_][\w-]*)"
)
_LOCALS = re.compile(r"(?m)^[ \t]*locals[ \t]*\{")
_ASSIGN = re.compile(r"[ \t]*([A-Za-z_][\w-]*)[ \t]*=(?!=)")


def strip_comments(text: str) -> str:
    """Blank out comments, keeping strings (which can contain # and //) intact."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * text.count("\n", i, j))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def block_body(text: str, start: int) -> tuple[str, int]:
    """Text between the `{` at `start` and its matching `}` (string contents are skipped)."""
    depth, i, n = 0, start, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif text.startswith("<<", i):
            m = re.match(r"<<-?([A-Za-z_]\w*)\n", text[i:])
            if m:
                end = re.compile(rf"(?m)^[ \t]*{m.group(1)}[ \t]*$").search(text, i + m.end())
                i = end.end() if end else n
                continue
        elif c in "{[(":
            depth += 1
        elif c in "}])":
            depth -= 1
            if depth == 0:
                return text[start + 1:i], i + 1
        i += 1
    return text[start + 1:], n


def _assignments(body: str) -> dict[str, str]:
    """Top-level `name = expr` pairs in a locals body."""
    out: dict[str, str] = {}
    n = len(body)
    starts: list[tuple[str, int]] = []
    depth, i = 0, 0
    line_start = True
    while i < n:
        c = body[i]
        if line_start and depth == 0:
            m = _ASSIGN.match(body, i)
            if m:
                starts.append((m.group(1), m.end()))
                i = m.end()
                line_start = False
                continue
        line_start = c == "\n"
        if c == '"':
            i += 1
            while i < n and body[i] != '"':
                i += 2 if body[i] == "\\" else 1
        elif body.startswith("<<", i):
            m = re.match(r"<<-?([A-Za-z_]\w*)\n", body[i:])
            if m:
                end = re.compile(rf"(?m)^[ \t]*{m.group(1)}[ \t]*$").search(body, i + m.end())
                i = end.end() if end else n
                continue
        elif c in "{[(":
            depth += 1
        elif c in "}])":
            depth -= 1
        i += 1
    for k, (name, s) in enumerate(starts):
        e = starts[k + 1][1] if k + 1 < len(starts) else n
        out[name] = body[s:e]
    return out


def module_locals(module_dir: Path) -> dict[str, set[str]]:
    """local name -> references in its value, for every .tf file in `module_dir`."""
    out: dict[str, set[str]] = {}
    for f in sorted(module_dir.glob("*.tf")):
        try:
            text = strip_comments(f.read_text(errors="replace"))
        except OSError:
            continue
        for m in _LOCALS.finditer(text):
            body, _ = block_body(text, m.end() - 1)
            for name, expr in _assignments(body).items():
                out.setdefault(name, set()).update(_REF.findall(expr))
    return out


def module_dir_map(root: Path, data_dir: Path) -> dict[str, Path]:
    """Module prefix ("" or "module.a.module.b.") -> its source directory, using the module
    directories `init` recorded in `modules.json`."""
    dirs = {"": root}
    try:
        mods = json.loads((data_dir / "modules" / "modules.json").read_text()).get("Modules") or []
    except (OSError, ValueError):
        mods = []
    for m in mods:
        key, d = m.get("Key") or "", m.get("Dir")
        if key and d:
            dirs["".join(f"module.{p}." for p in key.split("."))] = (root / d).resolve()
    return dirs


def locals_index(root: Path, data_dir: Path) -> dict[str, dict[str, set[str]]]:
    """Module prefix ("" or "module.a.module.b.") -> local name -> references, using the module
    directories `init` recorded in `modules.json`."""
    dirs = module_dir_map(root, data_dir)
    return {prefix: module_locals(d) for prefix, d in dirs.items() if d.is_dir()}

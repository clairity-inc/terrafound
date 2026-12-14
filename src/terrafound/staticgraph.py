"""A static, pre-plan dependency graph over the configuration's own `.tf` files.

`decisions.plan_blocked` can only point `--ids` at a real import target when Terraform's
diagnostic names one directly. That fails whenever a `count`/`for_each` is unknown because of
a value threaded in through a module's input variable (`count = var.x != null ? 1 : 0`, with
`x` set at the call site from another module's output) rather than a reference inside the same
file, or when the diagnostic names a data source, which can never be imported itself. This
module builds a cheap, over-approximate reference graph across every module directory `init`
resolved, so `plan_blocked` can walk from the blocked resource or data source to whatever real
resource feeds it.

Like `hcl_locals`, this is not an HCL parser: it treats a whole block body as "might depend on
everything mentioned in it," and a bare `module.x` reference as "depends on everything inside
module x." Extra candidates are harmless — `--ids` only ever acts on addresses the caller
actually supplies.
"""

from __future__ import annotations

import re
from pathlib import Path

from .hcl_locals import _REF, _assignments, block_body, module_locals, strip_comments

_BLOCK = re.compile(r'(?m)^[ \t]*(resource|data|module)\b[ \t]*((?:"[^"]*"[ \t]*)*)\{')
_LABELS = re.compile(r'"([^"]*)"')
_REAL = re.compile(r'(?:^|\.)(?:data\.[a-z0-9_]+\.[A-Za-z0-9_-]+|[a-z][a-z0-9]*_[a-z0-9_]+\.[A-Za-z0-9_-]+)$')


def _categorize(ref: str, prefix: str) -> str:
    """A raw token from `_REF`, in `prefix`'s scope, to a graph node key."""
    parts = ref.split(".")
    if parts[0] == "module":
        return f"{prefix}module.{parts[1]}"
    if parts[0] == "data":
        return f"{prefix}data.{parts[1]}.{parts[2]}" if len(parts) > 2 else f"{prefix}module.{parts[1]}"
    if parts[0] == "local":
        return f"{prefix}local.{parts[1]}"
    if parts[0] == "var":
        return f"{prefix}var.{parts[1]}"
    return f"{prefix}{parts[0]}.{parts[1]}"


def build_graph(dir_map: dict[str, Path]) -> dict[str, set[str]]:
    """Edges from every resource, data source, local, and module-call input to whatever it
    mentions. Keys are formatted like `addr.Address.config_key`: module path, then `type.name`
    (or `data.type.name`), no instance keys."""
    graph: dict[str, set[str]] = {}

    for prefix, d in dir_map.items():
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.tf")):
            try:
                text = strip_comments(f.read_text(errors="replace"))
            except OSError:
                continue
            for m in _BLOCK.finditer(text):
                kind, labels = m.group(1), _LABELS.findall(m.group(2))
                body, _ = block_body(text, m.end() - 1)
                if kind in ("resource", "data") and len(labels) >= 2:
                    key = prefix + ("data." if kind == "data" else "") + f"{labels[0]}.{labels[1]}"
                    graph.setdefault(key, set()).update(_categorize(r, prefix) for r in _REF.findall(body))
                elif kind == "module" and labels:
                    child_prefix = f"{prefix}module.{labels[0]}."
                    for name, expr in _assignments(body).items():
                        node = f"{child_prefix}var.{name}"
                        graph.setdefault(node, set()).update(_categorize(r, prefix) for r in _REF.findall(expr))
        for name, refs in module_locals(d).items():
            node = f"{prefix}local.{name}"
            graph.setdefault(node, set()).update(_categorize(r, prefix) for r in refs)

    # A bare `module.x` reference (e.g. a local that assigns the whole module object) stands
    # for the module's own outputs; without parsing them, fall back to everything that turned
    # up inside that module's own directory.
    for prefix in dir_map:
        if not prefix:
            continue
        node = prefix.rstrip(".")
        graph.setdefault(node, set()).update(k for k in graph if k.startswith(prefix))

    return graph


def closure(graph: dict[str, set[str]], start: set[str]) -> set[str]:
    seen: set[str] = set()
    stack = list(start)
    while stack:
        k = stack.pop()
        for r in graph.get(k, ()):
            if r not in seen:
                seen.add(r)
                stack.append(r)
    return seen


def resources_in(keys: set[str]) -> set[str]:
    """`keys` narrowed to ones that look like real resource/data addresses, not synthetic
    local/var/module nodes."""
    return {k for k in keys if _REAL.search(k)}


def seed_candidates(graph: dict[str, set[str]], dir_map: dict[str, Path], root: Path,
                     filename: str | None, where: str) -> set[str]:
    """Real resource/data addresses reachable from `where` (a bare `type.name` or
    `data.type.name`, as found in the blocked file) in every module instance that file belongs
    to. `filename` is the diagnostic's file, relative to `root`."""
    if not filename:
        return set()
    try:
        target = (root / filename).resolve().parent
    except OSError:
        return set()
    prefixes = [p for p, d in dir_map.items() if d == target]
    if not prefixes:
        return set()
    start = {p + where for p in prefixes}
    return resources_in(closure(graph, start))

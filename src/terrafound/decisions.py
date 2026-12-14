"""Things terrafound can't settle on its own. Each one becomes an entry in the report that an
agent or a person has to resolve before the new state is used, and `rebuild` exits with
EXIT_DECISIONS while any is open."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import addr as A
from .plan import PlanIndex, _absolute, _normalize
from .rules import RECOVERABLE_LOCAL, UNRECOVERABLE

EXIT_DECISIONS = 4


@dataclass
class Decision:
    kind: str
    address: str
    consequence: str
    affected: list[dict] = field(default_factory=list)  # {"address", "action"}
    options: list[str] = field(default_factory=list)
    detail: dict = field(default_factory=dict)
    open: bool = True

    def to_json(self) -> dict:
        d = {"kind": self.kind, "address": self.address, "open": self.open, "consequence": self.consequence,
             "affected": self.affected, "options": self.options}
        if self.detail:
            d["detail"] = self.detail
        return d


def action_label(rc: dict) -> str:
    a = (rc.get("change") or {}).get("actions", [])
    if sorted(a) == ["create", "delete"]:
        return "replace"
    if a == ["no-op"] or a == ["read"]:
        return "no change"
    return "/".join(a) or "no change"


def affected(idx: PlanIndex, keys: set[str]) -> list[dict]:
    """Planned instances of the given config keys (or of everything inside a module key)."""
    out = []
    for address, rc in sorted(idx.changes.items()):
        if rc.get("mode") != "managed":
            continue
        a = A.try_parse(address)
        if a is None:
            continue
        mod = a.module_config_key
        if a.config_key in keys or any(mod == k or mod.startswith(k + ".") for k in keys if k.startswith("module.")):
            out.append({"address": address, "action": action_label(rc)})
    return out


def _creates(idx: PlanIndex, types: set[str]) -> list[dict]:
    return [rc for _, rc in sorted(idx.changes.items())
            if rc.get("mode") == "managed" and rc.get("type") in types
            and (rc.get("change") or {}).get("actions") == ["create"]]


def _describe(items: list[dict]) -> str:
    changed = [x for x in items if x["action"] != "no change"]
    replaced = [x["address"] for x in changed if x["action"] in ("replace", "delete")]
    if not changed:
        return "no resource in the plan uses it"
    s = "1 resource that uses it changes" if len(changed) == 1 else f"{len(changed)} resources that use it change"
    if replaced:
        s += f", and {', '.join(f'`{r}`' for r in replaced)} {'is' if len(replaced) == 1 else 'are'} replaced"
    return s


def unrecoverable_local(idx: PlanIndex) -> list[Decision]:
    out = []
    for rc in _creates(idx, UNRECOVERABLE):
        a = A.parse(rc["address"])
        users = affected(idx, idx.consumers_of(a.config_key))
        out.append(Decision(
            "unrecoverable_local", rc["address"],
            f"`{rc['type']}` can't be imported, so applying creates a new one; {_describe(users)}.",
            users,
            [
                "Accept a new value and roll it out to everything listed.",
                "If the current value is also stored somewhere else (for example a secret it was written to), change "
                "the config to read it from there instead of generating it, then run `rebuild` again.",
            ],
        ))
    return out


def unrecovered_values(idx: PlanIndex, local: dict, variables: dict, sentinels: dict[str, str]) -> list[Decision]:
    out = []
    for rc in _creates(idx, RECOVERABLE_LOCAL):
        a = A.parse(rc["address"])
        users = affected(idx, idx.consumers_of(a.config_key))
        note = (local.get(rc["address"]) or (None, "not probed"))[1]
        fmt = "the `b64_url` value" if rc["type"] == "random_id" else "the value"
        out.append(Decision(
            "unrecovered_value", rc["address"],
            f"terrafound couldn't find the current value, so applying generates a new one; {_describe(users)}.",
            users,
            [
                f"Find the current value where it is used and pass {fmt} with `--ids` as `{rc['address']} <value>`.",
                "Accept a new value and roll it out to everything listed.",
            ],
            {"note": note},
        ))
    for name, v in sorted(variables.items()):
        if v.get("recovered"):
            continue
        users = affected(idx, idx.var_consumers(name))
        out.append(Decision(
            "unrecovered_value", f"var.{name}",
            "The final plan uses a placeholder for this variable, so it can't be applied until you pass the real "
            f"value; with the placeholder, {_describe(users)}.",
            users,
            [f"Pass the value with `--var {name}=...` or `--var-file` and run `rebuild` again."],
            {"note": v.get("note", ""), "placeholder": sentinels.get(name, "")},
        ))
    return out


# Arguments providers can't read back. An update to one sends the configured value to the API.
SECRET_ARG = re.compile(r"(^|_)(password|passwd|auth_token|secret_key|private_key|token)$|_wo$")


_RANDOM_TYPES = ("random_password", "random_string", "random_id", "random_uuid", "random_integer", "random_pet")


def _sources(idx: PlanIndex, address: str, arg: str) -> tuple[set[str], set[str], bool]:
    """What the configured value of `arg` refers to: random_* config keys, root variable names, and
    whether it uses a module variable (which terrafound doesn't trace)."""
    a = A.parse(address)
    cfg = idx.config_resources.get(a.config_key) or {}
    refs: set[str] = set()
    _collect(((cfg.get("expressions") or {}).get(arg)) or {}, refs)
    prefix = "".join(f"module.{m.name}." for m in a.modules)
    refs = idx.through_locals(prefix, refs)
    randoms, root_vars, module_var = set(), set(), False
    for r in refs:
        parts = r.split(".")
        if parts[0] == "var" and len(parts) > 1:
            if prefix:
                module_var = True
            else:
                root_vars.add(parts[1].split("[")[0])
        elif parts[0] in _RANDOM_TYPES and len(parts) > 1:
            randoms.add(prefix + parts[0] + "." + parts[1].split("[")[0])
    return randoms, root_vars, module_var


def _collect(expr: object, out: set[str]) -> None:
    if isinstance(expr, dict):
        for k, v in expr.items():
            if k == "references" and isinstance(v, list):
                out.update(x for x in v if isinstance(x, str))
            else:
                _collect(v, out)
    elif isinstance(expr, list):
        for v in expr:
            _collect(v, out)


def credential_rotations(idx: PlanIndex, local: dict, variables: dict) -> list[Decision]:
    recovered_locals = {A.parse(a).config_key for a, (rid, _) in local.items() if rid}
    unrecovered_locals = {A.parse(a).config_key for a, (rid, _) in local.items() if not rid}
    out = []
    for address, rc in sorted(idx.changes.items()):
        ch = rc.get("change") or {}
        if rc.get("mode") != "managed" or ch.get("actions") != ["update"]:
            continue
        before, after = ch.get("before") or {}, ch.get("after") or {}
        unknown = ch.get("after_unknown") or {}
        for arg in sorted(set(before) | set(after)):
            if not SECRET_ARG.search(arg) or (before.get(arg) == after.get(arg) and not unknown.get(arg)):
                continue
            randoms, root_vars, module_var = _sources(idx, address, arg)
            lost_vars = {n for n in root_vars if n in variables and not variables[n].get("recovered")}
            found_vars = {n for n in root_vars if variables.get(n, {}).get("recovered")}
            if randoms & unrecovered_locals:
                verdict, why = "rotates", f"it comes from {', '.join(f'`{r}`' for r in sorted(randoms & unrecovered_locals))}, whose value wasn't recovered"
            elif lost_vars:
                verdict, why = "rotates", f"it comes from {', '.join(f'`var.{n}`' for n in sorted(lost_vars))}, whose value wasn't recovered"
            elif (randoms or found_vars) and randoms <= recovered_locals and root_vars <= found_vars and not module_var:
                srcs = sorted(randoms) + [f"var.{n}" for n in sorted(found_vars)]
                verdict, why = "safe", f"it comes from {', '.join(f'`{x}`' for x in srcs)}, whose current value terrafound recovered, so applying writes the same value back"
            else:
                verdict, why = "unknown", "terrafound can't tell whether the configured value matches the live one"
            consequence = {
                "safe": f"Applying updates `{arg}`, but {why}.",
                "rotates": f"Applying sets `{arg}` to a different value and rotates the live credential; {why}.",
                "unknown": f"Applying sends the configured `{arg}` to the API; {why}, and if they differ the live "
                           "credential rotates.",
            }[verdict]
            out.append(Decision(
                "credential_rotation", address, consequence, [{"address": address, "action": "update"}],
                [] if verdict == "safe" else [
                    "Confirm the configured value is the current one (for example by checking the secret it was "
                    "copied from) before applying.",
                    f"Add `{arg}` to `lifecycle {{ ignore_changes }}` to keep the live value.",
                    "Rotate deliberately: apply, then update every client that uses the credential.",
                ],
                {"argument": arg, "classification": verdict,
                 "sources": sorted(randoms) + [f"var.{n}" for n in sorted(root_vars)]},
                open=verdict != "safe",
            ))
    return out


def _not_imported_sources(idx: PlanIndex, address: str, replace_paths: list) -> list[str]:
    """Planned creates that the replaced arguments' configured values come from."""
    a = A.try_parse(address)
    cfg = idx.config_resources.get(a.config_key) if a else None
    if not cfg:
        return []
    prefix = "".join(f"module.{m.name}." for m in a.modules)
    refs: set[str] = set()
    for p in replace_paths:
        if p:
            _collect(((cfg.get("expressions") or {}).get(str(p[0]))) or {}, refs)
    keys = {_absolute(prefix, r) for r in idx.through_locals(prefix, refs) if _normalize(r)}
    out = []
    for other, rc in sorted(idx.changes.items()):
        o = A.try_parse(other)
        if o and o.config_key in keys and (rc.get("change") or {}).get("actions") == ["create"]:
            out.append(other)
    return out


def replacements(idx: PlanIndex) -> list[Decision]:
    out = []
    for address, rc in sorted(idx.changes.items()):
        ch = rc.get("change") or {}
        acts = sorted(ch.get("actions", []))
        if rc.get("mode") != "managed" or acts not in (["create", "delete"], ["delete"]):
            continue
        paths = [".".join(str(x) for x in p) for p in ch.get("replace_paths") or []]
        if acts == ["delete"]:
            consequence = f"Applying destroys `{address}`: it is in state but not in the configuration."
            options = ["Find out why the configuration no longer has it; if it shouldn't be managed here, remove it "
                       "from the rebuilt state with `terraform state rm`.",
                       "If the address changed, move it with `terraform state mv` or a `moved {}` block."]
        elif waiting := _not_imported_sources(idx, address, ch.get("replace_paths") or []):
            consequence = (f"Applying destroys and recreates `{address}` because of "
                           f"{', '.join(f'`{p}`' for p in paths)}, which comes from "
                           f"{', '.join(f'`{w}`' for w in waiting)}, not imported yet. This resolves once "
                           f"{'it is' if len(waiting) == 1 else 'they are'} imported.")
            options = [f"Resolve {', '.join(f'`{w}`' for w in waiting)} first (see its own entry, or pass its ID "
                       "with `--ids`), then run `rebuild` again."]
        else:
            consequence = (f"Applying destroys and recreates `{address}`"
                           + (f" because of {', '.join(f'`{p}`' for p in paths)}" if paths else "") + ".")
            options = ["Check whether the import matched the wrong object (compare the ID with the planned values).",
                       "If the provider can't read the argument back, set it in the rebuilt state to the configured "
                       "value, or add it to `lifecycle { ignore_changes }`.",
                       "Change the configuration to match the live value."]
        out.append(Decision("destroy" if acts == ["delete"] else "replace", address, consequence,
                            [{"address": address, "action": action_label(rc)}], options,
                            {"replace_paths": paths} if paths else {}))
    return out


def unconfirmed_matches(idx: PlanIndex, resolutions: dict) -> list[Decision]:
    out = []
    for address, r in sorted(resolutions.items()):
        if r.status not in ("needs_confirmation", "duplicate_id") or address not in idx.changes:
            continue
        cand = r.candidates[0] if r.candidates else ""
        if r.status == "needs_confirmation":
            consequence = (f"The only matching object, `{cand}`, matched on {r.note.removeprefix('matched on ')}, which "
                           "objects owned by something else can share, so it wasn't imported. Importing the wrong "
                           "object means a later apply changes it; leaving it out means applying creates a duplicate.")
        else:
            consequence = f"`{cand}` wasn't imported: {r.note}."
        out.append(Decision(
            r.status, address, consequence,
            [{"address": address, "action": action_label(idx.changes[address])}],
            [
                f"Describe `{cand}` and compare it with the planned values (parent IDs, name, creation time, the "
                f"Terraform user agent in CloudTrail). If it is this resource, pass `{address} {cand}` with `--ids`.",
                "If it belongs to something else, find the right object and pass it with `--ids`.",
            ],
            {"candidate": cand, "matched_on": r.note},
        ))
    return out


def collect(final: dict, local: dict, variables: dict, sentinels: dict[str, str],
            resolutions: dict | None = None, locals_: dict | None = None) -> list[Decision]:
    idx = PlanIndex.load(final, locals_=locals_)
    return (unconfirmed_matches(idx, resolutions or {}) + unrecoverable_local(idx)
            + unrecovered_values(idx, local, variables, sentinels) + credential_rotations(idx, local, variables)
            + replacements(idx))


_BLOCK = re.compile(r'^(resource|data|module) "([^"]+)"(?: "([^"]+)")?')
BLOCKING = ("Invalid for_each argument", "Invalid count argument")


def plan_blocked(diags, static=None) -> list[Decision]:
    """`static`, if given, is `(graph, dir_map, root)` from `staticgraph.build_graph` /
    `hcl_locals.module_dir_map`: used to chase a blocking dependency down to a real, importable
    resource when Terraform's own diagnostic doesn't name one, or names a data source."""
    out = []
    for d in diags:
        if d.summary not in BLOCKING:
            continue
        m = _BLOCK.match(d.context or "")
        if m and m.group(1) == "module":
            where = f"module.{m.group(2)}"
        elif m:
            where = ("data." if m.group(1) == "data" else "") + f"{m.group(2)}.{m.group(3)}"
        else:
            where = d.address or "?"
        arg = "for_each" if "for_each" in d.summary else "count"
        deps = sorted({_resource_of(t) for t in d.unknown_refs})
        static_deps: set[str] = set()
        if static is not None and m and m.group(1) in ("resource", "data"):
            from .staticgraph import seed_candidates

            graph, dir_map, root = static
            static_deps = seed_candidates(graph, dir_map, root, d.filename, where)
        all_deps = sorted(set(deps) | static_deps)
        dep_txt = ", ".join(f"`{x}`" for x in (deps or sorted(static_deps))) or "another resource"
        out.append(Decision(
            "plan_blocked", where,
            f"The configuration doesn't plan against empty state: the `{arg}` of `{where}` depends on {dep_txt}, "
            "which isn't known until it is in state, so terrafound can't list what to import.",
            [],
            [
                f"Pass the IDs of {dep_txt} with `--ids` (or old logs/state with `--from`); terrafound imports those "
                "first and plans again.",
                f"Temporarily hardcode the `{arg}` keys in the configuration for the rebuild, then revert.",
            ],
            {"error": d.summary, "file": f"{d.filename}:{d.line}" if d.filename else None, "depends_on": all_deps},
        ))
    return out


def _resource_of(traversal: str) -> str:
    """`aws_subnet.private["a"].id` -> `aws_subnet.private`; `module.net.ids` -> `module.net`."""
    parts = traversal.split(".")
    n = 3 if parts[0] == "data" else 2
    return ".".join(parts[:n]).split("[")[0]

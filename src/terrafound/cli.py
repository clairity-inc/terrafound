from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import signal
import sys
from pathlib import Path

from . import __version__, log
from . import addr as A
from . import preflight
from .commit import commit
from .decisions import EXIT_DECISIONS, collect, plan_blocked
from .hcl_locals import locals_index, module_dir_map
from .harvest import Harvested, load_sources, parse_overrides
from .localvals import patch_inputs, drop_leftover_sentinels, is_sentinel, recover
from .plan import PlanIndex
from .report import summarize, write
from .resolve import FAILED, RESOLVED, Resolution, reject_duplicates, resolve
from .rules import RECOVERABLE_LOCAL, Ctx, shown_id
from .staticgraph import build_graph
from .tf import Terraform, TerraformError


def _var_args(ns: argparse.Namespace) -> list[str]:
    out = []
    for f in ns.var_file or []:
        out.append(f"-var-file={Path(f).resolve()}")
    for v in ns.var or []:
        out.append(f"-var={v}")
    return out


def cmd_rebuild(ns: argparse.Namespace) -> int:
    root = Path(ns.dir).resolve()
    out = Path(ns.out or (Path.cwd() / "terrafound-out" / root.name)).resolve()
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    for f in out.iterdir():
        if f.is_file():
            f.chmod(0o600)
    tf = Terraform(root=root, workdir=out, binary=ns.tf, var_args=_var_args(ns), parallelism=ns.parallelism,
                   import_only=ns.import_only, workspace=ns.workspace)

    atexit.register(tf.cleanup)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: sys.exit(130))

    aws = None
    account = None
    if not ns.no_aws:
        from .aws import Aws, BotoCoreError, ClientError, describe_error

        try:
            aws = Aws(profile=ns.profile, default_region=ns.region)
            account = aws.identity()
        except (BotoCoreError, ClientError) as e:
            log.warn(f"can't call AWS STS ({describe_error(e)}). Check credentials, --profile and --region, or pass --no-aws.")
            return 2
        log.info(f"AWS account {account[0]} ({aws.default_region})")
        if ns.profile:
            tf.extra_env["AWS_PROFILE"] = ns.profile
    if ns.region:
        tf.extra_env.setdefault("AWS_REGION", ns.region)

    ctx = Ctx(account_id=account[0] if account else None, partition=account[1] if account else "aws", region=ns.region)
    harvested, _ = load_sources([Path(p) for p in ns.source or []], ctx)
    for p in ns.ids or []:
        harvested.update(parse_overrides(Path(p)))
    if harvested:
        log.info(f"harvested {len(harvested)} address/ID pairs from {len(ns.source or []) + len(ns.ids or [])} files")

    findings = preflight.check(root, ns.workspace)
    if any(f.fatal for f in findings):
        md = write(out, summarize({}), {}, {}, {}, {}, ns.tf, blocked=findings, state_path=tf.state_path, notes=_notes(tf))
        log.warn(f"{sum(f.fatal for f in findings)} problem(s) in the configuration stop the run before init; see {md}")
        return preflight.EXIT_BLOCKED
    tf.init()
    local_refs = locals_index(tf.root, tf.workdir / "tf-data")
    dir_map = module_dir_map(tf.root, tf.workdir / "tf-data")
    static_graph = (build_graph(dir_map), dir_map, tf.root)
    drop_leftover_sentinels(tf)
    var_sentinels, plan_err = ({}, None) if ns.no_probe_vars else _sentinel_missing_vars(tf, out)
    resolutions: dict[str, Resolution] = {}
    sources: dict[str, str] = {}
    imported: dict[str, str] = {}
    rejected: dict[str, set[str]] = {}
    failures: dict[str, str] = {}
    attempted = 0
    idx: PlanIndex | None = None

    for rnd in range(1, ns.rounds + 1):
        log.info(f"round {rnd}: planning against current state")
        planfile = out / f"round{rnd}.tfplan"
        try:
            if plan_err is not None:
                e, plan_err = plan_err, None
                raise e
            tf.plan(planfile)
        except TerraformError as e:
            if rnd > 1:
                log.warn(str(e))
                break
            blocked = _first_plan(tf, planfile, e, harvested, imported, sources, static_graph)
            if blocked is None:
                pass
            elif blocked:
                write(out, summarize({}), resolutions, {}, imported, sources, ns.tf, {}, blocked,
                      blocked=findings, state_path=tf.state_path, notes=_notes(tf))
                log.warn(f"the configuration doesn't plan against empty state; see {out / 'report.md'}")
                return EXIT_DECISIONS
            else:
                return 2
        idx = PlanIndex.load(tf.show(planfile), default_region=aws.default_region if aws else ns.region, locals_=local_refs)
        tf.root_outputs = sorted(((idx.raw.get("configuration") or {}).get("root_module") or {}).get("outputs") or {})

        others = None
        if not ns.no_other_lookups:
            from .other import Others

            others = Others(idx.raw.get("variables"), (idx.raw.get("configuration") or {}).get("provider_config"))
        in_state = tf.state_addresses()
        pending = idx.pending(in_state)
        cfg_imports = {a: i for a, i in idx.config_imports().items()
                       if a not in in_state and i not in rejected.get(a, set())}
        if not pending and not cfg_imports:
            log.info("nothing left to import")
            break
        res = resolve(pending, idx, harvested, account, aws=aws, others=others, rejected=rejected)
        reject_duplicates(res, imported, {a: r.scope for a, r in resolutions.items()})
        for r in res:
            if r.status != RESOLVED and r.address in failures:
                r.status, r.note = FAILED, failures[r.address]
            resolutions[r.address] = r
        todo = {r.address: r.id for r in res if r.status == RESOLVED and r.id}
        for r in res:
            if r.status == RESOLVED:
                sources[r.address] = r.source
        for a, i in cfg_imports.items():
            todo[a] = i
            sources[a] = "config-import-block"
        counts: dict[str, int] = {}
        for r in res:
            counts[r.status] = counts.get(r.status, 0) + 1
        log.info(f"round {rnd}: {len(pending)} to place; " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
        if ns.dry_run:
            from .commit import write_imports

            write_imports(tf, todo)
            (out / "imports.tf").write_text(tf.imports_path.read_text())
            tf.imports_path.unlink()
            (out / "resolutions.json").write_text(json.dumps([r.to_json() for r in res], indent=2))
            log.info(f"dry run: wrote {out / 'imports.tf'} and {out / 'resolutions.json'}")
            return 0
        if not todo:
            break
        result = commit(tf, todo, in_config=set(cfg_imports))
        attempted += len(todo)
        imported.update(result.imported)
        from .stateonly import patch

        patch(tf, {p.address: p for p in pending}, set(result.imported))
        for p in pending:
            if p.type in RECOVERABLE_LOCAL and p.address in result.imported:
                patch_inputs(tf, p)
        for a, why in result.failed.items():
            rejected.setdefault(a, set()).add(todo[a])
            failures[a] = f"{shown_id(A.parse(a).type, todo[a])!r}: {why}"
            r = resolutions.get(a)
            if r:
                r.status, r.note = FAILED, failures[a]
        log.info(f"round {rnd}: imported {len(result.imported)}, failed {len(result.failed)}")
        if not result.imported and not result.failed:
            break

    local: dict = {}
    if idx is not None and not ns.skip_local_values:
        idx = PlanIndex.load(_plan(tf, out / "pre-local.tfplan") or idx.raw, default_region=idx.default_region,
                             locals_=local_refs)
        locals_ = [p for p in idx.pending(tf.state_addresses()) if p.type in RECOVERABLE_LOCAL]
        if locals_:
            log.info(f"recovering {len(locals_)} local-only values (random_*) from their consumers")
            local = recover(tf, locals_, {a: h.id for a, h in harvested.items() if any(p.address == a for p in locals_)})
            for a, (rid, note) in local.items():
                if rid:
                    imported[a] = rid
                    sources[a] = "consumer-probe"
                elif a in resolutions:
                    resolutions[a].note = f"not recovered: {note}"
    local = _remember_local_values(tf, out, local, imported, sources)

    var_report: dict = {}
    if var_sentinels:
        var_report = _recover_vars(tf, out, var_sentinels)

    final = _plan(tf, out / "final.tfplan")
    if final is not None and _patch_from_plan(tf, final):
        final = _plan(tf, out / "final.tfplan")
    if final is None:
        log.warn("final plan failed; state is still written")
        return 1
    summary = summarize(final)
    decisions = collect(final, local, var_report, var_sentinels, resolutions, local_refs)
    md = write(out, summary, resolutions, local, imported, sources, ns.tf, var_report, decisions, tf.state_edits,
               blocked=findings, state_path=tf.state_path, notes=_notes(tf))
    fp = {k: len(v) for k, v in summary.items()}
    n_open = sum(d.open for d in decisions)
    log.info(f"done: {len(imported)} imported; final plan {fp['create']} create, {fp['update']} update, "
             f"{fp['replace']} replace, {fp['delete']} destroy; {n_open} decision{'' if n_open == 1 else 's'} open. "
             f"Report: {md}")
    if attempted and not imported:
        log.warn(f"all {attempted} imports failed; see the import_failed entries in {md}")
        return EXIT_NOTHING_IMPORTED
    if findings:
        log.warn(f"{len(findings)} blocked item(s) in the report need attention")
        return preflight.EXIT_BLOCKED
    if n_open:
        return EXIT_DECISIONS
    return 0 if not (fp["replace"] or fp["delete"]) else 3


LOCAL_RECORD = "local_values.json"


def _remember_local_values(tf: Terraform, out: Path, local: dict, imported: dict[str, str],
                           sources: dict[str, str]) -> dict:
    """random_* values known to be current: recovered from consumers in this or an earlier run, or
    passed with --ids/--from. The record (addresses and how, never values) lets a resumed run
    still treat them as known."""
    path = out / LOCAL_RECORD
    try:
        record = json.loads(path.read_text())
    except (OSError, ValueError):
        record = {}
    for a, (rid, note) in local.items():
        if rid:
            record[a] = note
    for a in imported:
        pa = A.try_parse(a)
        if pa and pa.type in RECOVERABLE_LOCAL and a not in local and not sources.get(a, "").startswith("consumer"):
            record.setdefault(a, f"from {sources.get(a) or 'an earlier run'}")
    in_state = tf.state_addresses()
    record = {a: n for a, n in record.items() if a in in_state}
    path.write_text(json.dumps(record, indent=2, sort_keys=True))
    merged = dict(local)
    for a, note in record.items():
        if not (merged.get(a) or (None,))[0]:
            merged[a] = ("(known)", note if a in local or a in imported else f"{note} (earlier run)")
    return merged


def _patch_from_plan(tf: Terraform, plan: dict) -> int:
    """Apply the state-only and tags patches to every in-place update in `plan`, whatever imported the
    resource (an earlier run, --ids, the import fallback). Returns how many arguments changed."""
    from .plan import Pending
    from .stateonly import patch

    pendings = {}
    for rc in plan.get("resource_changes", []):
        ch = rc.get("change") or {}
        pa = A.try_parse(rc.get("address", ""))
        if rc.get("mode") != "managed" or ch.get("actions") != ["update"] or pa is None:
            continue
        pendings[rc["address"]] = Pending(rc["address"], pa, rc["type"], rc.get("provider_name", ""),
                                          ch.get("after") or {}, ch.get("after_unknown") or {}, None, None)
    return patch(tf, pendings, set(pendings)) if pendings else 0


def _notes(tf: Terraform) -> list[str]:
    if tf.had_lockfile:
        return []
    return ["The root module has no `.terraform.lock.hcl`, so `init` used the newest provider versions the "
            "configuration allows. They can differ from the versions that wrote the old state, and the plan can show "
            "differences because of that. terrafound removed the lock file `init` created in the root module; a copy "
            f"is in `{tf.workdir / '.terraform.lock.hcl'}`."]


def _first_plan(tf: Terraform, planfile: Path, err: TerraformError, harvested: dict[str, Harvested],
                imported: dict[str, str], sources: dict[str, str], static: tuple | None = None) -> list | None:
    """Handle a failed first plan. Returns None once the plan succeeds, plan_blocked decisions if
    for_each/count keys depend on unknown values, or [] for any other error."""
    blocked = plan_blocked(err.diagnostics, static=static)
    if not blocked:
        log.warn(str(err))
        log.warn("the configuration has to plan before terrafound can enumerate it; fix the errors above "
                 "(missing -var/-var-file values, provider credentials) and retry")
        return []
    deps = {x for b in blocked for x in b.detail["depends_on"]}
    seeds = {a: h.id for a, h in harvested.items()
             if (pa := A.try_parse(a)) and pa.mode == "managed" and pa.config_key in deps}
    if not seeds:
        return blocked
    log.info(f"plan is blocked on {', '.join(sorted(deps))}; importing {len(seeds)} known IDs for it first")
    res = commit(tf, seeds)
    for a, rid in res.imported.items():
        imported[a] = rid
        sources[a] = harvested[a].source
    try:
        tf.plan(planfile)
        return None
    except TerraformError as e:
        return plan_blocked(e.diagnostics, static=static) or _first_plan(tf, planfile, e, {}, imported, sources, static)


EXIT_NOTHING_IMPORTED = 5

_MISSING_VAR = re.compile(r'variable "([^"]+)"')


def _sentinel_missing_vars(tf: Terraform, out: Path) -> tuple[dict[str, str], TerraformError | None]:
    """Required root variables with no value (typically HCP Terraform workspace variables that are
    gone with the workspace) get a sentinel value, so the plan runs and the real value can be read
    back later from whatever resource it was written to. Also returns the plan error, if the plan
    fails for any other reason."""
    sentinels: dict[str, str] = {}
    err = None
    for _ in range(3):
        try:
            tf.plan(out / "vars-check.tfplan", refresh=False)
            err = None
            break
        except TerraformError as e:
            err = e
            missing = [m.group(1) for d in e.diagnostics if "No value for required variable" in d.summary
                       for m in [_MISSING_VAR.search(d.detail)] if m]
            if not missing:
                break
            for name in missing:
                if name in sentinels:
                    continue
                sentinels[name] = f"TFNDVAR{len(sentinels):02d}" + re.sub(r"[^A-Za-z0-9]", "", name)[:24]
                tf.var_args.append(f"-var={name}={sentinels[name]}")
    if sentinels:
        log.info(f"{len(sentinels)} required variables have no value; probing for them: {', '.join(sorted(sentinels))}")
    return sentinels, err


def _recover_vars(tf: Terraform, out: Path, sentinels: dict[str, str]) -> dict:
    from .localvals import scan

    plan = _plan(tf, out / "vars-probe.tfplan") or {}
    hits = scan(plan, sentinels)
    recovered: dict[str, str] = {}
    report: dict[str, dict] = {}
    for name in sorted(sentinels):
        vals = hits.get(name, {})
        if len(vals) == 1:
            val, where = next(iter(vals.items()))
            recovered[name] = val
            report[name] = {"recovered": True, "from": sorted(where)}
        else:
            report[name] = {"recovered": False, "note": "no readable resource holds this value" if not vals
                            else f"resources disagree ({len(vals)} different values)"}
    if recovered:
        path = out / "recovered.tfvars.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(recovered, f, indent=2)
        tf.var_args = [a for a in tf.var_args if not any(a == f"-var={n}={sentinels[n]}" for n in recovered)]
        tf.var_args.append(f"-var-file={path}")
        log.info(f"recovered {len(recovered)}/{len(sentinels)} variables into {path} (contains secrets)")
    return report


def _plan(tf: Terraform, planfile: Path) -> dict | None:
    try:
        tf.plan(planfile)
        return tf.show(planfile)
    except TerraformError as e:
        log.warn(str(e))
        return None


def cmd_harvest(ns: argparse.Namespace) -> int:
    ids, _ = load_sources([Path(p) for p in ns.files], Ctx(account_id=ns.account))
    out = {a: {"id": h.id if ns.show_secrets else shown_id(A.parse(a).type, h.id), "source": h.source}
           for a, h in sorted(ids.items())}
    json.dump(out, sys.stdout, indent=2)
    print()
    return 0


def cmd_push(ns: argparse.Namespace) -> int:
    from .aws import Aws

    if not ns.url.startswith("s3://"):
        raise SystemExit("terrafound: destination must be s3://bucket/key")
    bucket, _, key = ns.url[5:].partition("/")
    if not bucket or not key:
        raise SystemExit("terrafound: destination must be s3://bucket/key")
    state = json.loads(Path(ns.state).read_text())
    if state.get("version") != 4 or "lineage" not in state:
        raise SystemExit("terrafound: not a terraform state file (version 4)")
    from .tf import state_instances

    probes = [a for a, (r, i) in state_instances(state).items() if is_sentinel(r["type"], i.get("attributes") or {})]
    var_probes = sorted(set(re.findall(r"TFNDVAR\d\d\w*", Path(ns.state).read_text())))
    if (probes or var_probes) and not ns.force:
        raise SystemExit("terrafound: this state still contains terrafound probe values ("
                         + ", ".join(probes + var_probes) + "); run `terrafound rebuild` again to clean it up, "
                         "or pass --force if they are real values")
    s3 = Aws(profile=ns.profile, default_region=ns.region).client("s3")
    body = Path(ns.state).read_bytes()
    kw = {"Bucket": bucket, "Key": key, "Body": body, "ContentType": "application/json"}
    if ns.kms_key_id:
        kw |= {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": ns.kms_key_id}
    else:
        kw["ServerSideEncryption"] = "AES256"
    if not ns.force:
        kw["IfNoneMatch"] = "*"
    try:
        s3.put_object(**kw)
    except Exception as e:  # noqa: BLE001
        if "PreconditionFailed" in str(e):
            raise SystemExit(f"terrafound: s3://{bucket}/{key} already exists; pass --force to overwrite it") from e
        raise
    log.info(f"wrote s3://{bucket}/{key} ({len(state.get('resources', []))} resources)")
    print(
        "terraform {\n"
        '  backend "s3" {\n'
        f'    bucket       = "{bucket}"\n'
        f'    key          = "{key}"\n'
        f'    region       = "{ns.region or os.environ.get("AWS_REGION", "us-east-1")}"\n'
        "    encrypt      = true\n"
        "    use_lockfile = true\n"
        "  }\n"
        "}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="terrafound", description="Rebuild lost Terraform state from code and the cloud.")
    ap.add_argument("--version", action="version", version=f"terrafound {__version__}")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("rebuild", help="rebuild state for a root module into a local scratch state file")
    r.add_argument("dir", help="root module directory (where you'd run terraform plan)")
    r.add_argument("--tf", default=os.environ.get("TERRAFOUND_TF", "terraform"), help="terraform or tofu (default: terraform)")
    r.add_argument("--out", help="output directory (default: ./terrafound-out/<dir name>)")
    r.add_argument("--var-file", action="append")
    r.add_argument("--var", action="append", help="name=value, like terraform -var")
    r.add_argument("--from", dest="source", action="append", metavar="FILE",
                   help="old plan/apply logs, old state files, or `show -json` plan files to harvest IDs from")
    r.add_argument("--ids", action="append", metavar="FILE", help="manual `address id` pairs (or JSON), highest priority")
    r.add_argument("--profile", help="AWS profile for lookups and for terraform")
    r.add_argument("--region", help="default AWS region")
    r.add_argument("--no-aws", action="store_true", help="skip AWS lookups")
    r.add_argument("--no-other-lookups", action="store_true", help="skip Datadog/Vercel lookups")
    r.add_argument("--no-probe-vars", action="store_true", help="fail on missing required variables instead of probing for them")
    r.add_argument("--skip-local-values", action="store_true", help="don't probe for random_* values")
    r.add_argument("--rounds", type=int, default=6)
    r.add_argument("--parallelism", type=int, default=20)
    r.add_argument("--workspace", metavar="NAME",
                   help="workspace name, for configurations that use terraform.workspace")
    r.add_argument("--import-only", action="store_true",
                   help="write state only with `terraform import`, never from plan files (slower)")
    r.add_argument("--dry-run", action="store_true", help="resolve one round and write imports.tf, without importing")
    r.set_defaults(fn=cmd_rebuild)

    h = sub.add_parser("harvest", help="print address -> ID pairs found in logs, state or plan files")
    h.add_argument("files", nargs="+")
    h.add_argument("--account", help="AWS account ID, for rules that build ARNs")
    h.add_argument("--show-secrets", action="store_true", help="print random_password/random_string values")
    h.set_defaults(fn=cmd_harvest)

    p = sub.add_parser("push", help="upload a rebuilt state file to S3 (refuses to overwrite)")
    p.add_argument("state")
    p.add_argument("url", help="s3://bucket/key")
    p.add_argument("--profile")
    p.add_argument("--region")
    p.add_argument("--kms-key-id")
    p.add_argument("--force", action="store_true", help="overwrite an existing object; skip the probe-value check")
    p.set_defaults(fn=cmd_push)

    ns = ap.parse_args(argv)
    # State, plan files and recovered variables hold secrets.
    os.umask(0o077)
    log.VERBOSE = ns.verbose
    return ns.fn(ns)


if __name__ == "__main__":
    sys.exit(main())

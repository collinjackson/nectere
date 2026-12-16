#!/usr/bin/env python3
"""Refresh conformance/nexus-openapi.json and log what changed in conformance/CONTRACT-CHANGES.md.

Nexus serves its API contract at https://api.nexus.inc/v1/openapi.json but does not keep its history
anywhere public, and its `info.version` does not move when operations are added. This script keeps
that history here: each refresh that changes the contract becomes one dated entry naming the
sha256 of the served bytes and every operation added, removed or changed, by area.

    tools/refresh_contract.py                      # fetch the served contract
    tools/refresh_contract.py --from FILE --date D --source TEXT   # record a copy from elsewhere

Exit status: 0 when the contract changed (files rewritten), 3 when it is unchanged.
"""

import argparse
import datetime
import hashlib
import json
import pathlib
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "conformance" / "nexus-openapi.json"
CHANGES = ROOT / "conformance" / "CONTRACT-CHANGES.md"
SCOPE = ROOT / "conformance" / "scope.json"
URL = "https://api.nexus.inc/v1/openapi.json"
METHODS = ("get", "post", "put", "patch", "delete")
HEADER = """# Contract changes

The history of the Nexus API contract, which Nexus serves at <{url}> without a public history.
`tools/refresh_contract.py` writes one entry per change, newest first; `contract-watch.yml` runs it
daily. Core areas (`scope.json`) are listed in full; other areas are counted. An operation is\n\"changed\" when its own text changed; a change to a shared schema is listed once under the schemas.

""".format(url=URL)


def operations(spec):
    ops = {}
    for path, item in spec.get("paths", {}).items():
        for method, op in item.items():
            if method in METHODS:
                ops[f"{method.upper()} {path}"] = op
    return ops


def area(op):
    tag = (op.get("tags") or ["(untagged)"])[0]
    return tag.removeprefix("Nexus Gateway › ") if tag != "Nexus Gateway" else tag


def referenced_schemas(op, spec, seen=None):
    """Names of the components an operation reaches, so a changed schema shows up as a changed operation."""
    seen = set() if seen is None else seen
    stack = [op]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/components/"):
                if ref not in seen:
                    seen.add(ref)
                    _, _, kind, name = ref.split("/", 3)
                    stack.append(spec.get("components", {}).get(kind, {}).get(name))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return seen


def diff(old, new):
    a, b = operations(old), operations(new)
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    changed = sorted(k for k in set(a) & set(b) if json.dumps(a[k], sort_keys=True) != json.dumps(b[k], sort_keys=True))
    return [("Added", added, b), ("Removed", removed, a), ("Changed", changed, b)]


def changed_schemas(old, new):
    """Shared components that changed, each with how many core operations reach it."""
    core = core_areas()
    oc, nc = old.get("components", {}), new.get("components", {})
    names = []
    for kind in sorted(set(oc) | set(nc)):
        for name in sorted(set(oc.get(kind, {})) & set(nc.get(kind, {}))):
            if json.dumps(oc[kind][name], sort_keys=True) != json.dumps(nc[kind][name], sort_keys=True):
                names.append(f"#/components/{kind}/{name}")
    ops = operations(new)
    reach = {n: 0 for n in names}
    for op in ops.values():
        if area(op) in core:
            refs = referenced_schemas(op, new)
            for n in names:
                if n in refs:
                    reach[n] += 1
    return [(n.rsplit("/", 1)[1], reach[n]) for n in names]


def core_areas():
    return {t.removeprefix("Nexus Gateway › ") for t in json.loads(SCOPE.read_text())["core"]}


def entry(date, source, digest, old, new):
    core = core_areas()
    lines = [f"## {date}", "", f"- Source: {source}", f"- sha256: `{digest}`",
             f"- `info.version`: {old.get('info', {}).get('version')} → {new.get('info', {}).get('version')}",
             f"- Operations: {len(operations(old))} → {len(operations(new))}", ""]
    for label, keys, ops in diff(old, new):
        if not keys:
            continue
        in_core = [k for k in keys if area(ops[k]) in core]
        other = {}
        for k in keys:
            if area(ops[k]) not in core:
                other[area(ops[k])] = other.get(area(ops[k]), 0) + 1
        lines.append(f"### {label}: {len(keys)}")
        lines.append("")
        for k in in_core:
            summary = (ops[k].get("summary") or "").split(". ")[0].strip().rstrip(".")
            lines.append(f"- **{area(ops[k])}** `{k}`" + (f": {summary}" if summary else ""))
        if other:
            lines.append("- Other areas: " + ", ".join(f"{name} {n}" for name, n in sorted(other.items(), key=lambda x: (-x[1], x[0]))))
        lines.append("")
    schemas = changed_schemas(old, new)
    if schemas:
        lines.append(f"### Changed shared schemas: {len(schemas)}")
        lines.append("")
        core_hit = [f"`{n}` ({k})" for n, k in schemas if k]
        if core_hit:
            lines.append("- Reached by core operations (count): " + ", ".join(core_hit))
        rest = len([1 for _, k in schemas if not k])
        if rest:
            lines.append(f"- Others: {rest}")
        lines.append("")
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--from", dest="src", help="read the contract from this file instead of fetching it")
    p.add_argument("--date", help="the entry's date (default: today, UTC)")
    p.add_argument("--source", help="where the copy came from (default: the URL, or the file)")
    args = p.parse_args()

    if args.src:
        raw = pathlib.Path(args.src).read_bytes()
    else:
        req = urllib.request.Request(URL, headers={"User-Agent": "nectere-contract-watch"})
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
    new = json.loads(raw)
    old = json.loads(CONTRACT.read_text()) if CONTRACT.exists() else {}
    if json.dumps(old, sort_keys=True) == json.dumps(new, sort_keys=True):
        print("contract unchanged")
        return 3

    date = args.date or datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    source = args.source or (f"<{URL}>" if not args.src else f"`{args.src}`")
    digest = hashlib.sha256(raw).hexdigest()
    text = entry(date, source, digest, old, new)

    body = CHANGES.read_text().removeprefix(HEADER) if CHANGES.exists() else ""
    CHANGES.write_text(HEADER + text + ("\n" + body if body else ""))
    # Pretty-printed in the served key order, so each refresh is a readable git diff.
    CONTRACT.write_text(json.dumps(new, indent=2, ensure_ascii=False) + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

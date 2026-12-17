#!/usr/bin/env python3
"""Verify 100% command & item-type parity between upstream microsoft/fabric-cli and streamline-fab.

Usage:
    python3 scripts/check-upstream-parity.py --upstream /tmp/fabric-cli-v1.9.0 [--repo .]
"""

import argparse
import ast
import json
import pathlib
import re
import sys


def extract_upstream_item_types(upstream_root: pathlib.Path) -> set[str]:
    types_py = upstream_root / "src" / "fabric_cli" / "core" / "fab_types.py"
    tree = ast.parse(types_py.read_text(encoding="utf-8"))
    items: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "ItemType":
            for stmt in node.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and isinstance(stmt.value, ast.Constant)
                    and isinstance(stmt.value.value, str)
                ):
                    items.add(stmt.value.value)
    return items


def extract_upstream_commands(upstream_root: pathlib.Path) -> set[str]:
    parsers_dir = upstream_root / "src" / "fabric_cli" / "parsers"
    cmds: set[str] = set()
    for p in sorted(parsers_dir.glob("fab_*_parser.py")):
        src = p.read_text(encoding="utf-8")
        for match in re.findall(r"add_parser\(\s*['\"]([a-zA-Z0-9_-]+)['\"]", src):
            cmds.add(match)
    return cmds


def extract_rust_item_types(repo_root: pathlib.Path) -> set[str]:
    types_rs = repo_root / "crates" / "streamline-fab-core" / "src" / "types.rs"
    src = types_rs.read_text(encoding="utf-8")
    return set(re.findall(r'canonical:\s*"([^"]+)"', src))


def extract_rust_commands(repo_root: pathlib.Path) -> set[str]:
    main_rs = repo_root / "crates" / "streamline-fab" / "src" / "main.rs"
    src = main_rs.read_text(encoding="utf-8")
    cmds: set[str] = set()
    # Match explicit #[command(name = "...")] overrides and enum variants
    for m in re.findall(r'#\[command\(name\s*=\s*"([^"]+)"\)\]', src):
        cmds.add(m.lower())
    for enum_name in (
        "Commands",
        "AuthCommands",
        "ConfigCommands",
        "JobCommands",
        "AclCommands",
        "LabelCommands",
        "TableCommands",
    ):
        block = re.search(rf"pub enum {enum_name}\s*\{{(.*?)\n\}}", src, re.S)
        if not block:
            continue
        for line in block.group(1).splitlines():
            s = line.strip()
            if s.startswith("//") or s.startswith("#") or not s:
                continue
            m = re.match(r"^([A-Z][A-Za-z0-9]+)\b", s)
            if m:
                variant = m.group(1)
                kebab = re.sub(r"(?<!^)(?=[A-Z])", "-", variant).lower()
                cmds.add(kebab)
                cmds.add(variant.lower())
    return cmds


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True, help="Path to microsoft/fabric-cli checkout")
    ap.add_argument("--repo", default=".", help="Path to streamline-fab checkout")
    ap.add_argument("--json", action="store_true", help="Output JSON report")
    args = ap.parse_args()

    upstream_root = pathlib.Path(args.upstream)
    repo_root = pathlib.Path(args.repo)

    up_items = extract_upstream_item_types(upstream_root)
    rs_items = extract_rust_item_types(repo_root)
    missing_items = sorted(up_items - rs_items)
    extra_items = sorted(rs_items - up_items)

    up_cmds = extract_upstream_commands(upstream_root)
    rs_cmds = extract_rust_commands(repo_root)
    missing_cmds = sorted(c for c in up_cmds if c.lower() not in rs_cmds)

    report = {
        "upstream_item_types": len(up_items),
        "rust_item_types": len(rs_items),
        "missing_item_types": missing_items,
        "extra_item_types": extra_items,
        "upstream_commands": len(up_cmds),
        "missing_commands": missing_cmds,
        "parity_ok": not missing_items and not missing_cmds,
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Item types : {len(rs_items)}/{len(up_items)} (missing: {missing_items})")
        print(f"Commands   : {len(up_cmds) - len(missing_cmds)}/{len(up_cmds)} (missing: {missing_cmds})")
        print(f"Parity OK  : {report['parity_ok']}")

    return 0 if report["parity_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

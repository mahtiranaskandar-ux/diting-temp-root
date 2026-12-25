#!/usr/bin/env python3
"""Sync the workflow_dispatch "App code branch" choices from remote branches.

GitHub Actions has no native dynamic dropdown for workflow_dispatch inputs, so
the two all-managers workflows keep a static `type: choice` list.  This script
enumerates every remote branch with `git ls-remote --heads origin` and rewrites
only the `workflow_dispatch.inputs.branch` block in each workflow, leaving
`workflow_call` (which must stay `type: string`) and all other inputs untouched.

Run after creating/deleting a branch (or let the sync workflow do it):

    python3 scripts/sync-branch-options.py
    python3 scripts/sync-branch-options.py --check   # exit 1 if stale
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = [
    ROOT / ".github" / "workflows" / "pipeline-all-managers.yml",
    ROOT / ".github" / "workflows" / "build-apk-all-managers.yml",
]
DEFAULT_PREF = "feat/multi-manager"


def git_remote_branches():
    out = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-remote", "--heads", "origin"],
        text=True,
    )
    branches = set()
    for line in out.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2 or not parts[1].startswith("refs/heads/"):
            continue
        name = parts[1][len("refs/heads/"):]
        if name:
            branches.add(name)
    if not branches:
        raise SystemExit("[-] git ls-remote returned no remote branches")
    return sorted(branches)


def unquote_yaml_scalar(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        inner = value[1:-1]
        if value[0] == "'":
            return inner.replace("''", "'")
        return inner
    return value


def quote_yaml_scalar(value):
    return "'" + value.replace("'", "''") + "'"


def leading_spaces(line):
    return len(line) - len(line.lstrip(" "))


def rewrite_workflow(text, branches, default_pref, path):
    lines = text.splitlines(keepends=True)
    n = len(lines)

    # Locate top-level `on:` (accept quoted spelling too).
    on_idx = None
    for i, line in enumerate(lines):
        raw = line.rstrip("\r\n")
        if raw in ("on:", '"on":', "'on':"):
            on_idx = i
            break
    if on_idx is None:
        raise SystemExit(f"[-] {path}: top-level on: block not found")

    # Locate `  workflow_dispatch:` inside on:.
    wd_idx = None
    for i in range(on_idx + 1, n):
        raw = lines[i].rstrip("\r\n")
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and leading_spaces(raw) == 0:
            break
        if re.match(r"^  workflow_dispatch:\s*$", raw):
            wd_idx = i
            break
    if wd_idx is None:
        raise SystemExit(f"[-] {path}: workflow_dispatch block not found")

    # Locate `    inputs:` under workflow_dispatch.
    inputs_idx = None
    for i in range(wd_idx + 1, n):
        raw = lines[i].rstrip("\r\n")
        stripped = raw.strip()
        indent = leading_spaces(raw)
        if stripped and not stripped.startswith("#") and indent <= 2:
            break
        if re.match(r"^    inputs:\s*$", raw):
            inputs_idx = i
            break
    if inputs_idx is None:
        raise SystemExit(f"[-] {path}: workflow_dispatch.inputs not found")

    # Locate `      branch:` under workflow_dispatch.inputs.
    branch_idx = None
    for i in range(inputs_idx + 1, n):
        raw = lines[i].rstrip("\r\n")
        stripped = raw.strip()
        indent = leading_spaces(raw)
        if stripped and not stripped.startswith("#") and indent <= 4:
            break
        if re.match(r"^      branch:\s*$", raw):
            branch_idx = i
            break
    if branch_idx is None:
        raise SystemExit(f"[-] {path}: workflow_dispatch.inputs.branch not found")

    # End of the branch input block.
    block_end = branch_idx + 1
    for i in range(branch_idx + 1, n):
        raw = lines[i].rstrip("\r\n")
        stripped = raw.strip()
        indent = leading_spaces(raw)
        if stripped and not stripped.startswith("#") and indent <= 6:
            block_end = i
            break
    else:
        block_end = n

    desc_line = None
    old_default = None
    for line in lines[branch_idx + 1:block_end]:
        raw = line.rstrip("\r\n")
        m = re.match(r"^        description:\s*(.*)$", raw)
        if m is not None and desc_line is None:
            desc_line = m.group(1).strip()
        m = re.match(r"^        default:\s*(.*)$", raw)
        if m is not None:
            old_default = unquote_yaml_scalar(m.group(1))
    if desc_line is None:
        desc_line = quote_yaml_scalar("App code branch")

    preferred = old_default or default_pref
    if preferred in branches:
        default_branch = preferred
    elif "main" in branches:
        default_branch = "main"
    else:
        default_branch = branches[0]

    new_block = [
        f"        description: {desc_line}\n",
        "        required: true\n",
        "        type: choice\n",
        f"        default: {quote_yaml_scalar(default_branch)}\n",
        "        options:\n",
    ]
    new_block.extend(
        f"          - {quote_yaml_scalar(branch)}\n" for branch in branches
    )
    lines[branch_idx + 1:block_end] = new_block
    return "".join(lines), default_branch


def check_structure(text, branches, path):
    """Small structural check for the rewritten workflow_dispatch block."""
    lines = text.splitlines()
    if "      branch:\n" in text and "        type: choice\n" not in text:
        raise SystemExit(f"[-] {path}: branch input was not converted to choice")
    opts = [line for line in lines if line.startswith("          - '")]
    # options under the branch block are the only 10-space list entries here
    rendered = [f"          - {quote_yaml_scalar(b)}" for b in branches]
    for line in rendered:
        if line not in opts:
            raise SystemExit(f"[-] {path}: missing branch option {line!r}")
    # Make sure a workflow_call branch input, when present, stays a string.
    for i, line in enumerate(lines):
        if line == "  workflow_call:":
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or lines[j].strip().startswith("#") or leading_spaces(lines[j]) > 2):
                if lines[j].strip() == "branch:" and leading_spaces(lines[j]) == 6:
                    k = j + 1
                    saw_string = False
                    while k < len(lines):
                        raw = lines[k]
                        if raw.strip() and not raw.lstrip().startswith("#") and leading_spaces(raw) <= 6:
                            break
                        if raw.strip() == "type: string":
                            saw_string = True
                            break
                        k += 1
                    if not saw_string:
                        raise SystemExit(f"[-] {path}: workflow_call branch is not type: string")
                j += 1
            break


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if any workflow is out of date")
    args = ap.parse_args()

    branches = git_remote_branches()
    changed = False
    for path in WORKFLOWS:
        if not path.exists():
            raise SystemExit(f"[-] missing workflow: {path}")
        old = path.read_text()
        new, default_branch = rewrite_workflow(
            old, branches, DEFAULT_PREF, path.relative_to(ROOT)
        )
        check_structure(new, branches, path.relative_to(ROOT))
        if new != old:
            changed = True
            if args.check:
                print(f"[!] {path.relative_to(ROOT)} is out of date")
            else:
                path.write_text(new)
                print(f"[+] {path.relative_to(ROOT)}: "
                      f"{len(branches)} branches, default={default_branch}")
        else:
            print(f"[=] {path.relative_to(ROOT)}: already up to date")
    if args.check and changed:
        raise SystemExit(1)
    return 0


if __name__ == "__main__":
    sys.exit(main())

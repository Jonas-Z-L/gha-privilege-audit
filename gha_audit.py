#!/usr/bin/env python3
"""gha_audit.py — audit GitHub Actions workflows for the mistakes AI assistants reproduce.

Usage:
    python3 gha_audit.py [path]            # default: .github/workflows
    python3 gha_audit.py .github/workflows --strict
    python3 gha_audit.py --json

Exit code: 1 if any CRITICAL/HIGH finding, else 0 (so CI / pre-commit can gate on it).
No dependencies, no network, read-only.
"""
import argparse
import json
import os
import re
import sys

UNTRUSTED_REF = re.compile(r"(head\.sha|head_ref|pull_request\.head|github\.head_ref)", re.I)
UNTRUSTED_CTX = re.compile(
    r"\$\{\{\s*[^}]*github\.(event\.(issue|pull_request|comment|review|commits|head_commit)"
    r"|head_ref)[^}]*\}\}", re.I)
PINNED_SHA = re.compile(r"@[0-9a-f]{40}$", re.I)
BRANCH_REF = re.compile(r"@(main|master|latest|v?\d+(\.\d+)*)$", re.I)
USES = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.I)
DANGEROUS_TRIGGERS = ("pull_request_target", "workflow_run", "issue_comment", "issues")


def yaml_files(root):
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, _, files in os.walk(root):
        for f in files:
            if f.endswith((".yml", ".yaml")):
                out.append(os.path.join(dirpath, f))
    return sorted(out)


def triggers(lines):
    """Return trigger names from the top-level `on:` block (best effort, no YAML dep)."""
    names = set()
    for i, line in enumerate(lines):
        if re.match(r"^on:\s*$", line):
            base = len(line) - len(line.lstrip())
            for nxt in lines[i + 1:]:
                if not nxt.strip() or nxt.lstrip().startswith("#"):
                    continue
                ind = len(nxt) - len(nxt.lstrip())
                if ind <= base and re.match(r"^\S", nxt):
                    break
                m = re.match(r"\s*(?:-\s*)?([A-Za-z_]+):?", nxt)
                if m:
                    names.add(m.group(1))
        m = re.match(r"^on:\s*\[(.+)\]", line)
        if m:
            for t in m.group(1).replace('"', "").replace("'", "").split(","):
                names.add(t.strip())
        m = re.match(r"^on:\s*([A-Za-z_]+)\s*$", line)
        if m:
            names.add(m.group(1))
    return names, names & set(DANGEROUS_TRIGGERS)


def has_top_permissions(lines):
    for line in lines:
        if re.match(r"^permissions:\s*(.*)$", line):
            return True, line.split(":", 1)[1].strip()
    return False, ""


def audit(path):
    findings = []

    def add(sev, rule, file, lineno, detail, fix):
        findings.append(dict(severity=sev, rule=rule, file=file, line=lineno,
                             detail=detail, fix=fix))

    for f in yaml_files(path):
        text = open(f, encoding="utf-8", errors="replace").read()
        lines = text.splitlines()
        names, dangerous = triggers(lines)
        has_perm, perm_val = has_top_permissions(lines)

        if has_perm and perm_val.replace(" ", "").lower() == "write-all":
            add("HIGH", "permissions-write-all", f, 1,
                "workflow grants write-all to GITHUB_TOKEN",
                "replace with `permissions: {}` at top level and add the minimum per job "
                "(e.g. `contents: read`, `pull-requests: write` only on the job that comments)")
        if not has_perm:
            add("HIGH", "permissions-missing", f, 1,
                "no top-level `permissions:` block: token inherits the repository default, "
                "which can be read/write to everything",
                "add `permissions: {}` (or `contents: read`) at the top, then widen per job only where needed")

        if dangerous:
            add("CRITICAL", "privileged-fork-trigger", f, 1,
                "triggered by %s: runs in the base repo with a write token and secrets, "
                "and any outside contributor can fire it" % ", ".join(sorted(dangerous)),
                "split into two workflows: an unprivileged `pull_request` job that runs the "
                "fork code, and a `workflow_run` job that only consumes its artifact")

        checkout_untrusted = False
        for i, line in enumerate(lines, 1):
            m = USES.match(line)
            if m:
                ref = m.group(1).strip()
                if not ref.startswith(("actions/", "github/")):
                    if BRANCH_REF.search(ref):
                        add("HIGH", "action-unpinned-branch", f, i,
                            "third-party action pinned to a mutable ref: %s" % ref,
                            "pin to the full 40-char commit SHA and keep the version in a comment")
                    elif not PINNED_SHA.search(ref):
                        add("HIGH", "action-unpinned-tag", f, i,
                            "third-party action pinned to a tag, not a commit SHA: %s" % ref,
                            "pin to the full 40-char commit SHA")
                if ref.startswith("actions/checkout"):
                    window = "\n".join(lines[i - 1:i + 6])
                    if UNTRUSTED_REF.search(window):
                        checkout_untrusted = True
                        if "persist-credentials" not in window:
                            add("MEDIUM", "checkout-persist-credentials", f, i,
                                "checks out untrusted ref with default persist-credentials: "
                                "the token stays on disk for later steps",
                                "set `persist-credentials: false` on this checkout step")

            if re.search(r"\$\{\{.*secrets\.", line) and re.search(r"(echo|set\s+-x|printf)", line):
                add("HIGH", "secret-in-log", f, i,
                    "secret is echoed or traced into the job log",
                    "never print secrets; use `add-mask` if a value must appear, "
                    "and drop `set -x` from steps that touch secrets")

            if UNTRUSTED_CTX.search(line) and re.search(r"(run:|script:|with:)", line):
                add("CRITICAL", "script-injection", f, i,
                    "attacker-controlled text is interpolated into the script body "
                    "(${{ }} is expanded before the shell runs it)",
                    "pass it through `env:` and reference `\"$VAR\"` in the script instead")

            if re.search(r"ACTIONS_STEP_DEBUG\s*:\s*true", line, re.I):
                add("MEDIUM", "step-debug-left-on", f, i,
                    "ACTIONS_STEP_DEBUG=true left in the workflow: prints every input and output",
                    "remove it; enable debug from the repo settings when you actually need it")

        if checkout_untrusted and dangerous:
            add("CRITICAL", "privileged-run-of-fork-code", f, 1,
                "a %s workflow checks out the PR head and then runs it with a write token"
                % "/".join(sorted(dangerous)),
                "remove the untrusted checkout from this workflow; if you need to build it, "
                "do it in a separate `pull_request` workflow with `permissions: {}`")

    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", default=".github/workflows")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="also fail on MEDIUM")
    a = ap.parse_args()

    if not os.path.exists(a.path):
        print("no workflows at %s (nothing to audit)" % a.path)
        return 0

    findings = audit(a.path)
    if a.json:
        print(json.dumps(findings, ensure_ascii=False, indent=2))
    else:
        if not findings:
            print("OK: no findings in %s" % a.path)
        for x in findings:
            print("[%s] %s:%d  %s" % (x["severity"], os.path.relpath(x["file"], a.path),
                                     x["line"], x["rule"]))
            print("        why : %s" % x["detail"])
            print("        fix : %s" % x["fix"])

    bad = [x for x in findings if x["severity"] in ("CRITICAL", "HIGH")]
    if a.strict:
        bad += [x for x in findings if x["severity"] == "MEDIUM"]
    print("\n%d finding(s): %d critical/high" % (len(findings), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

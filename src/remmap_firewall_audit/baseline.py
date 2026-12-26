"""Baselines, ignore files, and git PR diff filtering (--changed-since)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from . import __version__
from .rules import Finding


def finding_fingerprint(f: Finding) -> str:
    """Stable fingerprint independent of line-number shifts."""
    norm_target = f.target.replace("\\", "/")
    raw = f"{f.rule_id}|{norm_target}|{f.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def write_baseline(path: Path, findings: list[Finding]) -> None:
    entries = []
    seen: set[str] = set()
    for f in findings:
        fp = finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "target": f.target.replace("\\", "/"),
                "message": f.message,
            }
        )
    payload = {
        "tool": "remmap-firewall-audit",
        "version": __version__,
        "count": len(entries),
        "entries": entries,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"invalid baseline format in {path}")
    return {str(e["fingerprint"]) for e in data["entries"] if isinstance(e, dict) and "fingerprint" in e}


def filter_baseline(findings: list[Finding], baseline_fps: set[str]) -> tuple[list[Finding], int]:
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if finding_fingerprint(f) in baseline_fps:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def load_ignore_file(path: Path) -> list[dict[str, Any]]:
    """Load ignore directives from a plain-text or JSON file.

    Text format (one per line, '#' comments allowed):
      FW019                     -> ignore rule globally
      FW019:aws-sg.json         -> ignore rule when target path contains substring
      FW019:aws-sg.json:42      -> ignore rule at specific line in matching target
    """
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    entries: list[str] = []
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(text)
        if isinstance(data, dict) and isinstance(data.get("ignore"), list):
            entries = [str(x) for x in data["ignore"]]
        elif isinstance(data, list):
            entries = [str(x) for x in data]
        else:
            raise ValueError(f"invalid JSON ignore file: {path}")
    else:
        for line in text.splitlines():
            s = line.split("#", 1)[0].strip()
            if s:
                entries.append(s)

    rules: list[dict[str, Any]] = []
    for raw in entries:
        parts = raw.split(":")
        rid = parts[0].strip().upper()
        if not rid:
            continue
        substr = parts[1].strip().replace("\\", "/") if len(parts) >= 2 and parts[1].strip() else None
        lineno: int | None = None
        if len(parts) >= 3 and parts[2].strip().isdigit():
            lineno = int(parts[2].strip())
        rules.append({"rule_id": rid, "path_substr": substr, "line": lineno})
    return rules


def apply_ignore_rules(findings: list[Finding], ignore_rules: list[dict[str, Any]]) -> list[Finding]:
    if not ignore_rules:
        return findings
    kept: list[Finding] = []
    for f in findings:
        norm_target = f.target.replace("\\", "/")
        drop = False
        for ir in ignore_rules:
            if ir["rule_id"] != f.rule_id:
                continue
            if ir["path_substr"] is not None and ir["path_substr"] not in norm_target:
                continue
            if ir["line"] is not None and ir["line"] != f.line:
                continue
            drop = True
            break
        if not drop:
            kept.append(f)
    return kept


def git_changed_files(git_ref: str, cwd: Path | None = None) -> set[Path]:
    """Return resolved Paths of files added/copied/modified/renamed since git_ref."""
    repo_root_proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )
    if repo_root_proc.returncode != 0:
        raise RuntimeError(f"git rev-parse failed: {repo_root_proc.stderr.strip()}")
    repo_root = Path(repo_root_proc.stdout.strip()).resolve()

    diff_proc = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", git_ref],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if diff_proc.returncode != 0:
        raise RuntimeError(f"git diff failed for ref '{git_ref}': {diff_proc.stderr.strip()}")

    changed: set[Path] = set()
    for line in diff_proc.stdout.splitlines():
        s = line.strip()
        if s:
            changed.add((repo_root / s).resolve())
    return changed

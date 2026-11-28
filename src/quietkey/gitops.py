"""Git history purge on a mirror clone (SAFETY P5). Never touches the original repo.

Produces a rewritten mirror plus a PR description with verification evidence.
Pushing rewritten history to the real remote is a maintainer action the report
describes; quietkey does not force-push.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .fingerprint import fingerprint


class GitError(Exception):
    pass


def _git(*args: str, cwd: Path | None = None) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise GitError(f"git {' '.join(args[:2])} failed: {r.stderr.strip()[:200]}")
    return r.stdout


def filter_repo_cmd() -> list[str]:
    local = Path(sys.executable).parent / "git-filter-repo"
    if local.exists():
        return [str(local)]
    found = shutil.which("git-filter-repo")
    if found:
        return [found]
    raise GitError("git-filter-repo not installed (it is a project dependency; run make setup)")


def history_contains(repo: Path, values: list[str]) -> list[str]:
    """Fingerprints of values present anywhere in the repo's history."""
    log = _git("log", "--all", "-p", "--format=%H", cwd=repo)
    return [fingerprint(v) for v in values if v in log]


@dataclass
class PurgeResult:
    mirror: Path
    removed: list[str]  # fingerprints
    still_present: list[str]
    commits_rewritten: int


def mirror_purge(repo: Path, out_dir: Path, values: list[str]) -> PurgeResult:
    # Absolute paths: filter-repo runs with cwd=out_dir, so relative paths would resolve wrongly.
    repo, out_dir = Path(repo).resolve(), Path(out_dir).resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    _git("clone", "--quiet", "--mirror", str(repo), str(out_dir))
    before = int(_git("rev-list", "--all", "--count", cwd=out_dir).strip() or 0)

    replacements = out_dir.parent / f"{out_dir.name}.replacements"
    replacements.write_text("".join(f"{v}==>***REMOVED:{fingerprint(v)}***\n" for v in values))
    try:
        r = subprocess.run(
            [*filter_repo_cmd(), "--replace-text", str(replacements), "--force", "--quiet"],
            cwd=out_dir, capture_output=True, text=True, timeout=120,
        )
    finally:
        replacements.unlink(missing_ok=True)  # the replacements file holds secret values
    if r.returncode != 0:
        raise GitError(f"filter-repo failed: {r.stderr.strip()[:200]}")

    present = history_contains(out_dir, values)
    removed = [fingerprint(v) for v in values if fingerprint(v) not in present]
    return PurgeResult(out_dir, removed, present, before)

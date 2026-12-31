"""What did this change introduce? Compare a head scan with a baseline scan by fingerprint.

Fingerprints are the stable defect identity from correlation (`core.correlation.fingerprint`), so a finding
that merely moved lines or was reported by a different tool set still counts as the same one.

A fingerprint includes the file's path, so moving a file would turn every old finding in it into a new
one. Given the renames Git detected, a finding in a moved file is also looked up under the file's old
path: it is existing only if the base scan had that same defect there.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from core.correlation import fingerprint
from core.models import finding_from_dict

MAX_SCAN_BYTES = 200 * 1024 * 1024


@dataclass
class Scan:
    findings: list[dict[str, Any]]
    tool_status: dict[str, dict[str, Any]]
    raw_findings: int = 0
    unique_findings: int = 0
    dedup_rate: float = 0.0
    ignored: int = 0


@dataclass
class Comparison:
    head: Scan
    new: list[dict[str, Any]] = field(default_factory=list)
    existing: int = 0
    moved: int = 0  # how many of the existing ones are in a file this change renamed
    fixed: int = 0
    baseline_available: bool = False
    baseline_incomplete: bool = False  # a base scan was given but a scanner failed in it

    def gate_set(self) -> list[dict[str, Any]]:
        """Findings the failure threshold applies to: what the change introduced, or everything if
        there is no baseline to compare with."""
        return self.new if self.baseline_available else self.head.findings


def load_scan(path: Path) -> Scan:
    """Read `sekurova scan --format json` output. Raises ValueError with a readable message."""
    if path.stat().st_size > MAX_SCAN_BYTES:
        raise ValueError(f"{path.name} is too large")
    try:
        doc = json.loads(path.read_text("utf-8"))
        findings = doc["findings"]
        if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
            raise TypeError("findings must be a list of objects")
        stats = doc.get("stats") or {}
        return Scan(
            findings=findings,
            tool_status=doc.get("tool_status") or {},
            raw_findings=int(stats.get("raw_findings", len(findings))),
            unique_findings=int(stats.get("unique_findings", len(findings))),
            dedup_rate=float(stats.get("dedup_rate", 0.0)),
            ignored=int(stats.get("ignored_findings", 0)),
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"{path.name} is not valid Sekurova scan output: {exc}") from exc


def _key(f: dict[str, Any]) -> str:
    return str(f.get("fingerprint") or f.get("id"))


def load_renames(path: Path) -> dict[str, str]:
    """New path -> old path, from `git diff --name-status --diff-filter=R -z` output."""
    parts = path.read_bytes().decode("utf-8", "surrogateescape").split("\0")
    if parts.pop() or len(parts) % 3 or any(not s.startswith("R") for s in parts[::3]):
        raise ValueError(f"{path.name} is not `git diff --name-status --diff-filter=R -z` output")
    return dict(zip(parts[2::3], parts[1::3], strict=True))


def _key_before_move(f: dict[str, Any], renames: dict[str, str]) -> str | None:
    """The fingerprint this finding had when its file was at the old path, or None if the file did
    not move or that cannot be known: a redacted snippet no longer gives the finding's own
    fingerprint, and guessing could pass a changed secret off as the old one."""
    old = renames.get(str((f.get("location") or {}).get("path")))
    if old is None:
        return None
    try:
        finding = finding_from_dict(f)
        if fingerprint(finding) != f.get("fingerprint"):
            return None
        return fingerprint(replace(finding, location=replace(finding.location, path=old)))
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def compare(head: Scan, base: Scan | None, renames: dict[str, str] | None = None) -> Comparison:
    if base is None:
        return Comparison(head=head)
    if _incomplete(base):
        # A baseline where a scanner failed would make its findings look "new". Do not trust it.
        return Comparison(head=head, baseline_incomplete=True)
    base_keys = {_key(f) for f in base.findings}
    head_keys = {_key(f) for f in head.findings}
    new = []
    moved = 0
    for f in head.findings:
        if _key(f) in base_keys:
            continue
        before = _key_before_move(f, renames or {})
        if before in base_keys:
            head_keys.add(str(before))
            moved += 1
        else:
            new.append(f)
    return Comparison(
        head=head,
        new=new,
        existing=len(head.findings) - len(new),
        moved=moved,
        fixed=len(base_keys - head_keys),
        baseline_available=True,
    )


def _incomplete(scan: Scan) -> bool:
    return any(s.get("status") not in ("ok", "skipped") for s in scan.tool_status.values())

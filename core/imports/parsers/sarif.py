"""SARIF 2.1.0 import (plan §42.2, order of work #1: "already canonical, §3").

Streams `runs[].results[]` so memory is bounded by the largest result, not the report. It reads the
file twice -- rule metadata first, then results -- because SARIF does not say which a file lists
first, and a result needs its rule's tags, default level and help link. Uploads are seekable, so the
second pass costs time, not memory.

Normalisation is `core.sarif.result_to_finding`, the same function native scans use: an uploaded
Semgrep SARIF and a Semgrep scan Sekurova ran itself cannot disagree about what a result means.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace
from typing import Any, BinaryIO

from core.imports.parsers.base import IngestParser, ParseAborted, ParseContext, seekable
from core.imports.parsers.safe import json_events, stream_objects
from core.models import ADVISORY_ID, Category, Finding, Package
from core.sarif import result_to_finding
from core.scoring.severity import MATRIX

_RUN = "runs.item"
_SECRET_TOOLS = frozenset({"gitleaks", "trufflehog", "detect-secrets"})
_MARKERS = frozenset({_RUN})
_KNOWN_LEVELS = frozenset({"error", "warning", "note", "none"})  # the SARIF 2.1.0 levels
# Trivy's SARIF names the package only in the message ("Package: x\nInstalled Version: 1.2").
_TRIVY_PACKAGE = re.compile(r"^Package:[ \t]*(\S+)[ \t]*$", re.MULTILINE)
_TRIVY_VERSION = re.compile(r"^Installed Version:[ \t]*(\S+)[ \t]*$", re.MULTILINE)
# The ecosystem of a manifest or lockfile, by file name (as Package.normalize_ecosystem names them).
_MANIFESTS = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm", "package.json": "npm",
    "requirements.txt": "pypi", "poetry.lock": "pypi", "pipfile.lock": "pypi", "pdm.lock": "pypi",
    "uv.lock": "pypi", "setup.py": "pypi", "pyproject.toml": "pypi",
    "go.mod": "go", "go.sum": "go", "cargo.lock": "cargo", "gemfile.lock": "rubygems",
    "pom.xml": "maven", "gradle.lockfile": "maven", "composer.lock": "packagist",
    "packages.lock.json": "nuget",
}  # fmt: skip


def _tool_slug(name: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-")[:40] or "sarif"


class SarifParser(IngestParser):
    name = "sarif"
    label = "SARIF 2.1.0"
    formats = frozenset({"json"})
    categories = frozenset({"sast", "secrets", "sca", "iac", "container"})

    def sniff(self, head: bytes) -> float:
        text = head[:65536].decode("utf-8", errors="ignore").lstrip("﻿ \t\r\n")
        if not text.startswith("{") or '"runs"' not in text:
            return 0.0
        if re.search(r'"\$schema"\s*:\s*"[^"]*sarif', text, re.IGNORECASE):
            return 0.99
        if re.search(r'"version"\s*:\s*"2\.1\.0"', text):
            return 0.95
        return 0.5  # has "runs" but nothing says it is SARIF

    def _read_metadata(
        self, stream: BinaryIO, ctx: ParseContext
    ) -> tuple[list[dict[str, dict[str, Any]]], list[list[dict[str, Any]]], list[str]]:
        """Per run: rules by id, rules in file order (a result may refer to one by index), and the
        tool's name."""
        by_id: list[dict[str, dict[str, Any]]] = []
        ordered: list[list[dict[str, Any]]] = []
        names: list[str] = []

        def wanted(prefix: str) -> str | None:
            if prefix == f"{_RUN}.tool.driver.rules.item":
                return "rule"
            if prefix == f"{_RUN}.tool.driver.name":
                return "name"
            return None

        for tag, value in stream_objects(json_events(stream, ctx), wanted, _MARKERS):
            if tag == f"marker:{_RUN}":
                by_id.append({})
                ordered.append([])
                names.append("")
            elif tag == "rule" and isinstance(value, dict):
                ordered[-1].append(value)
                if "id" in value:
                    by_id[-1][str(value["id"])] = value
            elif tag == "name":
                names[-1] = str(value)
        if not by_id:
            raise ParseAborted("no SARIF runs found")
        return by_id, ordered, names

    def _parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[Finding]:
        stream = seekable(stream, ctx.limits)
        by_id, ordered, names = self._read_metadata(stream, ctx)
        stream.seek(0)

        run = -1
        total = skipped = 0
        for tag, value in stream_objects(
            json_events(stream, ctx),
            lambda p: "result" if p == f"{_RUN}.results.item" else None,
            _MARKERS,
        ):
            if tag == f"marker:{_RUN}":
                run += 1
                continue
            if not isinstance(value, dict):
                continue
            total += 1
            rules = by_id[run]
            if "ruleId" not in value and "rule" not in value:
                # A result may name its rule only by position in the driver's rule list.
                idx = value.get("ruleIndex")
                if isinstance(idx, int) and 0 <= idx < len(ordered[run]):
                    value["ruleId"] = ordered[run][idx].get("id")
            rule = rules.get(str(value.get("ruleId") or (value.get("rule") or {}).get("id")), {})
            level = str(
                value.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or ""
            ).lower()
            has_score = (rule.get("properties") or {}).get("security-severity") is not None
            if level and level not in _KNOWN_LEVELS and not has_score:
                ctx.unknown_severity(level)
            tool = _tool_slug(names[run])
            category = Category.SECRETS if tool in _SECRET_TOOLS else Category.SAST
            finding = result_to_finding(
                value,
                rules,
                tool,
                category,
                severity_tool=tool if tool in MATRIX else "sarif",
                use_security_severity=True,
            )
            if finding is None:
                skipped += 1
                continue
            yield _identify(finding, value, rule, tool)
        if skipped:
            ctx.warn(f"{skipped} of {total} results had no usable rule or file and were skipped")


def _ids(value: Any) -> tuple[str, ...]:
    return tuple(str(v) for v in value) if isinstance(value, list) else ()


def _identify(f: Finding, result: dict[str, Any], rule: dict[str, Any], tool: str) -> Finding:
    """What the result is about, beyond a rule at a file and line. A dependency advisory becomes a
    dependency finding of its package (category SCA, its advisory ids), the identity scanners give
    it natively, so an import matches the Issues a scan made. Read as code at the manifest's line,
    distinct advisories sharing a CWE merged into one Issue and none matched a scan's.

    Sekurova's own export says it outright (`core.export.sarif._identity`); for other tools a rule
    id that is an advisory id (CVE, GHSA, ...) marks it, and Trivy's message names the package."""
    props = result.get("properties")
    props = props if isinstance(props, dict) else {}
    category = f.taxonomy.category
    try:
        category = Category(str(props.get("category", "")).lower())
    except ValueError:
        pass
    if category is Category.DAST:  # a DAST finding needs a target and route SARIF does not carry
        category = f.taxonomy.category
    rule_ids = f.evidence.rule_ids
    exported = props.get("rule_ids")
    if isinstance(exported, dict):
        found = sorted(
            {str(r) for rules in exported.values() if isinstance(rules, list) for r in rules}
        )
        if found:
            rule_ids = {tool: found}
    cve, aliases, package = _ids(props.get("cve")), _ids(props.get("aliases")), None
    pkg = props.get("package")
    if isinstance(pkg, dict) and all(
        isinstance(pkg.get(k), str) and pkg[k] for k in ("name", "version", "ecosystem")
    ):
        package = Package(
            pkg["name"], pkg["version"], Package.normalize_ecosystem(pkg["ecosystem"])
        )
    advisory = next(
        (r for rules in f.evidence.rule_ids.values() for r in rules if ADVISORY_ID.match(r)), None
    )
    if advisory is not None:
        category = Category.SCA if category is Category.SAST else category
        if not (cve or aliases):  # as Trivy's own adapter records it
            aliases = (advisory,)
            cve = aliases if advisory.upper().startswith("CVE-") else ()
        if package is None:
            package = _trivy_package(f.description, f.location.path)
    if (category, rule_ids, cve, aliases, package) == (
        f.taxonomy.category,
        f.evidence.rule_ids,
        f.taxonomy.cve,
        f.taxonomy.aliases,
        f.package,
    ):
        return f
    return replace(
        f,
        taxonomy=replace(f.taxonomy, category=category, cve=cve, aliases=aliases),
        evidence=replace(f.evidence, rule_ids=rule_ids),
        package=package,
    )


def _trivy_package(message: str, path: str) -> Package | None:
    """The package a Trivy SARIF result names in its message, in the ecosystem of the manifest it
    points at; None when either is unknown (it still counts as a dependency finding)."""
    name, version = _TRIVY_PACKAGE.search(message), _TRIVY_VERSION.search(message)
    ecosystem = _MANIFESTS.get(path.rsplit("/", 1)[-1].lower())
    if not (name and version and ecosystem):
        return None
    return Package(name.group(1), version.group(1), ecosystem)

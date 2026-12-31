"""Typosquat detection (plan §20.5): flag a dependency whose name looks like a typo of a top
package in its ecosystem ("possible typosquat of requests"). This is a genuinely new detection --
nothing else in Sekurova looks at a package's *name* on its own -- not an enrichment of an existing
finding, so it produces new `Finding`s directly from an SBOM's packages.

What counts as a typo: one inserted, dropped, changed or swapped character when both names are at
least `MIN_LEN_ONE_EDIT` long; two only when both are at least `MIN_LEN_TWO_EDITS` long; or the same
name with different separators (crossenv / cross-env). The plan's original "within edit distance 2"
flagged dozens of legitimate short names in one ordinary Node.js app (see `MIN_LEN_ONE_EDIT`).

The reference set (`popular_packages.json`) is a small, hand-curated seed of well-known package
names per ecosystem, not a live popularity feed: unlike EPSS/KEV there is no single canonical "top
N packages per ecosystem" API to depend on. This is honestly a starting point -- the same way the
starter policy library's license rule shipped as real, tested code with nothing yet to match
against.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from core.models import (
    Category,
    Evidence,
    Finding,
    Location,
    Package,
    Remediation,
    Scoring,
    Severity,
    Taxonomy,
)
from core.sbom.syft import SbomPackage

POPULAR_PACKAGES_PATH = Path(__file__).parent / "popular_packages.json"


def _load_popular() -> dict[str, frozenset[str]]:
    doc = json.loads(POPULAR_PACKAGES_PATH.read_text())
    return {eco: frozenset(names) for eco, names in doc.items()}


POPULAR_PACKAGES = _load_popular()

_SEVERITY_BY_DISTANCE = {1: Severity.HIGH, 2: Severity.MEDIUM}
_CONFIDENCE_BY_DISTANCE = {1: 0.6, 2: 0.4}

# How long both names must be before a near-miss means anything. Short names are packed so tightly
# that almost every one is within an edit or two of a popular one, and the neighbours are real,
# unrelated packages: on OWASP NodeGoat the old "within edit distance 2" rule flagged 34 names
# (ms ~ ws, qs ~ ws, cypress ~ express, jshint ~ eslint, ...) and every one was legitimate.
MIN_LEN_ONE_EDIT = 5
MIN_LEN_TWO_EDITS = 10
_SEPARATORS = str.maketrans("", "", "-_.")


def _normalize(name: str, ecosystem: str) -> str:
    """The name as the registry compares it. PyPI treats '-', '_' and '.' (and case) as the same
    name (PEP 503), so a separator-only difference there is the same package, never a squat."""
    name = name.lower()
    if ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    return name


def _edit_distance(a: str, b: str, cutoff: int) -> int:
    """Optimal string alignment distance (Levenshtein plus swapping two neighbouring characters,
    the commonest typo), capped at `cutoff`: the caller only distinguishes 1 vs 2 vs "too far"."""
    if abs(len(a) - len(b)) >= cutoff:
        return cutoff
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return min(prev[-1], cutoff)


def _look_alike(name: str, candidate: str) -> int | None:
    """How many typos turn `candidate` (a popular name) into `name`, if few enough to mean
    something for names this long; None otherwise. A name that differs only in its separators
    (crossenv for cross-env) counts as one."""
    if name == candidate:
        return None
    if name.translate(_SEPARATORS) == candidate.translate(_SEPARATORS):
        return 1
    shorter = min(len(name), len(candidate))
    if shorter < MIN_LEN_ONE_EDIT:
        return None
    d = _edit_distance(name, candidate, 3)
    if d == 1 or (d == 2 and shorter >= MIN_LEN_TWO_EDITS):
        return d
    return None


def _closest_popular(name: str, popular: frozenset[str]) -> tuple[str, int]:
    best_name, best_distance = "", 3
    for candidate in sorted(popular):  # sorted: the same answer on every run when two tie
        d = _look_alike(name, candidate)
        if d is not None and d < best_distance:
            best_name, best_distance = candidate, d
    return best_name, best_distance


def find_typosquats(packages: tuple[SbomPackage, ...]) -> list[Finding]:
    """One Finding per SBOM package whose name looks like a typo of a popular package in the same
    ecosystem (`_look_alike`) and is not itself that name (an exact match is legitimate)."""
    out: list[Finding] = []
    for pkg in packages:
        popular = POPULAR_PACKAGES.get(pkg.ecosystem)
        if not popular:
            continue
        name = _normalize(pkg.name, pkg.ecosystem)
        normalized = frozenset(_normalize(p, pkg.ecosystem) for p in popular)
        if name in normalized:
            continue
        best_name, best_distance = _closest_popular(name, normalized)
        if best_distance not in _SEVERITY_BY_DISTANCE:
            continue
        text = f"{pkg.name}@{pkg.version}"
        location_path = pkg.path or f"{pkg.ecosystem}:{pkg.name}"
        out.append(
            Finding(
                id=f"typosquat:{pkg.ecosystem}:{pkg.name}:{pkg.version}",
                title=f"Possible typosquat: '{pkg.name}' is close to popular package '{best_name}'",
                description=(
                    f"'{pkg.name}' is {best_distance} typo{'s' if best_distance > 1 else ''} away "
                    f"from '{best_name}', a popular "
                    f"{pkg.ecosystem} package. This may be an intentional look-alike name meant to "
                    "trick a typo, or a copy-pasted dependency list, into installing the wrong "
                    "package."
                ),
                location=Location(location_path, 1, 1, text, Location.hash_snippet(text)),
                taxonomy=Taxonomy(Category.SCA, aliases=(f"typosquat:{best_name}",)),
                scoring=Scoring(
                    normalized_severity=_SEVERITY_BY_DISTANCE[best_distance],
                    confidence=_CONFIDENCE_BY_DISTANCE[best_distance],
                ),
                evidence=Evidence(reported_by=["bulwark-typosquat"]),
                remediation=Remediation(
                    summary=f"Confirm this is really '{pkg.name}', not a typo of '{best_name}'.",
                    generated_by="static",
                ),
                package=Package(pkg.name, pkg.version, pkg.ecosystem),
            )
        )
    return out


__all__ = ["find_typosquats", "POPULAR_PACKAGES"]

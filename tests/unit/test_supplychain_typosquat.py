"""core/supplychain/typosquat.py (plan §20.5): flag a dependency whose name looks like a typo of a
top package in its ecosystem ("possible typosquat of requests")."""

from __future__ import annotations

from core.models import Category, Severity
from core.sbom.syft import SbomPackage
from core.supplychain.typosquat import POPULAR_PACKAGES, find_typosquats


def test_popular_packages_seed_loaded_for_every_documented_ecosystem() -> None:
    for eco in ("pypi", "npm", "go", "cargo", "rubygems", "maven", "packagist", "nuget"):
        assert POPULAR_PACKAGES[eco], eco


def test_an_exact_popular_name_is_not_flagged() -> None:
    pkg = SbomPackage("requests", "2.31.0", "pypi", "pkg:pypi/requests@2.31.0")
    assert find_typosquats((pkg,)) == []


def test_an_unrelated_name_is_not_flagged() -> None:
    pkg = SbomPackage("totally-unrelated-package-name", "1.0.0", "pypi", "pkg:pypi/x@1.0.0")
    assert find_typosquats((pkg,)) == []


def test_a_transposition_of_a_popular_name_is_flagged() -> None:
    pkg = SbomPackage("reqeusts", "1.0.0", "pypi", "pkg:pypi/reqeusts@1.0.0")
    findings = find_typosquats((pkg,))
    assert len(findings) == 1
    f = findings[0]
    assert "requests" in f.title
    assert f.taxonomy.category is Category.SCA
    assert f.scoring.normalized_severity in (Severity.HIGH, Severity.MEDIUM)
    assert f.package is not None and f.package.name == "reqeusts"


def test_an_unrecognized_ecosystem_is_never_flagged() -> None:
    pkg = SbomPackage("anything", "1.0.0", "not-a-real-ecosystem", "pkg:x/anything@1.0.0")
    assert find_typosquats((pkg,)) == []


def _npm(name: str) -> SbomPackage:
    return SbomPackage(name, "1.0.0", "npm", f"pkg:npm/{name}@1.0.0")


def test_a_single_character_typo_is_scored_higher_than_a_two_character_one() -> None:
    close = find_typosquats((_npm("typescirpt"),))  # one swap
    far = find_typosquats((_npm("tyepscritp"),))  # two swaps
    assert close and far
    assert close[0].scoring.confidence > far[0].scoring.confidence
    assert close[0].scoring.normalized_severity is Severity.HIGH
    assert far[0].scoring.normalized_severity is Severity.MEDIUM


def test_legitimate_short_names_near_popular_ones_are_not_flagged() -> None:
    # Every one of these was flagged on OWASP NodeGoat by the old "within edit distance 2" rule,
    # and every one is a real, widely used package (ms ~ ws, cypress ~ express, ...).
    names = [
        "asn1",
        "atob",
        "aws4",
        "bl",
        "cli",
        "commondir",
        "crc",
        "csrf",
        "cypress",
        "d",
        "exit",
        "got",
        "has",
        "hawk",
        "i",
        "jshint",
        "lcid",
        "mime",
        "ms",
        "nopt",
        "npm",
        "osenv",
        "psl",
        "pump",
        "q",
        "qs",
        "rc",
        "read",
        "ret",
        "sha",
        "tmp",
        "urix",
        "url",
        "use",
    ]
    assert find_typosquats(tuple(_npm(n) for n in names)) == []


def test_two_typos_only_count_for_long_names() -> None:
    assert find_typosquats((_npm("cbalq"),)) == []  # chalk, two changes, five letters
    assert find_typosquats((_npm("tyepscritp"),))  # typescript, two swaps, ten letters


def test_known_look_alikes_are_flagged() -> None:
    for name, target in [
        ("loadsh", "lodash"),
        ("axois", "axios"),
        ("mongose", "mongoose"),
        ("expres", "express"),
        ("bodyparser", "body-parser"),
        ("socketio", "socket.io"),
    ]:
        found = find_typosquats((_npm(name),))
        assert found and f"'{target}'" in found[0].title, name


def test_pypi_names_that_differ_only_in_case_or_separators_are_the_same_package() -> None:
    for name in ("Requests", "charset_normalizer", "Charset.Normalizer"):
        assert find_typosquats((SbomPackage(name, "1.0.0", "pypi", f"pkg:pypi/{name}@1"),)) == []


def test_ids_are_unique_and_stable() -> None:
    pkg = SbomPackage("reqeusts", "1.0.0", "pypi", "pkg:pypi/reqeusts@1.0.0")
    a = find_typosquats((pkg,))[0]
    b = find_typosquats((pkg,))[0]
    assert a.id == b.id
